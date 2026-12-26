package main

// phpMyAdmin single sign-on (docs/DATABASES.md). The panel asks for a sign-on (op pma.sso);
// the agent makes a short-lived MariaDB user with the rights asked for and leaves its
// name and password in a one-time token file that only phpMyAdmin's PHP (the apache user)
// can read. The browser opens otono-sso.php?t=<token>: the script reads and deletes the
// file, hands the user to phpMyAdmin's "signon" login and sends the browser on. The
// password never leaves the server and the token works once, for a minute.
// pmaSSOHousekeeping drops the users after pmaSSOLifetime; a caller's next sign-on drops
// its previous one.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// pmaSSOMu: one sign-on at a time (the config's temporary file, a caller's last user).
var pmaSSOMu sync.Mutex

// pmaOwnerRE is who asked: the panel user id ("u12").
var pmaOwnerRE = regexp.MustCompile(`^u[0-9]{1,12}$`)

// pmaSSOOwners keeps each caller's last sign-on user, dropped at the next one.
var pmaSSOOwners = "/var/lib/otono/pma-sso" // a test changes it

const (
	pmaConfig      = "/etc/phpMyAdmin/config.inc.php"
	pmaSSOScript   = "/usr/share/phpMyAdmin/otono-sso.php"
	pmaSSODir      = "/var/lib/phpMyAdmin/otono-sso" // httpd_sys_rw_content_t, as its parent
	pmaSSOPrefix   = "otono_sso_"
	pmaSSOLifetime = time.Hour
	pmaTokenTTL    = time.Minute
	pmaBlockStart  = "// otono-sso begin (Otono Panel: phpMyAdmin single sign-on, pma_sso.go)"
	pmaBlockEnd    = "// otono-sso end"
)

// Server 1 signs on from the panel; server 2 is the stock login form, for database users
// who sign in with their own password. A visit without a sign-on goes to otono-sso.php,
// which links to server 2.
const pmaConfigBlock = pmaBlockStart + `
$cfg['Servers'][1] = ['verbose' => 'Panel sign-on', 'host' => 'localhost', 'auth_type' => 'signon',
    'SignonSession' => 'OtonoPMASSO', 'SignonURL' => 'otono-sso.php', 'AllowNoPassword' => false];
$cfg['Servers'][2] = ['verbose' => 'Database user', 'host' => 'localhost', 'auth_type' => 'cookie',
    'compress' => false, 'AllowNoPassword' => false];
$cfg['ServerDefault'] = 1;
` + pmaBlockEnd + "\n"

// The sign-on script. A token is 64 hex characters, so it cannot name another file.
const pmaSSOPHP = `<?php
// Otono Panel: phpMyAdmin single sign-on (written by otono-agent, pma_sso.go).
declare(strict_types=1);
$token = (string)($_GET['t'] ?? '');
$data = null;
if (preg_match('/^[a-f0-9]{64}$/', $token) === 1) {
    // The rename claims the token: of two requests with it, only one gets the file.
    $file = '/var/lib/phpMyAdmin/otono-sso/' . $token . '.json';
    $claimed = $file . '.' . bin2hex(random_bytes(8));
    if (@rename($file, $claimed)) {
        $raw = @file_get_contents($claimed);
        if (@unlink($claimed) && $raw !== false) {
            $data = json_decode($raw, true);
        }
    }
}
header('Referrer-Policy: no-referrer');
if (!is_array($data) || (int)($data['expires'] ?? 0) < time() || !is_string($data['user'] ?? null) || !is_string($data['password'] ?? null)) {
    http_response_code(403);
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><title>phpMyAdmin</title><p>Open phpMyAdmin from the panel (Databases, phpMyAdmin), or <a href="index.php?server=2">sign in with a database user</a>.</p>';
    exit;
}
session_name('OtonoPMASSO');
session_set_cookie_params(['path' => '/', 'httponly' => true, 'samesite' => 'Lax', 'secure' => !empty($_SERVER['HTTPS'])]);
session_start();
session_regenerate_id(true);
$_SESSION['PMA_single_signon_user'] = $data['user'];
$_SESSION['PMA_single_signon_password'] = $data['password'];
// A database on another server: its address and TLS settings, set by the agent. Both are written
// every time, or the last sign-on's server would stay in the session.
$_SESSION['PMA_single_signon_host'] = is_string($data['host'] ?? null) ? $data['host'] : 'localhost';
$_SESSION['PMA_single_signon_port'] = is_int($data['port'] ?? null) ? (string)$data['port'] : '';
$_SESSION['PMA_single_signon_cfgupdate'] = is_array($data['server'] ?? null) ? $data['server'] : [];
session_write_close();
header('Location: index.php?server=1');
`

// pmaSSO makes a sign-on: payload {all: bool} for the administrator (every right on every
// database, as root), or {databases: [names]} for an account (all rights on those only).
func pmaSSO(payload map[string]any) (map[string]any, error) {
	pmaSSOMu.Lock()
	defer pmaSSOMu.Unlock()
	all, _ := payload["all"].(bool)
	owner := str(payload, "owner")
	if !pmaOwnerRE.MatchString(owner) {
		return nil, errors.New("invalid owner")
	}
	var dbs []string
	if raw, ok := payload["databases"].([]any); ok {
		for _, item := range raw {
			name, _ := item.(string)
			if !databaseIdent(name) {
				return nil, errors.New("invalid database name")
			}
			dbs = append(dbs, name)
		}
	}
	if !all && len(dbs) == 0 {
		return nil, errors.New("no databases to open")
	}
	// One sign-on opens one server: the databases' own, or the one the administrator chose.
	reg, err := readDBRegistry()
	if err != nil {
		return nil, err
	}
	s, err := reg.server(intValue(payload, "serverId", 0))
	if err != nil {
		return nil, err
	}
	for _, db := range dbs {
		if at, err := reg.at(db); err != nil {
			return nil, err
		} else if at.id() != s.id() {
			return nil, errors.New("the database is on another server")
		}
	}
	if !fileExists("/usr/share/phpMyAdmin/index.php") {
		return nil, errors.New("phpMyAdmin is not installed")
	}
	if err := pmaSSOEnsure(); err != nil {
		return nil, err
	}
	// One live sign-on per panel user: the previous one goes (its phpMyAdmin tab with it),
	// so clicking again and again cannot fill mysql.user.
	ownerFile := filepath.Join(pmaSSOOwners, owner)
	_ = pmaSSODropLast(ownerFile) // one that could not be dropped stays in the file
	user := pmaSSOPrefix + strconv.FormatInt(time.Now().Unix(), 16) + "_" + randomHexString(4)
	password := randomHexString(24)
	// Names passed databaseIdent (a-z, 0-9, _), and _ is a wildcard in a GRANT's database
	// name: escape it, or mau_db would also open mauxdb.
	account := "'" + user + "'@'" + s.userHost() + "'"
	stmts := []string{fmt.Sprintf("CREATE USER %s IDENTIFIED BY '%s'", account, password)}
	if all {
		stmts = append(stmts, "GRANT ALL PRIVILEGES ON *.* TO "+account+" WITH GRANT OPTION")
	} else {
		// Not ALL: a trigger, event, routine or view made here would have this user as its
		// DEFINER and stop working once the user is dropped (an insert into a table with
		// such a trigger fails). Those are made with the account's own database user.
		for _, db := range dbs {
			stmts = append(stmts, fmt.Sprintf("GRANT %s ON `%s`.* TO %s", pmaAccountRights, strings.ReplaceAll(db, "_", `\_`), account))
		}
	}
	if _, err := s.script("", strings.Join(stmts, ";\n")+";\n"); err != nil {
		_ = s.dropSSOUser(user)
		// The statements hold the password: the detail goes to the agent log only.
		log.Printf("pma.sso: %s", strings.ReplaceAll(err.Error(), password, "***"))
		return nil, errors.New("could not make the phpMyAdmin sign-on user")
	}
	if err := pmaSSORemember(ownerFile, user, s.id()); err != nil {
		_ = s.dropSSOUser(user) // pmaSSOEnd could not close it
		return nil, err
	}
	token := randomHexString(32)
	signOn := map[string]any{"user": user, "password": password, "expires": time.Now().Add(pmaTokenTTL).Unix()}
	if s != nil {
		signOn["host"], signOn["port"] = s.Host, s.Port
		signOn["server"] = map[string]any{"verbose": s.Name, "ssl": s.TLS, "ssl_verify": s.TLS}
		if s.TLS {
			signOn["server"].(map[string]any)["ssl_ca"] = s.caFile()
		}
	}
	raw, _ := json.Marshal(signOn)
	file := filepath.Join(pmaSSODir, token+".json")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		return nil, err
	}
	// phpMyAdmin's PHP runs as apache: the file is its own to read and delete.
	if err := exec.Command("chown", "apache:apache", file).Run(); err != nil {
		_ = os.Remove(file)
		return nil, errors.New("sign-on token: chown failed")
	}
	return map[string]any{"token": token}, nil
}

// pmaSSORemember adds a sign-on to its caller's file.
func pmaSSORemember(ownerFile, user string, server int) error {
	if err := os.MkdirAll(pmaSSOOwners, 0700); err != nil {
		return err
	}
	left, err := os.ReadFile(ownerFile)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return writeFileAtomic(ownerFile, []byte(fmt.Sprintf("%s%s %d\n", left, user, server)), 0600)
}

// pmaSSODropLast drops the sign-on users named in a caller's file, one per line. One that cannot be
// dropped (its server does not answer) stays there for the next try.
func pmaSSODropLast(ownerFile string) error {
	last, err := os.ReadFile(ownerFile)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	reg, err := readDBRegistry()
	if err != nil {
		return err
	}
	left := ""
	for _, line := range strings.Split(strings.TrimSpace(string(last)), "\n") {
		prev, id, _ := strings.Cut(strings.TrimSpace(line), " ") // "name" or "name server"
		n, _ := strconv.Atoi(id)
		// A server the panel no longer has counts as gone: its login is not here any more.
		if !pmaSSOName(prev) || n != 0 && !slices.ContainsFunc(reg.Servers, func(s dbServer) bool { return s.ID == n }) {
			continue
		}
		at, err := reg.server(n)
		if err == nil {
			err = at.dropSSOUser(prev)
		}
		if err != nil {
			log.Printf("pma.sso end: %v", err)
			left += line + "\n"
		}
	}
	if left == "" {
		return os.Remove(ownerFile)
	}
	if err := writeFileAtomic(ownerFile, []byte(left), 0600); err != nil {
		return err
	}
	return errors.New("could not drop the phpMyAdmin sign-on user")
}

// pmaSSOEnd closes a panel user's phpMyAdmin (payload {owner}): its database user goes, and
// phpMyAdmin connects anew for every page. A query or import that still runs is stopped.
func pmaSSOEnd(payload map[string]any) (map[string]any, error) {
	owner := str(payload, "owner")
	if !pmaOwnerRE.MatchString(owner) {
		return nil, errors.New("invalid owner")
	}
	pmaSSOMu.Lock()
	defer pmaSSOMu.Unlock()
	return map[string]any{"ok": true}, pmaSSODropLast(filepath.Join(pmaSSOOwners, owner))
}

// pmaSSOEnsure writes the sign-on script, the token folder and the config block, each
// only when it differs.
func pmaSSOEnsure() error {
	if current, _ := os.ReadFile(pmaSSOScript); string(current) != pmaSSOPHP {
		if err := os.WriteFile(pmaSSOScript, []byte(pmaSSOPHP), 0644); err != nil {
			return err
		}
		_ = exec.Command("restorecon", pmaSSOScript).Run()
	}
	// The agent's umask (077) and group would leave it unreadable to PHP (apache): set
	// both every time, as phpMyAdmin's own files are.
	if err := os.Chown(pmaSSOScript, 0, 0); err != nil {
		return err
	}
	if err := os.Chmod(pmaSSOScript, 0644); err != nil {
		return err
	}
	if err := os.MkdirAll(pmaSSODir, 0700); err != nil {
		return err
	}
	_ = exec.Command("chown", "apache:apache", pmaSSODir).Run()
	_ = os.Chmod(pmaSSODir, 0700)
	_ = exec.Command("restorecon", pmaSSODir).Run()
	raw, err := os.ReadFile(pmaConfig)
	if err != nil {
		return err
	}
	next, ok := pmaWithBlock(string(raw))
	if !ok {
		return errors.New(pmaConfig + ": the otono-sso block has no end marker")
	}
	if next == string(raw) {
		return nil
	}
	info, err := os.Stat(pmaConfig)
	if err != nil {
		return err
	}
	tmp := pmaConfig + ".otono-tmp"
	if err := os.WriteFile(tmp, []byte(next), info.Mode().Perm()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// Same owner and group as the package's file (root:apache), so PHP can still read it.
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		_ = os.Chown(tmp, int(st.Uid), int(st.Gid))
	}
	_ = os.Chmod(tmp, info.Mode().Perm())
	if err := renameSynced(tmp, pmaConfig); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = exec.Command("restorecon", pmaConfig).Run()
	return nil
}

// pmaWithBlock returns the config with the sign-on block at its end, in place of an older
// one. A start marker without an end is left as it is (ok false): someone edited the block.
func pmaWithBlock(config string) (string, bool) {
	if start := strings.Index(config, pmaBlockStart); start >= 0 {
		end := strings.Index(config[start:], pmaBlockEnd)
		if end < 0 {
			return config, false
		}
		rest := strings.TrimPrefix(config[start+end+len(pmaBlockEnd):], "\n")
		config = config[:start] + rest
	}
	// A closing "?>" would print the block as text: the block goes before it.
	trimmed := strings.TrimRight(config, " \t\r\n")
	if strings.HasSuffix(trimmed, "?>") {
		return strings.TrimSuffix(trimmed, "?>") + "\n" + pmaConfigBlock + "?>\n", true
	}
	return trimmed + "\n" + pmaConfigBlock, true
}

// pmaSSOHousekeeping drops sign-on users older than pmaSSOLifetime (their creation time is
// in the name) and token files nobody used.
func pmaSSOHousekeeping() {
	if entries, err := os.ReadDir(pmaSSODir); err == nil {
		for _, e := range entries {
			if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > 2*pmaTokenTTL {
				_ = os.Remove(filepath.Join(pmaSSODir, e.Name()))
			}
		}
	}
	servers := []*dbServer{localDB}
	if reg, err := readDBRegistry(); err == nil {
		for i := range reg.Servers {
			servers = append(servers, &reg.Servers[i])
		}
	}
	for _, s := range servers {
		rows, err := s.query("", `SELECT User FROM mysql.user WHERE User LIKE 'otono\_sso\_%';`)
		if err != nil {
			continue
		}
		for _, r := range rows {
			if pmaSSOExpired(r[0], time.Now()) {
				_ = s.dropSSOUser(r[0])
			}
		}
	}
}

// dropSSOUser drops a sign-on user and stops what it still runs; another name is left alone.
func (s *dbServer) dropSSOUser(user string) error {
	if !pmaSSOName(user) {
		return nil
	}
	_, err := s.scriptSoon(fmt.Sprintf("DROP USER IF EXISTS '%[1]s'@'%[2]s'; KILL USER '%[1]s'@'%[2]s';", user, s.userHost()))
	return err
}

// pmaSSOExpired: a sign-on user (otono_sso_<unix time hex>_<8 hex>) past its lifetime. A
// name it cannot read is left alone: only names pmaSSO made are dropped.
func pmaSSOExpired(user string, now time.Time) bool {
	if !pmaSSOName(user) {
		return false
	}
	created, _ := strconv.ParseInt(strings.Split(strings.TrimPrefix(user, pmaSSOPrefix), "_")[0], 16, 64)
	return now.Sub(time.Unix(created, 0)) > pmaSSOLifetime
}

// pmaSSOName: a name pmaSSO makes (otono_sso_<unix time hex>_<8 hex>); only those are dropped.
var pmaSSONameRE = regexp.MustCompile(`^otono_sso_[0-9a-f]{1,16}_[0-9a-f]{8}$`)

func pmaSSOName(user string) bool { return pmaSSONameRE.MatchString(user) }

// pmaAccountRights: what an account's sign-on user may do in its databases (see pmaSSO).
const pmaAccountRights = "SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, INDEX, ALTER, CREATE TEMPORARY TABLES, LOCK TABLES, REFERENCES, SHOW VIEW"

func randomHexString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
