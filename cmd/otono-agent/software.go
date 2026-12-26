package main

// Account software: WordPress status, updates and staging copies (wp-cli), catalog apps
// (official archives with a pinned SHA-256), and per-account Perl modules and PEAR
// packages. Everything that touches the account's files runs as the account user.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	dnfMu         sync.Mutex
	dnfFailed     = map[string]time.Time{} // binary -> last failed install (under dnfMu)
	softwareBusy  sync.Map                 // one module or WordPress operation per account at a time
	dbIdentRE     = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	sha256RE      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	perlModuleRE  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(::[A-Za-z0-9_]+)*$`)
	pearPackageRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
)

// ensureTool installs packages from the system repositories when binary is missing.
func ensureTool(binary string, packages ...string) error {
	if _, err := os.Stat(binary); err == nil {
		return nil
	}
	dnfMu.Lock()
	defer dnfMu.Unlock()
	if _, err := os.Stat(binary); err == nil {
		return nil
	}
	// A failed install is not retried on every request.
	if at, failed := dnfFailed[binary]; failed && time.Since(at) < 15*time.Minute {
		return fmt.Errorf("%s is not installed (the last install failed; ask the administrator)", strings.Join(packages, " "))
	}
	args := append([]string{"-y", "install"}, packages...)
	if out, err := dnfChange(8*time.Minute, args...); err != nil {
		dnfFailed[binary] = time.Now()
		return fmt.Errorf("installing %s failed: %s", strings.Join(packages, " "), lastLines(out, 4))
	}
	return nil
}

// userRun runs a command as the account user, from the home (root never changes into a
// folder the user controls). It runs in a scope of the account's slice, so the package's
// limits apply; on timeout the whole scope is stopped, children that left the process
// group included, and pipes held by children do not keep it waiting.
func userRun(username, home string, timeout time.Duration, stdin string, env []string, args ...string) (string, error) {
	// The user controls what these commands print (wp-cli runs wp-config.php): keep 1 MB.
	for try := 0; ; try++ {
		out := &cappedBuffer{limit: 1 << 20}
		err := userRunIO(username, home, timeout, env, strings.NewReader(stdin), out, out, args...)
		if err == nil || try == 10 || !scopeRefused(out.String()) {
			return out.String(), err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// scopeRefused: systemd did not start the command at all, because the user's slice was just being
// stopped after the command before it. The next try starts it again.
func scopeRefused(out string) bool {
	line, _, _ := strings.Cut(out, "\n")
	return strings.HasPrefix(line, "Failed to start transient scope unit: Transaction for otono-sw-") && strings.Contains(line, "is destructive")
}

// userRunIO is userRun with streams: stdin, stdout and stderr are the caller's (an archive
// written into the home, read out of it).
func userRunIO(username, home string, timeout time.Duration, env []string, stdin io.Reader, stdout, stderr io.Writer, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := userRunCtx(ctx, username, home, env, stdin, stdout, stderr, func(int) {}, args...)
	if ctx.Err() != nil {
		return fmt.Errorf("%w after %s", errRunTimeout, timeout)
	}
	return err
}

// userRunCtx is userRunIO that ends when ctx ends; started gets the process id of the command.
func userRunCtx(ctx context.Context, username, home string, env []string, stdin io.Reader, stdout, stderr io.Writer, started func(pid int), args ...string) error {
	// Never root or a system user, whatever the caller checked: usernameRE also matches "root".
	account, _, err := panelUser(username)
	if err != nil {
		return err
	}
	env = append([]string{"HOME=" + home, "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"}, env...)
	// A scope cannot take PrivateTmp: point temp files at the account's own ~/tmp.
	if info, err := os.Stat(filepath.Join(home, "tmp")); err == nil && info.IsDir() {
		env = append(env, "TMPDIR="+filepath.Join(home, "tmp"))
	}
	full := append([]string{"/usr/sbin/runuser", "-u", username, "--",
		// The agent's UMask=0077 would make the user's new files unreadable by the web server.
		"/bin/sh", "-c", `umask 022 && exec "$@"`, "otono-run"}, args...)
	return scopeRunCtx(ctx, []string{"--slice=user-" + account.Uid + ".slice"}, home, env, stdin, stdout, stderr, started, full...)
}

var errRunTimeout = errors.New("timed out")

// scopeRun runs a command in a systemd scope of its own, in the slice and with the limits
// that options name; at the timeout the whole scope is killed (errRunTimeout).
func scopeRun(options []string, dir string, timeout time.Duration, env []string, stdin io.Reader, stdout, stderr io.Writer, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := scopeRunCtx(ctx, options, dir, env, stdin, stdout, stderr, func(int) {}, args...)
	if ctx.Err() != nil {
		return fmt.Errorf("%w after %s", errRunTimeout, timeout)
	}
	return err
}

// stopCutCommands ends what an earlier agent left running: its job already failed, and the next one of
// the same account must not work on the same files or database at the same time.
func stopCutCommands() {
	_, _ = runFor(20*time.Second, "systemctl", "kill", "--signal=SIGKILL", "otono-sw-*.scope")
}

// scopeRunCtx is scopeRun that ends, with everything in the scope, when ctx ends. started gets
// the process group of the command.
func scopeRunCtx(ctx context.Context, options []string, dir string, env []string, stdin io.Reader, stdout, stderr io.Writer, started func(pgid int), args ...string) error {
	suffix, err := randomSecret()
	if err != nil {
		return err
	}
	scope := "otono-sw-" + suffix[:12] + ".scope"
	// Without a description systemd writes the whole command line, scripts included, to the journal.
	full := append([]string{"--scope", "--quiet", "--collect", "--unit=" + scope, "--description=Otono Panel command"}, options...)
	cmd := exec.CommandContext(ctx, "systemd-run", append(append(full, "--"), args...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		_ = exec.Command("systemctl", "kill", "--signal=SIGKILL", scope).Run()
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 5 * time.Second
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	started(cmd.Process.Pid)
	return cmd.Wait()
}

// cappedBuffer keeps the first limit bytes written to it and drops the rest.
type cappedBuffer struct {
	buf   []byte
	limit int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.limit - len(c.buf); room > 0 {
		if len(p) > room {
			c.buf = append(c.buf, p[:room]...)
		} else {
			c.buf = append(c.buf, p...)
		}
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string { return string(c.buf) }

// accountPath checks username/home and returns home/rel; rel must stay inside the home.
func accountPath(payload map[string]any, key string) (string, string, string, error) {
	username := str(payload, "username")
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil || !usernameRE.MatchString(username) {
		return "", "", "", errors.New("invalid account")
	}
	if err := panelUserHome(username, home); err != nil {
		return "", "", "", err
	}
	if !accountActive(username) {
		return "", "", "", errors.New("the account is suspended")
	}
	rel := strings.Trim(strings.TrimSpace(str(payload, key)), "/")
	if rel == "" || !appRootRE.MatchString(rel) || strings.Contains(rel, "..") {
		return "", "", "", fmt.Errorf("invalid %s", key)
	}
	abs := filepath.Join(home, filepath.Clean(rel))
	if !strings.HasPrefix(abs, home+"/") {
		return "", "", "", fmt.Errorf("%s escapes the home", key)
	}
	return username, home, abs, nil
}

// lockAccount allows one software operation per account; call the returned func when done.
func lockAccount(username string) (func(), error) {
	if _, busy := softwareBusy.LoadOrStore(username, true); busy {
		return nil, errors.New("another software operation is running for this account; try again when it is done")
	}
	return func() { softwareBusy.Delete(username) }, nil
}

// randomSecret returns 36 random hex characters.
func randomSecret() (string, error) {
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// createAppDatabase makes a MariaDB database and user for an app of username.
func createAppDatabase(username, prefix string) (string, string, string, error) {
	suffix, err := randomSecret()
	if err != nil {
		return "", "", "", err
	}
	name := prefix + "_" + username + "_" + suffix[:6]
	if len(name) > 64 {
		name = name[:64]
	}
	password, err := randomSecret()
	if err != nil {
		return "", "", "", err
	}
	// The database first, on its own: when the name exists already, nothing is dropped.
	s, err := defaultDBServer()
	if err == nil {
		err = createDatabaseOn(s, name)
	}
	if err != nil {
		return "", "", "", fmt.Errorf("database: %w", err)
	}
	err = claimDatabase(s, name, name)
	if err == nil {
		account := "'" + name + "'@'" + s.userHost() + "'"
		_, err = s.script("", fmt.Sprintf("CREATE USER %s IDENTIFIED BY '%s'; GRANT ALL PRIVILEGES ON %s TO %s;", account, password, grantDB(name), account))
	}
	if err != nil {
		dropAppDatabase(name)
		return "", "", "", fmt.Errorf("database user: %w", err)
	}
	return name, name, password, nil
}

// dropAppDatabase undoes createAppDatabase after a failed install.
func dropAppDatabase(name string) {
	if dbIdentRE.MatchString(name) {
		dropNewDatabase(name, name)
	}
}

// wpDatabaseTLS makes WordPress talk TLS to its database server, or stop when its database is
// local again. WordPress has no setting for a CA certificate: with a CA of its own the connection
// is encrypted, but the server's certificate is not checked.
func wpDatabaseTLS(s *dbServer, wp func(args ...string) error) error {
	args := []string{"config", "delete", "MYSQL_CLIENT_FLAGS", "--type=constant"}
	if s != nil && s.TLS {
		flags := "MYSQLI_CLIENT_SSL"
		if s.CA {
			flags += " | MYSQLI_CLIENT_SSL_DONT_VERIFY_SERVER_CERT"
		}
		args = []string{"config", "set", "MYSQL_CLIENT_FLAGS", flags, "--raw", "--type=constant"}
	}
	if err := wp(args...); err != nil && args[1] == "set" { // nothing to delete is fine
		return fmt.Errorf("wp config: %w", err)
	}
	return nil
}

// emptyTarget creates dir as the user, and refuses one that already has files. The page that a new
// account starts with does not count.
func emptyTarget(username, home, dir string) error {
	if entries, err := os.ReadDir(dir); err == nil && len(entries) == 1 && dir == filepath.Join(home, "public_html") {
		removePlaceholder(username, home)
	}
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return errors.New("the target folder is not empty")
	}
	if out, err := userRun(username, home, 30*time.Second, "", nil, "/usr/bin/mkdir", "-p", "--", dir); err != nil {
		return fmt.Errorf("target folder: %s", strings.TrimSpace(out))
	}
	return nil
}

// siteURL is the address of a folder under public_html of domain.
func siteURL(scheme, domain, home, dir string) string {
	rel := strings.TrimPrefix(strings.TrimPrefix(dir, home+"/"), "public_html")
	return scheme + "://" + domain + strings.TrimSuffix("/"+strings.TrimPrefix(rel, "/"), "/") + "/"
}

// webReadable lets the web server read an app folder, as it reads any uploaded site; the home (0710
// and an ACL, host_isolation.go) keeps other accounts out. Not through the web server's group: a
// restore writes as the user, who cannot give a file to that group, and pictures then answer 403.
func webReadable(username, home, dir string) error {
	const script = `cd -- "$1" && chmod -R u+rwX,go+rX . && { [ ! -f wp-config.php ] || chmod 600 wp-config.php; }`
	if out, err := userRun(username, home, 2*time.Minute, "", nil, "/bin/bash", "-c", script, "bash", dir); err != nil {
		return errors.New(lastLines(out, 2))
	}
	return nil
}

// openDirNoFollow opens dir (below home) one component at a time with O_NOFOLLOW, so
// a symlink the user swaps into the path fails instead of leading root elsewhere.
// Pass the result as ExtraFiles[0] and act on /dev/fd/3/. instead of the path.
func openDirNoFollow(home, dir string) (*os.File, error) {
	rel, err := filepath.Rel(home, dir)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return nil, errors.New("invalid folder")
	}
	fd, err := syscall.Open(home, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(rel, "/") {
		next, err := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		syscall.Close(fd)
		if err != nil {
			return nil, fmt.Errorf("folder %s: %w", rel, err)
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), dir), nil
}

// ---- WordPress ----

// wordpressManage is the "wordpress.manage" operation: status, update or a staging copy.
func wordpressManage(payload map[string]any) (map[string]any, error) {
	s, err := wpSiteOf(payload)
	if err != nil {
		return nil, err
	}
	action := str(payload, "action")
	if action != "status" { // status only reads: it does not wait for, or block, a running job
		unlock, err := lockAccount(s.username)
		if err != nil {
			return nil, err
		}
		defer unlock()
	}
	switch action {
	case "status":
		result := map[string]any{}
		// 4 calls within otonod's 60 s write timeout.
		if out, err := s.wp(false, 10*time.Second, "core", "version"); err == nil {
			result["version"] = strings.TrimSpace(out)
		}
		lists := map[string][]string{
			"coreUpdates": {"core", "check-update", "--format=json"},
			"plugins":     {"plugin", "list", "--format=json", "--fields=name,status,version,update,update_version"},
			"themes":      {"theme", "list", "--format=json", "--fields=name,status,version,update,update_version"},
		}
		for key, args := range lists {
			out, err := s.wp(false, 12*time.Second, args...)
			var value any = []any{}
			if err == nil {
				if start := strings.IndexAny(out, "[{"); start >= 0 {
					_ = json.Unmarshal([]byte(out[start:]), &value)
				}
			} else {
				result[key+"Error"] = lastLines(out, 2)
			}
			result[key] = value
		}
		return result, nil
	case "update":
		done := []string{}
		steps := [][]string{}
		if boolValue(payload, "core") {
			updateDB := []string{"core", "update-db"}
			if _, err := s.wp(false, 20*time.Second, "core", "is-installed", "--network"); err == nil {
				updateDB = append(updateDB, "--network") // every site of a multisite
			}
			steps = append(steps, []string{"core", "update"}, updateDB)
		}
		if boolValue(payload, "plugins") {
			steps = append(steps, []string{"plugin", "update", "--all"})
		}
		if boolValue(payload, "themes") {
			steps = append(steps, []string{"theme", "update", "--all"})
		}
		if len(steps) == 0 {
			return nil, errors.New("choose core, plugins or themes")
		}
		defer s.keepMaintenance()()
		deadline := time.Now().Add(9 * time.Minute) // inside the panel's 10-minute agent deadline
		for _, step := range steps {
			left := min(time.Until(deadline), 3*time.Minute)
			if left < 20*time.Second {
				return nil, fmt.Errorf("out of time before wp %s %s (done: %s); start the update again", step[0], step[1], strings.Join(done, ", "))
			}
			if out, err := s.wp(false, left, step...); err != nil {
				return nil, fmt.Errorf("wp %s %s: %s (done before: %s)", step[0], step[1], lastLines(out, 3), strings.Join(done, ", "))
			}
			done = append(done, step[0]+" "+step[1])
		}
		return map[string]any{"updated": done}, nil
	case "staging":
		return wordpressStaging(payload, s)
	}
	return nil, errors.New("action must be status, update or staging")
}

// wpDatabaseScript points a copied wp-config.php at the staging database. It runs as the
// user with the values in its environment, so the password is never in a command line.
const wpDatabaseScript = `<?php
$file = $argv[1] . '/wp-config.php';
$text = file_get_contents($file);
if ($text === false) { fwrite(STDERR, "wp-config.php is not readable\n"); exit(1); }
foreach (['DB_NAME', 'DB_USER', 'DB_PASSWORD', 'DB_HOST'] as $key) {
	$value = getenv('OTONO_' . $key);
	$count = 0;
	$pattern = '/define\(\s*([\'"])' . $key . '\1\s*,\s*([\'"]).*?\2\s*\)/s';
	$text = preg_replace_callback($pattern, function () use ($key, $value) { return "define( '" . $key . "', " . var_export($value, true) . " )"; }, $text, 1, $count);
	if ($count !== 1) { fwrite(STDERR, "$key is not set in wp-config.php the usual way\n"); exit(1); }
}
if (file_put_contents($file, $text) === false) { fwrite(STDERR, "wp-config.php is not writable\n"); exit(1); }
`

// wpRewriteScript points the WordPress rules of a copied .htaccess at the copy's folder; with the
// old folder they would send every page address to the original site.
const wpRewriteScript = `<?php
list( , $file, $old, $new ) = $argv;
$text = is_file( $file ) ? file_get_contents( $file ) : false;
if ( $text === false ) { exit( 0 ); }
$next = preg_replace_callback( '/# BEGIN WordPress.*?# END WordPress/s', function ( $block ) use ( $old, $new ) {
	return str_replace( array( "RewriteBase $old\n", "RewriteRule . {$old}index.php" ), array( "RewriteBase $new\n", "RewriteRule . {$new}index.php" ), $block[0] );
}, $text );
if ( $next !== null && $next !== $text && file_put_contents( $file, $next ) === false ) { fwrite( STDERR, ".htaccess is not writable\n" ); exit( 1 ); }
`

// wordpressStaging copies a WordPress site (files and database) to another folder of the
// account, below the document root (targetRoot) of one of its domains, and points the copy at
// its own address. A staging copy is not indexed; a clone (payload clone) keeps the setting.
// All steps fit in 9 minutes, inside the panel's 10-minute agent deadline.
func wordpressStaging(payload map[string]any, live wpSite) (map[string]any, error) {
	username, home, source := live.username, live.home, live.path
	deadline := time.Now().Add(9 * time.Minute)
	budget := func(max time.Duration) time.Duration {
		if left := time.Until(deadline); left < max {
			return left
		}
		return max
	}
	_, _, target, err := accountPath(payload, "target")
	if err != nil {
		return nil, err
	}
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	_, _, targetRoot, err := accountPath(payload, "targetRoot")
	if err != nil {
		return nil, err
	}
	if target != targetRoot && !strings.HasPrefix(target, targetRoot+"/") {
		return nil, errors.New("the folder of the copy must be inside the folder of its domain")
	}
	if target == source || strings.HasPrefix(source, target+"/") {
		return nil, errors.New("the staging folder cannot contain the site")
	}
	info, err := live.info(40*time.Second, false)
	if err != nil {
		return nil, err
	}
	if info.Multisite {
		return nil, errWPMultisite
	}
	if live.config() != filepath.Join(source, "wp-config.php") {
		return nil, errors.New("wp-config.php is in the folder above the site: move it into the site's folder first")
	}
	content := "wp-content"
	for _, name := range wpFolderConstants {
		folder, err := live.folderConstant(name)
		if err != nil {
			return nil, err
		}
		if name == "WP_CONTENT_DIR" && folder != "" {
			content = folder
		}
	}
	if info, err := os.Lstat(target); err == nil && !info.IsDir() { // a link would put the copy elsewhere
		return nil, errors.New("the folder of the copy is a link or a file")
	}
	if err := emptyTarget(username, home, target); err != nil {
		return nil, err
	}
	liveURL := strings.TrimRight(info.SiteURL, "/")
	// 300: wpInfo cuts a longer one, and the cut address would replace nothing.
	if len(liveURL) >= 300 || !strings.HasPrefix(liveURL, "http://") && !strings.HasPrefix(liveURL, "https://") {
		return nil, errors.New("the site address could not be read")
	}
	scheme := "http"
	if strings.HasPrefix(liveURL, "https://") {
		scheme = "https"
	}
	if want := str(payload, "scheme"); want == "http" || want == "https" {
		scheme = want
	}
	folder := strings.Trim(strings.TrimPrefix(target, targetRoot), "/")
	stagingURL := strings.TrimSuffix(scheme+"://"+domain+"/"+folder, "/")
	clone := live // the copy runs on the PHP of its own domain
	clone.deadline = deadline
	clone.path, clone.php = target, wpPHP(str(payload, "targetPhpVersion"), str(payload, "targetEngine"))
	// On failure the copied files go too: they would point at the live database.
	// The folder itself stays: it may be the document root of a domain.
	cleanFiles := func() {
		_, _ = userRun(username, home, time.Minute, "", nil, "/usr/bin/find", target, "-mindepth", "1", "-delete")
	}

	// Files: rsync as the user; a staging folder inside the site is left out of the copy.
	// object-cache.php keeps the options in Redis or Memcached under keys that the copy would share:
	// its new address would become the live site's too. The cache plugin of the copy can make it again.
	args := []string{"/usr/bin/rsync", "-a", "--exclude=/.maintenance", "--exclude=/otono-login-*.php", "--exclude=/" + content + "/object-cache.php", "--exclude=/" + content + "/cache/"}
	if strings.HasPrefix(target, source+"/") {
		args = append(args, "--exclude=/"+strings.TrimPrefix(target, source+"/")+"/")
	}
	jobStep(payload, "copying the files")
	args = append(args, source+"/", target+"/")
	if out, err := userRun(username, home, budget(5*time.Minute), "", nil, args...); err != nil {
		cleanFiles()
		return nil, fmt.Errorf("copy files: %s", lastLines(out, 3))
	}

	dbName, dbUser, dbPassword, err := createAppDatabase(username, "wpstg")
	if err != nil {
		cleanFiles()
		return nil, err
	}
	fail := func(err error) (map[string]any, error) { dropAppDatabase(dbName); cleanFiles(); return nil, err }
	// A link out of the copy (uploads kept elsewhere) would let the copy change the live site's files.
	linksOut := `root=$(readlink -f -- "$1") || exit 1; find "$1" -type l -print0 | while IFS= read -r -d "" l; do case "$(readlink -m -- "$l")/" in "$root"/*) ;; *) echo "$l"; break ;; esac; done`
	if out, err := userRun(username, home, budget(time.Minute), "", nil, "/bin/bash", "-c", linksOut, "bash", target); err != nil || strings.TrimSpace(out) != "" {
		return fail(fmt.Errorf("the site has a link to a folder outside it, which the copy would share: %s", wpText(strings.TrimPrefix(lastLines(out, 1), target+"/"), 200)))
	}
	newServer, err := serverOf(dbName)
	if err != nil {
		return fail(err)
	}
	liveDB, err := live.wp(false, 30*time.Second, "config", "get", "DB_NAME")
	if err != nil {
		return fail(fmt.Errorf("site database: %w", err))
	}
	liveServer, err := serverOf(strings.TrimSpace(lastLines(liveDB, 1)))
	if err != nil {
		return fail(err)
	}
	dbEnv := []string{"OTONO_DB_NAME=" + dbName, "OTONO_DB_USER=" + dbUser, "OTONO_DB_PASSWORD=" + dbPassword, "OTONO_DB_HOST=" + newServer.appHost()}
	if out, err := userRun(username, home, 30*time.Second, wpDatabaseScript, dbEnv, clone.php, "--", target); err != nil {
		return fail(fmt.Errorf("staging config: %s", lastLines(out, 2)))
	}
	if newServer != nil || liveServer != nil { // both local: flags of the customer's own stay
		if err := wpDatabaseTLS(newServer, func(args ...string) error {
			_, err := clone.wp(false, 30*time.Second, args...)
			return err
		}); err != nil {
			return fail(err)
		}
	}
	// Database: exported with the live site's own credentials and loaded with the staging
	// user's, as the account user, so the dump can only reach the new database.
	jobStep(payload, "copying the database")
	copyDB := `set -o pipefail; path=$1; tls=$2; php=$3; wp=$4; shift 4; "$php" "$wp" --path="$path" --skip-plugins --skip-themes db export - $tls | MYSQL_PWD="$OTONO_DB_PASSWORD" /usr/bin/mariadb --no-defaults "$@" -u "$OTONO_DB_USER" "$OTONO_DB_NAME"`
	copyArgs := append([]string{"/bin/bash", "-c", copyDB, "bash", source, strings.Join(liveServer.tlsArgs(), " "), live.php, wpBinary}, newServer.appArgs()...)
	if out, err := userRun(username, home, budget(3*time.Minute), "", append(dbEnv, "WP_CLI_CACHE_DIR="+filepath.Join(home, ".wp-cli-cache")), copyArgs...); err != nil {
		return fail(fmt.Errorf("copy database: %s", lastLines(out, 3)))
	}
	// A full path in wp-config.php still names the original's folder. Before the first command that
	// starts WordPress: it would load the original's object-cache.php.
	for _, name := range wpFolderConstants {
		if _, err := clone.folderConstant(name); err != nil {
			return fail(err)
		}
	}
	// Addresses fixed in wp-config.php win over the database: they must name the copy before
	// anything opens it. A debug log of the live site would otherwise get the copy's errors too.
	for _, name := range []string{"WP_HOME", "WP_SITEURL"} {
		if _, err := clone.wp(false, 10*time.Second, "config", "has", name, "--type=constant"); err == nil {
			if _, err := clone.wp(false, 10*time.Second, "config", "set", name, stagingURL, "--type=constant"); err != nil {
				return fail(fmt.Errorf("address in wp-config.php: %w", err))
			}
		}
	}
	if info.Debug {
		if _, err := clone.wp(false, 10*time.Second, "config", "set", "WP_DEBUG", "false", "--raw", "--type=constant"); err != nil {
			return fail(fmt.Errorf("debug mode of the copy: %w", err))
		}
	}
	// The copy must really use the new database before anything is rewritten: a config that
	// takes DB_NAME from elsewhere would point the search-replace at the live site.
	if out, err := clone.wp(false, 30*time.Second, "eval", "echo DB_NAME;"); err != nil || strings.TrimSpace(lastLines(out, 1)) != dbName {
		return fail(errors.New("the copy does not use its own database (wp-config.php sets the database in an unusual way); nothing was changed on the live site"))
	}
	jobStep(payload, "changing the addresses")
	if _, err := clone.wp(false, budget(3*time.Minute), "search-replace", liveURL, stagingURL, "--all-tables-with-prefix", "--skip-columns=guid", "--quiet"); err != nil {
		return fail(fmt.Errorf("address change: %w", err))
	}
	if err := clone.script(30*time.Second, map[string]any{"action": "moved", "url": stagingURL, "from": source}, &struct{}{}); err != nil {
		return fail(fmt.Errorf("address change: %w", err))
	}
	liveFolder := "/"
	if u, err := url.Parse(liveURL); err == nil {
		liveFolder = strings.TrimSuffix(u.Path, "/") + "/"
	}
	if out, err := userRun(username, home, 15*time.Second, wpRewriteScript, nil, clone.php, "--", filepath.Join(target, ".htaccess"), liveFolder, strings.TrimSuffix("/"+folder, "/")+"/"); err != nil {
		return fail(fmt.Errorf("rewrite rules: %s", lastLines(out, 2)))
	}
	if !boolValue(payload, "clone") {
		_, _ = clone.wp(false, 30*time.Second, "option", "update", "blog_public", "0")
	}
	if err := webReadable(username, home, target); err != nil {
		return fail(fmt.Errorf("staging permissions: %w", err))
	}
	return map[string]any{"url": stagingURL + "/", "dbName": dbName, "dbUser": dbUser, "path": strings.TrimPrefix(target, home+"/")}, nil
}

// ---- catalog apps ----

// catalogInstall downloads an app archive, checks its SHA-256, unpacks it as the user and
// creates a database. The app's own web installer finishes the setup.
func catalogInstall(payload map[string]any) (map[string]any, error) {
	username, home, target, err := accountPath(payload, "path")
	if err != nil {
		return nil, err
	}
	if target != home+"/public_html" && !strings.HasPrefix(target, home+"/public_html/") {
		return nil, errors.New("the folder must be inside public_html")
	}
	source := str(payload, "url")
	sum := strings.ToLower(str(payload, "sha256"))
	strip := intValue(payload, "strip", 0)
	appName := str(payload, "appName")
	if !strings.HasPrefix(source, "https://") || strings.ContainsAny(source, " \r\n") {
		return nil, errors.New("the download address must be https")
	}
	if !sha256RE.MatchString(sum) {
		return nil, errors.New("the catalog entry has no valid SHA-256")
	}
	if strip < 0 || strip > 3 {
		return nil, errors.New("invalid strip count")
	}
	if !appNameRE.MatchString(appName) {
		return nil, errors.New("invalid app name")
	}
	unlock, err := lockAccount(username)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := emptyTarget(username, home, target); err != nil {
		return nil, err
	}
	installed := false
	// A failed install leaves the folder empty, as it was: the folder itself stays, since
	// it may be public_html. target is absolute, so find cannot read it as an option.
	defer func() {
		if !installed {
			_, _ = userRun(username, home, time.Minute, "", nil, "/usr/bin/find", target, "-mindepth", "1", "-delete")
		}
	}()

	archive, err := os.CreateTemp("/var/tmp", "otono-catalog-*.tar.gz")
	if err != nil {
		return nil, err
	}
	defer os.Remove(archive.Name())
	// 4 + 3 minutes (download, unpack) stay inside the panel's 10-minute agent call.
	client := &http.Client{Timeout: 4 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) > 5 {
			return errors.New("the download redirects away from https")
		}
		return nil
	}}
	req, err := http.NewRequest(http.MethodGet, source, nil)
	if err != nil {
		archive.Close()
		return nil, err
	}
	// Without this Go asks for gzip and transparently unpacks a .tar.gz served with
	// Content-Encoding: gzip, so the checksum would be taken over the wrong bytes.
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		archive.Close()
		return nil, fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		archive.Close()
		return nil, fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(archive, hash), io.LimitReader(resp.Body, 300<<20+1))
	if cerr := archive.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	if written > 300<<20 {
		return nil, errors.New("the archive is larger than 300 MB")
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != sum {
		return nil, fmt.Errorf("checksum mismatch: the archive is not the pinned release (got %s)", got)
	}
	uid, gid := fileOwner(username)
	if err := os.Chown(archive.Name(), uid, gid); err != nil {
		return nil, err
	}
	if out, err := userRun(username, home, 3*time.Minute, "", nil, "/usr/bin/tar", "-xzf", archive.Name(), fmt.Sprintf("--strip-components=%d", strip), "--no-same-permissions", "-C", target); err != nil {
		return nil, fmt.Errorf("unpack: %s", lastLines(out, 3))
	}
	// .htaccess may not turn on FollowSymLinks (it would serve symlinks to other accounts'
	// files); the owner-checked form does the same for the app's own links.
	if _, err := os.Lstat(filepath.Join(target, ".htaccess")); err == nil {
		_, _ = userRun(username, home, 20*time.Second, "", nil, "/usr/bin/sed", "-i", "-E", `s/([-+ ])FollowSymLinks\b/\1SymLinksIfOwnerMatch/I`, filepath.Join(target, ".htaccess"))
	}
	if err := webReadable(username, home, target); err != nil {
		return nil, fmt.Errorf("permissions: %w", err)
	}
	result := map[string]any{"path": strings.TrimPrefix(target, home+"/"), "url": siteURL("http", str(payload, "domain"), home, target)}
	if boolValue(payload, "database") {
		dbName, dbUser, dbPassword, err := createAppDatabase(username, "app")
		if err != nil {
			return nil, err
		}
		// The web installer needs these: a 0600 file in the home, written as the user.
		file := filepath.Join(home, "otono-"+appName+"-database.txt")
		s, err := serverOf(dbName)
		if err != nil {
			return nil, err
		}
		text := fmt.Sprintf("Database: %s\nUser: %s\nPassword: %s\nHost: %s\n", dbName, dbUser, dbPassword, s.appHost())
		if s != nil && s.TLS {
			text += "Encryption: TLS, CA certificate " + s.caFile() + "\n"
		}
		if out, err := userRun(username, home, 30*time.Second, text, nil, "/bin/sh", "-c", `umask 077 && cat > "$1"`, "sh", file); err != nil {
			dropAppDatabase(dbName)
			return nil, fmt.Errorf("credentials file: %s", strings.TrimSpace(out))
		}
		result["dbName"], result["dbUser"], result["credentialsFile"] = dbName, dbUser, strings.TrimPrefix(file, home+"/")
	}
	installed = true
	return result, nil
}

// ---- Perl modules and PEAR packages ----

// softwareModules is the "software.modules" operation: Perl modules and PEAR packages of an account.
func softwareModules(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil || !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	if !accountActive(username) {
		return nil, errors.New("the account is suspended")
	}
	kind, action, name := str(payload, "kind"), str(payload, "action"), str(payload, "name")
	if action != "list" {
		if (kind == "perl" && !perlModuleRE.MatchString(name)) || (kind == "pear" && !pearPackageRE.MatchString(name)) || len(name) > 128 {
			return nil, errors.New("invalid module name")
		}
		unlock, err := lockAccount(username)
		if err != nil {
			return nil, err
		}
		defer unlock()
	}
	switch kind {
	case "perl":
		return perlModules(username, home, action, name)
	case "pear":
		return pearPackages(username, home, action, name)
	}
	return nil, errors.New("kind must be perl or pear")
}

// perlModules manages modules in ~/perl5 with cpanm (tests skipped to stay within time).
func perlModules(username, home, action, name string) (map[string]any, error) {
	local := filepath.Join(home, "perl5")
	switch action {
	case "list":
		// Read as the user: the files are the user's, and root must not open them.
		modules := []map[string]any{}
		out, _ := userRun(username, home, 20*time.Second, "", nil, "/usr/bin/find", filepath.Join(local, "lib", "perl5"), "-mindepth", "4", "-maxdepth", "4", "-path", "*/.meta/*/install.json", "-type", "f", "-size", "-64k", "-exec", "/usr/bin/cat", "{}", "+")
		decoder := json.NewDecoder(strings.NewReader(out))
		for len(modules) < 2000 {
			var meta struct{ Name, Version, Dist string }
			if decoder.Decode(&meta) != nil {
				break
			}
			if meta.Name != "" {
				modules = append(modules, map[string]any{"name": meta.Name, "version": meta.Version, "dist": meta.Dist})
			}
		}
		_, err := os.Stat("/usr/bin/cpanm")
		return map[string]any{"modules": modules, "installed": err == nil, "libPath": "~/perl5/lib/perl5"}, nil
	case "install", "uninstall":
		started := time.Now()
		if err := ensureTool("/usr/bin/cpanm", "perl-App-cpanminus"); err != nil {
			return nil, err
		}
		left := 9*time.Minute - time.Since(started) // inside the panel's 10-minute agent deadline
		if left < 2*time.Minute {
			return nil, errors.New("cpanminus was just installed; start the install again")
		}
		args := []string{"/usr/bin/cpanm", "--notest", "--quiet", "--no-lwp", "--local-lib", local}
		if action == "uninstall" {
			args = append(args, "--uninstall", "--force")
		}
		out, err := userRun(username, home, left, "", []string{"PERL_CPANM_HOME=" + filepath.Join(home, ".cpanm")}, append(args, "--", name)...)
		if err != nil {
			return nil, fmt.Errorf("cpanm: %s", lastLines(out, 4))
		}
		return map[string]any{"module": name, "action": action, "output": lastLines(out, 4)}, nil
	}
	return nil, errors.New("action must be list, install or uninstall")
}

// pearPackages manages PEAR packages in ~/pear, configured by ~/.pearrc.
func pearPackages(username, home, action, name string) (map[string]any, error) {
	rc := filepath.Join(home, ".pearrc")
	if action == "list" {
		if _, err := os.Stat(rc); err != nil {
			return map[string]any{"packages": []any{}, "installed": fileExists("/usr/bin/pear")}, nil
		}
	}
	started := time.Now()
	if action != "list" {
		if err := ensureTool("/usr/bin/pear", "php-pear"); err != nil {
			return nil, err
		}
	}
	if !fileExists("/usr/bin/pear") {
		return map[string]any{"packages": []any{}, "installed": false}, nil
	}
	if _, err := os.Lstat(rc); err != nil {
		if out, err := userRun(username, home, time.Minute, "", nil, "/usr/bin/pear", "config-create", home, rc); err != nil {
			return nil, fmt.Errorf("pear config: %s", lastLines(out, 2))
		}
	}
	switch action {
	case "list":
		out, err := userRun(username, home, time.Minute, "", nil, "/usr/bin/pear", "-c", rc, "list")
		if err != nil {
			return nil, fmt.Errorf("pear: %s", lastLines(out, 2))
		}
		packages := []map[string]any{}
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && pearPackageRE.MatchString(fields[0]) && fields[0] != "PACKAGE" && fields[0] != "Installed" && fields[0] != "INSTALLED" && fields[1] != "" && fields[1][0] >= '0' && fields[1][0] <= '9' {
				packages = append(packages, map[string]any{"name": fields[0], "version": fields[1], "state": fields[2]})
			}
		}
		return map[string]any{"packages": packages, "installed": true, "includePath": "~/pear/php"}, nil
	case "install", "uninstall":
		left := 9*time.Minute - time.Since(started)
		if left < 2*time.Minute {
			return nil, errors.New("PEAR was just installed; start the install again")
		}
		out, err := userRun(username, home, left, "", nil, "/usr/bin/pear", "-c", rc, action, name)
		if err != nil || strings.Contains(out, "ERROR") || strings.Contains(out, "failed") {
			return nil, fmt.Errorf("pear: %s", lastLines(out, 4))
		}
		return map[string]any{"package": name, "action": action, "output": lastLines(out, 4)}, nil
	}
	return nil, errors.New("action must be list, install or uninstall")
}
