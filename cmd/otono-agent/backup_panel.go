package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The panel records of an account (sites, DNS records, mailboxes, forwarders) live in
// MariaDB, not on disk: a backup saves them in panel.json so that an account that was
// terminated can be built again from its backup. The file holds the mailboxes' password
// hashes, like mysql.sql holds the database users': root only (0600).

// writeBackupPanel writes the worker's panel records into the snapshot folder, with each
// mailbox's password hash from Dovecot's passwd-file.
func writeBackupPanel(snapshot string, panel map[string]any) error {
	if panel == nil {
		return nil
	}
	if boxes, ok := panel["mailboxes"].([]any); ok {
		for _, raw := range boxes {
			box, _ := raw.(map[string]any)
			if box == nil {
				continue
			}
			email := strings.ToLower(str(box, "email"))
			if !validMailAddress(email) {
				continue
			}
			// The passwd-file has the scheme in front ({SHA512-CRYPT}$6$...); mail.mailbox takes
			// the bare crypt hash. Anything else is left out: the restore names the mailbox
			// for a new password.
			if hash, _, _, _, ok := mailUserFields(mailUserLine(email)); ok {
				if bare := stripCryptScheme(hash); cpCryptRE.MatchString(bare) {
					box["passwordHash"] = bare
				}
			}
		}
	}
	// FTP logins: the hash from Pure-FTPd's password file, so Restore account gives back
	// the same password.
	if logins, ok := panel["ftp"].([]any); ok {
		for _, raw := range logins {
			login, _ := raw.(map[string]any)
			if login == nil {
				continue
			}
			if hash := ftpHash(str(login, "username")); hash != "" {
				login["passwordHash"] = hash
			}
		}
	}
	raw, err := json.MarshalIndent(panel, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(snapshot, "panel.json"), raw, 0600)
}

// pureFTPPasswd is the file pure-pw keeps; Pure-FTPd reads the PureDB made from it.
const pureFTPPasswd = "/etc/pure-ftpd/pureftpd.passwd"

// ftpHashRE: a crypt hash pure-pw writes (bcrypt here) or an older SHA/MD5 crypt one. No
// ":" can pass: the hash is a field of the colon-separated password file.
var ftpHashRE = regexp.MustCompile(`^\$2[aby]\$[0-9]{2}\$[./0-9A-Za-z]{53}$`)

func validFTPHash(hash string) bool {
	return ftpHashRE.MatchString(hash) || cpCryptRE.MatchString(hash)
}

// ftpHash returns a login's password hash from the Pure-FTPd password file, or "".
func ftpHash(username string) string {
	if !usernameRE.MatchString(username) && !ftpVirtualRE.MatchString(username) {
		return ""
	}
	raw, err := os.ReadFile(pureFTPPasswd)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if fields := strings.Split(line, ":"); len(fields) > 2 && fields[0] == username && validFTPHash(fields[1]) {
			return fields[1]
		}
	}
	return ""
}

// ftpSetHash puts a hash in place of a login's password in the Pure-FTPd password file
// (written to a new file, then renamed: a half-written file never holds the logins).
// The caller rebuilds the PureDB.
func ftpSetHash(username, hash string) error {
	if !validFTPHash(hash) {
		return errors.New("invalid FTP password hash")
	}
	raw, err := os.ReadFile(pureFTPPasswd)
	if err != nil {
		return err
	}
	lines := strings.Split(string(raw), "\n")
	found := false
	for i, line := range lines {
		if fields := strings.Split(line, ":"); len(fields) > 2 && fields[0] == username {
			fields[1] = hash
			lines[i] = strings.Join(fields, ":")
			found = true
		}
	}
	if !found {
		return errors.New("FTP login not in the password file")
	}
	tmp := pureFTPPasswd + ".otono-tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(lines, "\n")), 0600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, pureFTPPasswd)
}

// dnsRecordNameRE is a record name dns.apply writes into a zone file: "@", "*" or labels,
// with a trailing dot allowed (older imported rows). Wider than the API's check, so no zone
// that publishes today stops; it keeps out spaces and "$" directives.
var dnsRecordNameRE = regexp.MustCompile(`^(\*|@|[a-z0-9_*]([a-z0-9_.*-]*[a-z0-9_.])?)$`)

// stripCryptScheme removes a Dovecot {SHA512-CRYPT} or {CRYPT} prefix.
func stripCryptScheme(hash string) string {
	for _, scheme := range []string{"{SHA512-CRYPT}", "{SHA256-CRYPT}", "{MD5-CRYPT}", "{CRYPT}"} {
		if strings.HasPrefix(hash, scheme) {
			return strings.TrimPrefix(hash, scheme)
		}
	}
	return hash
}

// backupDumpNames lists the database dumps in a stored backup (folder or restic).
func backupDumpNames(username, path string) []string {
	var dumps []string
	if ref, isRestic := readResticRef(path); isRestic {
		stage, _ := resticBrowse(username, ref.Snapshot, filepath.Join(ref.Stage, "mysql"), -1)
		for _, it := range stage {
			dumps = append(dumps, it["name"].(string))
		}
	} else {
		entries, _ := os.ReadDir(filepath.Join(path, "mysql"))
		for _, e := range entries {
			if e.Type().IsRegular() {
				dumps = append(dumps, e.Name())
			}
		}
	}
	databases := []string{}
	for _, name := range dumps {
		if db := strings.TrimSuffix(name, ".sql"); db != name && databaseIdent(db) {
			databases = append(databases, db)
		}
	}
	return databases
}

// backupPanel (op backup.panel) returns what a restore of a terminated account reads
// before it starts: the backup's panel records (empty for a backup made before
// panel.json) and the names of its database dumps. Only the worker calls it: the hashes
// never reach an account user.
func backupPanel(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	path, err := accountBackupPath(username, str(payload, "path"))
	if err != nil {
		return nil, err
	}
	panel := map[string]any{}
	if raw, err := os.ReadFile(filepath.Join(path, "panel.json")); err == nil {
		if err := json.Unmarshal(raw, &panel); err != nil {
			return nil, fmt.Errorf("invalid panel.json: %w", err)
		}
	}
	// Which of the account's mailboxes and FTP logins this server lacks (all of them after a
	// rebuild): the worker makes those again and leaves the others' passwords alone.
	missingMail, missingFTP := []string{}, []string{}
	for _, email := range stringList(payload["mailboxes"]) {
		if validMailAddress(email) && mailUserLine(email) == "" {
			missingMail = append(missingMail, email)
		}
	}
	for _, name := range stringList(payload["ftp"]) {
		if ftpHash(name) == "" {
			missingFTP = append(missingFTP, name)
		}
	}
	return map[string]any{"panel": panel, "databases": backupDumpNames(username, path), "missingMailboxes": missingMail, "missingFtp": missingFTP}, nil
}

// createRestoreDatabases makes the databases a recreate restore imports into. A name that
// exists already is left alone and named: a database of another account is never written.
// owned are the account's own databases (a restore over it): the dump replaces them.
func createRestoreDatabases(names, owned []string) (created, skipped []string) {
	for _, db := range names {
		if !databaseIdent(db) || cpmoveSystemSchemas[db] {
			skipped = append(skipped, db)
			continue
		}
		if slices.Contains(owned, db) && databaseExists(db) {
			created = append(created, db)
			continue
		}
		cmd := exec.Command("mysql", "-uroot")
		cmd.Stdin = strings.NewReader(fmt.Sprintf("CREATE DATABASE `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci", db))
		if err := cmd.Run(); err != nil {
			skipped = append(skipped, db)
			continue
		}
		created = append(created, db)
	}
	return created, skipped
}

// mysqlUserExists reports whether a MariaDB user of this name exists on any host.
func mysqlUserExists(user string) (bool, error) {
	if !databaseIdent(user) {
		return false, errors.New("invalid user")
	}
	out, err := exec.Command("mysql", "-uroot", "-N", "-B", "-e", fmt.Sprintf("SELECT COUNT(*) FROM mysql.user WHERE User='%s'", user)).Output()
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(out)) != "0", nil
}

// restoreGrantRE is the whole of a statement a restore may run as root: one account and at
// most its password. A second account in the list ("TO a, root@localhost IDENTIFIED BY")
// would change that one, and an uploaded archive can be edited.
var restoreGrantRE = regexp.MustCompile("^GRANT [A-Z ,]+ ON (\\*\\.\\*|`[^`]+`\\.\\*) TO (`[^`]+`@`[^`]+`|'[^'\\\\]+'@'[^'\\\\]+')" +
	`( IDENTIFIED BY PASSWORD '\*?[0-9A-Fa-f]*'| IDENTIFIED VIA [a-z0-9_]+( USING '[^'\\]*')?)?( REQUIRE (SSL|X509|NONE))?( WITH [A-Z0-9_ ]+)?;?$`)

// filterRestoreGrants keeps, from a backup's grants script, what a recreate restore may
// run as root:
//   - only users that do not exist now: a GRANT ... IDENTIFIED BY PASSWORD for a user
//     another account has would reset that user's password;
//   - only rights on the databases this restore created (dbs): a database left out because
//     another account has it must not be opened to the old user and password;
//   - USAGE ON *.* (it carries the password), only for a user that keeps a database right.
//
// One statement per line; a line it cannot read, or with a second statement, is dropped.
// userExists is mysqlUserExists (a stub in tests).
func filterRestoreGrants(script string, dbs map[string]bool, userExists func(string) (bool, error)) (kept string, users, skipped []string) {
	type grant struct{ user, stmt string }
	var usage, rights []grant
	hasRight := map[string]bool{}
	note := map[string]bool{}
	skip := func(what string) {
		if !note[what] {
			note[what] = true
			skipped = append(skipped, what)
		}
	}
	existing := map[string]bool{}
	for _, line := range strings.Split(script, "\n") {
		stmt := strings.TrimSpace(line)
		if stmt == "" || strings.HasPrefix(stmt, "--") || strings.EqualFold(stmt, "FLUSH PRIVILEGES;") {
			continue
		}
		if strings.Contains(strings.TrimSuffix(stmt, ";"), ";") {
			continue
		}
		user := grantUser(stmt)
		if user == "" {
			continue
		}
		if !restoreGrantRE.MatchString(stmt) {
			skip("a database right of " + user + " (a form the restore does not take)")
			continue
		}
		// Asked once per user, before anything runs: the script's own first GRANT creates
		// the user.
		if _, asked := existing[user]; !asked {
			exists, err := userExists(user)
			existing[user] = err != nil || exists
		}
		if existing[user] {
			skip("database user " + user + " (exists already)")
			continue
		}
		target := grantTarget(stmt)
		switch {
		case target == "*" && strings.HasPrefix(strings.ToUpper(stmt), "GRANT USAGE ON *.* TO "):
			usage = append(usage, grant{user, stmt})
		case target != "" && target != "*" && dbs[target]:
			// Written again with "_" escaped: a plain "_" is a wildcard there and would open
			// databases of other accounts with a name of the same length.
			on, to := strings.Index(strings.ToUpper(stmt), " ON "), strings.Index(strings.ToUpper(stmt), " TO ")
			rights = append(rights, grant{user, stmt[:on+4] + grantDB(target) + stmt[to:]})
			hasRight[user] = true
		case target != "" && target != "*":
			skip("rights of " + user + " on " + target + " (database not restored)")
		default:
			skip("server-wide rights of " + user)
		}
	}
	var b strings.Builder
	seen := map[string]bool{}
	for _, g := range append(usage, rights...) {
		if !hasRight[g.user] {
			continue
		}
		b.WriteString(g.stmt + "\n")
		if !seen[g.user] {
			seen[g.user] = true
			users = append(users, g.user)
		}
	}
	if b.Len() == 0 {
		return "", nil, skipped
	}
	return b.String() + "FLUSH PRIVILEGES;\n", users, skipped
}

// grantsScript repairs the grants of backups made without --raw: "\\_" for "\_" names a database
// that does not exist, so the restored site could not reach its own.
func grantsScript(script string) string {
	return strings.ReplaceAll(script, `\\_`, `\_`)
}

// grantTarget returns the database of "GRANT ... ON `db`.* TO ...": "*" for *.*, "" when
// the statement is not that shape (a table or routine grant, a role).
func grantTarget(stmt string) string {
	upper := strings.ToUpper(stmt)
	on := strings.Index(upper, " ON ")
	to := strings.Index(upper, " TO ")
	if on < 0 || to < on {
		return ""
	}
	obj := strings.TrimSpace(stmt[on+4 : to])
	if obj == "*.*" {
		return "*"
	}
	if !strings.HasPrefix(obj, "`") || !strings.HasSuffix(obj, "`.*") {
		return ""
	}
	db := strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(obj, "`"), "`.*"), `\_`, "_")
	if !databaseIdent(db) {
		return ""
	}
	return db
}

// grantUser returns the user of a "GRANT ... TO `user`@`host`" statement, or "".
func grantUser(stmt string) string {
	if !strings.HasPrefix(strings.ToUpper(stmt), "GRANT ") {
		return ""
	}
	i := strings.Index(stmt, " TO ")
	if i < 0 {
		return ""
	}
	rest := strings.TrimSpace(stmt[i+4:])
	if rest == "" || (rest[0] != '`' && rest[0] != '\'') {
		return ""
	}
	end := strings.IndexByte(rest[1:], rest[0])
	if end < 0 {
		return ""
	}
	user := rest[1 : end+1]
	if !databaseIdent(user) {
		return ""
	}
	return user
}

// databaseUsersOf maps each database to a user that has rights on it (mysql.db).
func databaseUsersOf(dbs []string) map[string]any {
	users := map[string]any{}
	for _, db := range dbs {
		if !databaseIdent(db) {
			continue
		}
		out, err := exec.Command("mysql", "-uroot", "-N", "-B", "-e", fmt.Sprintf("SELECT User FROM mysql.db WHERE Db IN ('%s','%s') ORDER BY User LIMIT 1", db, strings.ReplaceAll(db, "_", `\\_`))).Output()
		if user := strings.TrimSpace(string(out)); err == nil && databaseIdent(user) {
			users[db] = user
		}
	}
	return users
}

// restoredMailboxes lists the mailboxes whose maildirs a restore put back, for a backup
// without panel.json: ~/mail/<domain>/<local> (listed as the user) and
// /var/vmail/<domain>/<local>, for the account's domains only.
func restoredMailboxes(username, home string, domains map[string]bool) []any {
	seen := map[string]bool{}
	boxes := []any{}
	add := func(domain, local string) {
		email := strings.ToLower(local + "@" + domain)
		if !validMailAddress(email) || seen[email] {
			return
		}
		seen[email] = true
		boxes = append(boxes, map[string]any{"email": email})
	}
	for domain := range domains {
		if out, err := userRun(username, home, time.Minute, "", nil, "find", filepath.Join(home, "mail", domain), "-mindepth", "1", "-maxdepth", "1", "-type", "d", "-printf", "%f\n"); err == nil {
			for _, local := range strings.Fields(out) {
				add(domain, local)
			}
		}
		if entries, err := os.ReadDir(filepath.Join("/var/vmail", domain)); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					add(domain, e.Name())
				}
			}
		}
	}
	return boxes
}
