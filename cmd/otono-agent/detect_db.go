package main

// Site-compromise detections, part 4: application databases (detect.db) and the
// WordPress administrator reaction (detect.wpadmin).
//
// Only databases otonod says belong to the account are read, and never as MariaDB root:
// a view or routine of the customer that is SQL SECURITY INVOKER would run with root's
// rights. The panel's own user otono_detect gets SELECT on that one schema for the length
// of the check (and UPDATE/DELETE on one table for the reaction), runs in a read-only
// session with a statement time limit, and loses the grant again. No config file of the
// site is read: the applications are found by their table names.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const detectDBDefaults = "/etc/otono/detect-mysql.cnf"

var (
	detectDBMu    sync.Mutex // one check or reaction at a time: grants are per schema
	tablePrefixRE = regexp.MustCompile(`^[A-Za-z0-9_]{0,40}$`)
	tableNameRE   = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	// wpSubsiteRE: a multisite sub-site's prefix (wp_2_); its users are in wp_users/wp_usermeta.
	wpSubsiteRE    = regexp.MustCompile(`^([A-Za-z0-9_]*_)[0-9]{1,9}_$`)
	wpCapsRE       = regexp.MustCompile(`^a:[0-9]{1,3}:\{(s:[0-9]{1,3}:"[a-z0-9_]{1,64}";b:[01];)*\}$`)
	scriptMarkerQL = `(%s LIKE '%%fromCharCode%%' OR %s LIKE '%%eval(%%' OR %s LIKE '%%atob(%%' OR %s LIKE '%%unescape(%%' OR %s LIKE '%%document.write(%%')`
)

// sqlIdent backtick-quotes a name that already passed tableNameRE or databaseIdent.
func sqlIdent(name string) string { return "`" + strings.ReplaceAll(name, "`", "``") + "`" }

// scriptLike is the WHERE part that finds an obfuscated script in column col.
func scriptLike(col string) string {
	return col + " LIKE '%<script%' AND " + fmt.Sprintf(scriptMarkerQL, col, col, col, col, col)
}

// grantDB is the GRANT target for every table of db. In a database-level grant "_" and
// "%" are wildcards: escaped, account_1 cannot also open account11.
func grantDB(db string) string {
	return sqlIdent(strings.NewReplacer("_", "\\_", "%", "\\%").Replace(db)) + ".*"
}

// detectDBAllowed reports whether db may be read by a detection: never a system, webmail
// or panel schema. The panel sends only names from account_databases; this check stops a
// stale or hostile payload from reaching the panel's own data. The names of restored
// cPanel databases need not start with the account name, so no prefix rule applies.
func detectDBAllowed(db string) bool {
	if !databaseIdent(db) {
		return false
	}
	switch db {
	case "mysql", "information_schema", "performance_schema", "sys", "roundcube", "phpmyadmin", "otono_v3", "nimbus_v3":
		return false
	}
	own, err := panelDBName() // the panel may be installed with another database name
	return err != nil || db != own
}

// detectFile is the login file of otono_detect on a server.
func (s *dbServer) detectFile() string {
	if s == nil {
		return detectDBDefaults
	}
	return filepath.Join(dbServersDir, fmt.Sprintf("detect-%d.cnf", s.ID))
}

// ensureDetectUser creates otono_detect with a random password the first time.
func ensureDetectUser(s *dbServer) error {
	if info, err := os.Lstat(s.detectFile()); err == nil && info.Mode().IsRegular() {
		// The file alone is not enough: a restored or reset MariaDB may have lost the user.
		n, err := s.count("SELECT COUNT(*) FROM mysql.user WHERE User='otono_detect' AND Host='" + s.userHost() + "';")
		if err == nil && n == 1 {
			return nil
		}
	}
	secret, err := randomSecret()
	if err != nil {
		return err
	}
	stmt := fmt.Sprintf("CREATE USER IF NOT EXISTS 'otono_detect'@'%[2]s' IDENTIFIED BY '%[1]s'; ALTER USER 'otono_detect'@'%[2]s' IDENTIFIED BY '%[1]s';", secret, s.userHost())
	if _, err := s.script("", stmt); err != nil {
		return fmt.Errorf("detection database user: %w", err)
	}
	return os.WriteFile(s.detectFile(), []byte(s.conf("otono_detect", secret)), 0600)
}

// withGrant runs fn while otono_detect holds privs on target (`db`.* or `db`.`table`).
func withGrant(db, privs, target string, fn func() error) error {
	s, err := serverOf(db)
	if err != nil {
		return err
	}
	if err := ensureDetectUser(s); err != nil {
		return err
	}
	user := "'otono_detect'@'" + s.userHost() + "';"
	if _, err := s.script("", "GRANT "+privs+" ON "+target+" TO "+user); err != nil {
		return fmt.Errorf("grant: %w", err)
	}
	defer func() {
		if _, err := s.script("", "REVOKE "+privs+" ON "+target+" FROM "+user); err != nil {
			fmt.Fprintf(os.Stderr, "detect: revoke on %s failed: %v\n", target, err)
		}
	}()
	return fn()
}

// detectQuery runs one statement as otono_detect in database db and returns the rows.
// readOnly sessions cannot change anything; every statement stops after 10 seconds.
func detectQuery(db, query string, readOnly bool) ([][]string, error) {
	s, err := serverOf(db)
	if err != nil {
		return nil, err
	}
	prefix := "SET SESSION max_statement_time=10; "
	if readOnly {
		prefix += "SET SESSION TRANSACTION READ ONLY; "
	}
	cmd := exec.Command("mariadb", s.defaultsArg(s.detectFile()), "-N", "-B", "--default-character-set=utf8mb4", "--database="+db, "-e", prefix+query)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &capped{&stdout, 4 << 20}, &capped{&stderr, 64 << 10}
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			return nil, errors.New(lastLines(stderr.String(), 2))
		}
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		return nil, errors.New("query timed out")
	}
	rows := [][]string{}
	for _, line := range strings.Split(strings.TrimRight(stdout.String(), "\n"), "\n") {
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		for i, c := range cols {
			// Batch mode escapes tab, newline and backslash in values.
			c = strings.NewReplacer(`\t`, " ", `\n`, " ", `\\`, `\`, `\0`, " ").Replace(c)
			cols[i] = cleanText(c, 300)
		}
		rows = append(rows, cols)
	}
	return rows, nil
}

// capped is a writer that keeps the first n bytes and drops the rest.
type capped struct {
	buf *bytes.Buffer
	n   int
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.n - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}

// dbApp is one application found in a database.
type dbApp struct {
	App    string `json:"app"` // wordpress, opencart, prestashop
	Prefix string `json:"prefix"`
	// UserPrefix: the prefix of the users tables when it differs (a WordPress multisite
	// sub-site, wp_2_, shares wp_users and wp_usermeta; its roles are wp_2_capabilities).
	UserPrefix string     `json:"userPrefix,omitempty"`
	Admins     [][]string `json:"admins"`   // id, login, email, registered
	URLs       []string   `json:"urls"`     // siteurl and home, or the shop's domains
	Injected   [][]string `json:"injected"` // where, id or name, sample
	Errors     []string   `json:"errors"`
	other      bool       // the tables have the names but not the columns: another application
}

// findApps finds application table sets among the base tables of a database.
func findApps(tables map[string]bool) []dbApp {
	apps := []dbApp{}
	for name := range tables {
		for _, set := range []struct {
			app, suffix string
			others      []string
		}{
			{"wordpress", "options", []string{"users", "usermeta", "posts"}},
			{"opencart", "setting", []string{"user", "user_group"}},
			{"prestashop", "configuration", []string{"employee", "shop_url"}},
		} {
			if !strings.HasSuffix(name, set.suffix) {
				continue
			}
			prefix := strings.TrimSuffix(name, set.suffix)
			ok := tablePrefixRE.MatchString(prefix)
			for _, other := range set.others {
				ok = ok && tables[prefix+other]
			}
			if ok {
				apps = append(apps, dbApp{App: set.app, Prefix: prefix})
				continue
			}
			// A multisite sub-site: its own options and posts, the network's users.
			if m := wpSubsiteRE.FindStringSubmatch(prefix); set.app == "wordpress" && m != nil && tablePrefixRE.MatchString(prefix) && tables[prefix+"posts"] &&
				!tables[prefix+"users"] && tables[m[1]+"users"] && tables[m[1]+"usermeta"] {
				apps = append(apps, dbApp{App: set.app, Prefix: prefix, UserPrefix: m[1]})
			}
		}
	}
	return apps
}

// usersPrefix is the prefix of the users tables.
func (a *dbApp) usersPrefix() string {
	if a.UserPrefix != "" {
		return a.UserPrefix
	}
	return a.Prefix
}

// scanApp runs the checks of one application. Every query only reads.
func scanApp(db string, app *dbApp) {
	t := func(name string) string { return sqlIdent(app.Prefix + name) }
	run := func(what, query string) [][]string {
		rows, err := detectQuery(db, query, true)
		if err != nil {
			app.Errors = append(app.Errors, what+": "+err.Error())
		}
		return rows
	}
	// Tables with an application's names but not its key columns belong to another program.
	// This is decided from the columns only: a content query that fails (a dropped column on
	// a compromised site) is an error that fails the database, never a reason to skip it.
	signature := map[string][2]string{
		"wordpress":  {"usermeta", "meta_key"},
		"opencart":   {"setting", "key"},
		"prestashop": {"configuration", "name"},
	}[app.App]
	cols := run("columns", "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='"+
		app.usersPrefix()+signature[0]+"' AND column_name='"+signature[1]+"'")
	if len(app.Errors) > 0 {
		return
	}
	if len(cols) != 1 || len(cols[0]) != 1 || cols[0][0] != "1" {
		app.other = true
		return
	}
	switch app.App {
	case "wordpress":
		ut := func(name string) string { return sqlIdent(app.usersPrefix() + name) }
		app.Admins = run("administrators", "SELECT u.ID, LEFT(u.user_login,60), LEFT(u.user_email,100), u.user_registered FROM "+ut("users")+" u JOIN "+ut("usermeta")+
			" m ON m.user_id=u.ID WHERE m.meta_key='"+app.Prefix+"capabilities' AND m.meta_value LIKE '%\"administrator\"%' ORDER BY u.ID LIMIT 200")
		for _, row := range run("site address", "SELECT option_name, LEFT(option_value,300) FROM "+t("options")+" WHERE option_name IN ('siteurl','home')") {
			if len(row) == 2 {
				app.URLs = append(app.URLs, row[1])
			}
		}
		for _, row := range run("options", "SELECT option_name, LEFT(option_value,200) FROM "+t("options")+" WHERE option_name NOT LIKE '\\_%transient%' AND "+scriptLike("option_value")+" LIMIT 20") {
			if len(row) == 2 {
				app.Injected = append(app.Injected, []string{"option", row[0], row[1]})
			}
		}
		for _, row := range run("posts", "SELECT ID, LEFT(post_title,100) FROM "+t("posts")+" WHERE post_status='publish' AND "+scriptLike("post_content")+" LIMIT 20") {
			if len(row) == 2 {
				app.Injected = append(app.Injected, []string{"post", row[0], row[1]})
			}
		}
	case "opencart":
		app.Admins = run("administrators", "SELECT user_id, LEFT(username,60), LEFT(email,100), date_added FROM "+t("user")+" WHERE status=1 ORDER BY user_id LIMIT 200")
		for _, row := range run("settings", "SELECT LEFT(`key`,100), LEFT(value,200) FROM "+t("setting")+" WHERE "+scriptLike("value")+" LIMIT 20") {
			if len(row) == 2 {
				app.Injected = append(app.Injected, []string{"setting", row[0], row[1]})
			}
		}
	case "prestashop":
		app.Admins = run("administrators", "SELECT id_employee, LEFT(email,100), LEFT(email,100), '' FROM "+t("employee")+" WHERE active=1 AND id_profile=1 ORDER BY id_employee LIMIT 200")
		for _, row := range run("shop address", "SELECT LEFT(domain,200), LEFT(domain_ssl,200) FROM "+t("shop_url")+" WHERE main=1") {
			app.URLs = append(app.URLs, row...)
		}
		for _, row := range run("settings", "SELECT LEFT(name,100), LEFT(value,200) FROM "+t("configuration")+" WHERE "+scriptLike("value")+" LIMIT 20") {
			if len(row) == 2 {
				app.Injected = append(app.Injected, []string{"setting", row[0], row[1]})
			}
		}
	}
}

// detectDB is the detect.db operation. Payload: databases (names the panel knows belong
// to one account). Answer: per database, the applications found and what they hold.
func detectDB(payload map[string]any) (map[string]any, error) {
	detectDBMu.Lock()
	defer detectDBMu.Unlock()
	result := map[string]any{}
	errs := map[string]string{}
	for _, db := range anyStrings(payload["databases"]) {
		if len(result)+len(errs) >= 100 {
			errs["*"] = "more than 100 databases; the rest were not checked"
			break
		}
		if !detectDBAllowed(db) {
			errs[db] = "not a database a detection may read"
			continue
		}
		var apps []dbApp
		err := withGrant(db, "SELECT", grantDB(db), func() error {
			// Only the tables the applications are found by: a database with thousands of
			// tables must not push them past the limit.
			rows, err := detectQuery(db, "SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type='BASE TABLE' AND ("+
				"table_name LIKE '%options' OR table_name LIKE '%users' OR table_name LIKE '%usermeta' OR table_name LIKE '%posts' OR "+
				"table_name LIKE '%setting' OR table_name LIKE '%user' OR table_name LIKE '%user\\_group' OR "+
				"table_name LIKE '%configuration' OR table_name LIKE '%employee' OR table_name LIKE '%shop\\_url') ORDER BY table_name LIMIT 5001", true)
			if err != nil {
				return err
			}
			if len(rows) > 5000 {
				return errors.New("too many tables to check")
			}
			tables := map[string]bool{}
			for _, row := range rows {
				if len(row) == 1 && tableNameRE.MatchString(row[0]) {
					tables[row[0]] = true
				}
			}
			apps = findApps(tables)
			if len(apps) > 20 {
				return errors.New("more than 20 applications in one database")
			}
			failed, found := []string{}, []dbApp{}
			for i := range apps {
				scanApp(db, &apps[i])
				if apps[i].other {
					continue
				}
				found = append(found, apps[i])
				for _, e := range apps[i].Errors {
					failed = append(failed, apps[i].Prefix+": "+e)
				}
			}
			apps = found
			if len(failed) > 0 {
				return errors.New(strings.Join(failed, "; "))
			}
			return nil
		})
		if err != nil {
			errs[db] = err.Error()
			continue
		}
		result[db] = apps
	}
	return map[string]any{"databases": result, "errors": errs}, nil
}

// detectWPAdmin is the detect.wpadmin operation: disable takes every role of one
// WordPress user and ends its sessions; restore puts the saved roles back, but only while
// the user still has none. Payload: database, prefix, userPrefix (a multisite sub-site),
// userId, action, capabilities. app opencart or prestashop: disable sets the user's
// status/active flag to 0, restore sets it to 1 while it is still 0 (both shops check the
// flag on every admin request, so an open session ends too).
func detectWPAdmin(payload map[string]any) (map[string]any, error) {
	db, prefix, action := str(payload, "database"), str(payload, "prefix"), str(payload, "action")
	userPrefix := str(payload, "userPrefix")
	if userPrefix == "" {
		userPrefix = prefix
	}
	userID := intValue(payload, "userId", 0)
	if !detectDBAllowed(db) || !tablePrefixRE.MatchString(prefix) || !tablePrefixRE.MatchString(userPrefix) || userID <= 0 {
		return nil, errors.New("invalid administrator")
	}
	switch app := str(payload, "app"); app {
	case "", "wordpress":
	case "opencart":
		return detectShopAdmin(db, prefix+"user", "status", "user_id", userID, action)
	case "prestashop":
		return detectShopAdmin(db, prefix+"employee", "active", "id_employee", userID, action)
	default:
		return nil, fmt.Errorf("unknown application %q", app)
	}
	detectDBMu.Lock()
	defer detectDBMu.Unlock()
	table := sqlIdent(userPrefix + "usermeta")
	where := fmt.Sprintf(" WHERE user_id=%d AND meta_key='%scapabilities'", userID, prefix)
	result := map[string]any{}
	err := withGrant(db, "SELECT, UPDATE, DELETE", sqlIdent(db)+"."+table, func() error {
		kind, err := detectQuery(db, "SELECT table_type FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='"+userPrefix+"usermeta'", true)
		if err != nil {
			return err
		}
		if len(kind) != 1 || kind[0][0] != "BASE TABLE" {
			return errors.New("the user table is not a plain table")
		}
		// cleanText caps at 300 bytes; a roles value is far shorter.
		current, err := detectQuery(db, "SELECT meta_value FROM "+table+where, true)
		if err != nil {
			return err
		}
		if len(current) != 1 {
			return errors.New("WordPress user not found")
		}
		switch action {
		case "disable":
			if current[0][0] == "a:0:{}" {
				return errors.New("the user has no roles already")
			}
			if !wpCapsRE.MatchString(current[0][0]) {
				return errors.New("unexpected roles value; change the user in WordPress instead")
			}
			_, err = detectQuery(db, "UPDATE "+table+" SET meta_value='a:0:{}'"+where+"; DELETE FROM "+table+
				fmt.Sprintf(" WHERE user_id=%d AND meta_key='session_tokens'", userID), false)
			result["capabilities"] = current[0][0]
			return err
		case "restore":
			caps := str(payload, "capabilities")
			if !wpCapsRE.MatchString(caps) {
				return errors.New("invalid saved roles")
			}
			if current[0][0] != "a:0:{}" {
				return errors.New("the user's roles were changed since; restore them in WordPress")
			}
			_, err = detectQuery(db, "UPDATE "+table+" SET meta_value=X'"+hex.EncodeToString([]byte(caps))+"'"+where, false)
			result["restored"] = true
			return err
		}
		return errors.New("action must be disable or restore")
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// detectShopAdmin turns an OpenCart user or PrestaShop employee off (flag 0) or back on
// (flag 1, only while it is still 0: a change made in the shop since is left alone).
func detectShopAdmin(db, tableName, flag, key string, userID int, action string) (map[string]any, error) {
	if !tableNameRE.MatchString(tableName) {
		return nil, errors.New("invalid table")
	}
	from, to := "1", "0"
	switch action {
	case "disable":
	case "restore":
		from, to = "0", "1"
	default:
		return nil, errors.New("action must be disable or restore")
	}
	detectDBMu.Lock()
	defer detectDBMu.Unlock()
	table := sqlIdent(tableName)
	where := fmt.Sprintf(" WHERE %s=%d", sqlIdent(key), userID)
	err := withGrant(db, "SELECT, UPDATE", sqlIdent(db)+"."+table, func() error {
		kind, err := detectQuery(db, "SELECT table_type FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='"+tableName+"'", true)
		if err != nil {
			return err
		}
		if len(kind) != 1 || kind[0][0] != "BASE TABLE" {
			return errors.New("the user table is not a plain table")
		}
		current, err := detectQuery(db, "SELECT "+sqlIdent(flag)+" FROM "+table+where, true)
		if err != nil {
			return err
		}
		if len(current) != 1 {
			return errors.New("administrator not found")
		}
		if current[0][0] != from {
			if action == "disable" {
				return errors.New("the administrator is disabled already")
			}
			return errors.New("the administrator was changed in the shop since; change it there")
		}
		_, err = detectQuery(db, "UPDATE "+table+" SET "+sqlIdent(flag)+"="+to+where, false)
		return err
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"previous": from}, nil
}
