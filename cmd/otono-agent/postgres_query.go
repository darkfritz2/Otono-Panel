package main

// Tables and queries of a PostgreSQL database, for the panel's own page (docs/DATABASES.md).
//
// A customer's SQL never runs as the postgres superuser: from there "RESET ROLE" would open every
// database. psql runs as the account's system user and signs in as the role of the same name
// ("peer", PostgreSQL's default for local connections), which is a member of the account's
// database owners and nothing else.

import (
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	pgRoleComment = "Otono Panel: queries of this account"
	pgMaxSQL      = 64 << 10 // it travels in the environment
	pgMaxRows     = 500
)

// pgQueryScript hands the SQL to the server as it is: \gexec sends a value, psql does not read it
// for its own commands (\! would be a shell, \copy a file). Before that it names its backend on
// stderr, so that a query that outlives psql can be ended. printenv: \getenv needs version 15.
const pgQueryScript = "SELECT pg_catalog.pg_backend_pid() AS pid \\gset\n\\warn " + pgBackendMark + ":pid\n\\set q `printenv OTONO_SQL`\nSELECT :'q' \\gexec\n"

// pgUserComment marks the user of a customer's database, as pgRoleComment does an account's role.
const pgUserComment = "Otono Panel: user of one database"

const pgBackendMark = "OTONO_BACKEND "

const pgTablesSQL = `SELECT n.nspname AS "schema", c.relname AS "name",
CASE c.relkind WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized view' WHEN 'f' THEN 'foreign table' ELSE 'table' END AS "kind",
pg_total_relation_size(c.oid) AS "bytes", GREATEST(c.reltuples,0)::bigint AS "rows"
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE c.relkind IN ('r','p','v','m','f') AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg\_%'
ORDER BY 1,2 LIMIT 500`

var pgRoleMu sync.Mutex

// pgAdmin runs the panel's own statements as the superuser; pgAsUser runs psql as the account.
// Variables, so that a test without PostgreSQL replaces them.
var (
	pgAdmin = func(sql string) (string, error) {
		cmd := exec.Command("runuser", "-u", "postgres", "--", "psql", "-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1")
		cmd.Dir = "/"
		// Up to version 14 every role may make a function in "public"; a superuser must not call it.
		cmd.Env = append(os.Environ(), "PGOPTIONS=-c search_path=pg_catalog")
		cmd.Stdin = strings.NewReader(sql)
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	pgAsUser = func(username, home string, env []string, args ...string) (stdout, stderr string, err error) {
		out, errOut := &cappedBuffer{limit: 1 << 20}, &cappedBuffer{limit: 16 << 10}
		err = userRunIO(username, home, 40*time.Second, env, strings.NewReader(pgQueryScript), out, errOut, args...)
		return out.String(), errOut.String(), err
	}
)

// pgRun runs the panel's own statements when only the outcome matters.
func pgRun(sql string) error {
	if out, err := pgAdmin(sql); err != nil {
		return fmt.Errorf("postgresql: %s", pgMessage(out))
	}
	return nil
}

// pgOwnedBy: the database exists. It fails when its owner is another role than the panel's record
// says, or a role that is no customer database's (a superuser, an account's query role).
func pgOwnedBy(name, role string) (there bool, err error) {
	if !pgName(name) || !pgName(role) {
		return false, errors.New("invalid database or username")
	}
	out, err := pgAdmin(`SELECT r.rolname||' '||(r.rolsuper OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls OR COALESCE(shobj_description(r.oid,'pg_authid'),'')='` + pgRoleComment + `') FROM pg_database d JOIN pg_roles r ON r.oid=d.datdba WHERE d.datname='` + name + `';`)
	switch {
	case err != nil:
		return false, fmt.Errorf("postgresql: %s", pgMessage(out))
	case out == "":
		return false, nil
	case out != role+" false":
		return true, errors.New("the owner of this database is not the user the panel made for it")
	}
	return true, nil
}

// pgDatabaseList reads a payload's [{name, username}].
func pgDatabaseList(raw any) (map[string]string, error) {
	list, _ := raw.([]any)
	owners := map[string]string{}
	for _, item := range list {
		db, _ := item.(map[string]any)
		if !pgName(str(db, "name")) || !pgName(str(db, "username")) {
			return nil, errors.New("invalid database")
		}
		owners[str(db, "name")] = str(db, "username")
	}
	return owners, nil
}

// postgresQuery is the op postgres.query {username, homeDir, name, databases: [{name, username}],
// panelDatabases: [name], sql}. databases are all PostgreSQL databases of the account,
// panelDatabases those of every account; without sql the answer is the tables.
func postgresQuery(payload map[string]any) (map[string]any, error) {
	username, name, sql := str(payload, "username"), str(payload, "name"), str(payload, "sql")
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil || !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	if len(sql) > pgMaxSQL || !utf8.ValidString(sql) || strings.ContainsRune(sql, 0) {
		return nil, errors.New("the query is too long or not valid text (64 KB at most)")
	}
	if sql == "" {
		sql = pgTablesSQL
	}
	if !fileExists("/usr/bin/psql") || !fileExists("/usr/bin/postgres") {
		return nil, errors.New("PostgreSQL is not installed on this server")
	}
	owners, err := pgDatabaseList(payload["databases"])
	if err != nil {
		return nil, err
	}
	if owners[name] == "" {
		return nil, errors.New("this database is not the account's")
	}
	if err := pgAccountRole(username, name, owners, stringList(payload["panelDatabases"])); err != nil {
		return nil, err
	}
	return pgRunQuery(username, home, name, sql)
}

// pgRunQuery runs the account's SQL as the account.
func pgRunQuery(username, home, name, sql string) (map[string]any, error) {
	// The limits stop an honest mistake. A query that lifts its own is cut after 40 seconds, with
	// its client, and prlimit keeps a huge result from filling the server's memory.
	env := []string{"OTONO_SQL=" + sql, "PGOPTIONS=-c statement_timeout=30s", "PGCLIENTENCODING=UTF8", "PGCONNECT_TIMEOUT=10"}
	stdout, stderr, err := pgAsUser(username, home, env, "prlimit", "--as=536870912", "psql", "-X", "--csv", "-v", "ON_ERROR_STOP=1", "-P", "null=NULL", "-U", username, "-d", name, "-f", "-")
	stderr, backend := pgBackend(stderr)
	if err != nil {
		if backend > 0 { // the server goes on with a query whose psql is gone
			_ = pgRun(fmt.Sprintf("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid=%d AND usename='%s';", backend, username))
		}
		if errors.Is(err, errRunTimeout) {
			return nil, errors.New("the query took too long and was stopped")
		}
		if strings.Contains(stderr, "Peer authentication failed") || strings.Contains(stderr, "no pg_hba.conf entry") {
			return nil, errors.New("PostgreSQL does not let the account's system user sign in: pg_hba.conf needs its standard line \"local all all peer\"")
		}
		if text := pgMessage(stderr); text != "" {
			return nil, errors.New(text)
		}
		return nil, fmt.Errorf("the query failed: %w", err)
	}
	columns, rows, more := pgTable(stdout)
	return map[string]any{"columns": columns, "rows": rows, "truncated": more, "notice": pgMessage(stderr)}, nil
}

// pgBackend takes pgQueryScript's line out of psql's messages. The first one counts: the query's
// own messages come after it.
func pgBackend(stderr string) (rest string, pid int) {
	before, after, found := strings.Cut(stderr, pgBackendMark)
	if !found {
		return stderr, 0
	}
	number, after, _ := strings.Cut(after, "\n")
	pid, _ = strconv.Atoi(strings.TrimSpace(number))
	return before + after, pid
}

// pgName: a name that can be a customer's, in a statement about something that may exist already.
func pgName(name string) bool {
	return databaseIdent(name) && len(name) <= 63 && name != "postgres" && name != "template0" && name != "template1"
}

// pgNewName: a name for something new. PostgreSQL refuses roles that start with pg_.
func pgNewName(name string) bool { return pgName(name) && !strings.HasPrefix(name, "pg_") }

// pgCloseSQL takes the right to connect from PUBLIC. PostgreSQL gives it to every role.
func pgCloseSQL(databases []string) string {
	return `SELECT format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC', datname) FROM pg_database WHERE datname IN ('` + strings.Join(databases, "','") + `') AND (datacl IS NULL OR datacl::text LIKE '%{=%' OR datacl::text LIKE '%,=%') \gexec`
}

func pgMarkUser(role string) string {
	return fmt.Sprintf(`COMMENT ON ROLE "%s" IS '%s';`, role, pgUserComment)
}

// pgDropLeftUser drops the user of a database that is gone already: an earlier deletion stopped
// between the two. Only a role the panel marked as such, and none that still owns a database.
func pgDropLeftUser(role string) error {
	out, err := pgAdmin(`SELECT 1 FROM pg_roles r WHERE r.rolname='` + role + `' AND COALESCE(shobj_description(r.oid,'pg_authid'),'')='` + pgUserComment + `' AND NOT EXISTS (SELECT 1 FROM pg_database d WHERE d.datdba=r.oid);`)
	if err != nil {
		return fmt.Errorf("postgresql: %s", pgMessage(out))
	}
	if out != "1" {
		return nil
	}
	return pgRun(fmt.Sprintf(`DROP ROLE "%s";`, role))
}

// pgOtherRoles takes databases away from the query role of every account but username: after
// Convert Addon Domain they are another account's. after ends open sessions and runs when the rest
// is committed, so that none comes back.
func pgOtherRoles(username string, owners map[string]string) (sql []string, after string) {
	dbs, roles := []string{}, []string{}
	for db, owner := range owners {
		dbs, roles = append(dbs, "'"+db+"'"), append(roles, "'"+owner+"'")
	}
	in := strings.Join(dbs, ",")
	other := ` AND u.rolname<>'` + username + `' AND COALESCE(shobj_description(u.oid,'pg_authid'),'')='` + pgRoleComment + `'`
	return []string{
		`SELECT format('REVOKE %I FROM %I', g.rolname, u.rolname) FROM pg_auth_members m JOIN pg_roles g ON g.oid=m.roleid JOIN pg_roles u ON u.oid=m.member WHERE g.rolname IN (` + strings.Join(roles, ",") + `)` + other + ` \gexec`,
		`SELECT format('ALTER ROLE %I IN DATABASE %I RESET ALL', u.rolname, d.datname) FROM pg_db_role_setting s JOIN pg_roles u ON u.oid=s.setrole JOIN pg_database d ON d.oid=s.setdatabase WHERE d.datname IN (` + in + `)` + other + ` \gexec`,
		// What it gave itself while it acted as the owner.
		`SELECT DISTINCT format('REVOKE ALL ON DATABASE %I FROM %I CASCADE', d.datname, u.rolname) FROM pg_database d CROSS JOIN LATERAL aclexplode(d.datacl) a JOIN pg_roles u ON u.oid=a.grantee WHERE d.datname IN (` + in + `)` + other + ` \gexec`,
	}, `SELECT pg_terminate_backend(a.pid) FROM pg_stat_activity a JOIN pg_roles u ON u.oid=a.usesysid WHERE a.datname IN (` + in + `)` + other + `;`
}

// postgresRelease is the op postgres.release {username, databases: [{name, username}]}: the databases
// belong to the account username now, and no other account's query role may open them.
func postgresRelease(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	owners, err := pgDatabaseList(payload["databases"])
	if err != nil || !usernameRE.MatchString(username) || len(owners) == 0 {
		return nil, errors.New("invalid account or database")
	}
	pgRoleMu.Lock()
	defer pgRoleMu.Unlock()
	sql, after := pgOtherRoles(username, owners)
	names := []string{}
	for db := range owners {
		names = append(names, db)
	}
	sql = append(sql, pgCloseSQL(names))
	if err := pgRun("BEGIN;\n" + strings.Join(sql, "\n") + "\nCOMMIT;\n" + after); err != nil {
		return nil, err
	}
	return map[string]any{"released": len(owners)}, nil
}

// pgAccountRole makes the account's role and sets what it may open: exactly these owners' databases.
// panel are the databases the panel made, for every account.
func pgAccountRole(username, name string, owners map[string]string, panel []string) error {
	pgRoleMu.Lock()
	defer pgRoleMu.Unlock()
	if !pgNewName(username) {
		return errors.New("this account name cannot be a PostgreSQL role")
	}
	ask := func(what, sql string) (string, error) {
		out, err := pgAdmin(sql)
		if err != nil {
			return "", fmt.Errorf("%s: %s", what, pgMessage(out))
		}
		return out, nil
	}
	// The panel's records against the server's: a name that changed hands must not open.
	names, roles := []string{}, []string{}
	for db, owner := range owners {
		names, roles = append(names, "'"+db+"'"), append(roles, "'"+owner+"'")
	}
	out, err := ask("PostgreSQL does not answer", `SELECT d.datname||' '||r.rolname||' '||(r.rolsuper OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls) FROM pg_database d JOIN pg_roles r ON r.oid=d.datdba WHERE d.datname IN (`+strings.Join(names, ",")+`);`)
	if err != nil {
		return err
	}
	found := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[2] != "false" || owners[f[0]] != f[1] {
			continue
		}
		found[f[0]] = f[1]
	}
	if found[name] == "" {
		return errors.New("this database is not there, or its owner is not the one the panel made")
	}
	// A role of this name that the panel did not make belongs to somebody else.
	out, err = ask("role", `SELECT COALESCE(shobj_description(oid,'pg_authid'),'')||'|'||(rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls) FROM pg_roles WHERE rolname='`+username+`';`)
	if err != nil {
		return err
	}
	sql := []string{"BEGIN;"}
	switch out {
	case "":
		sql = append(sql, fmt.Sprintf(`CREATE ROLE "%s" LOGIN CONNECTION LIMIT 5;`, username), fmt.Sprintf(`COMMENT ON ROLE "%s" IS '%s';`, username, pgRoleComment))
	case pgRoleComment + "|false":
	default:
		return errors.New("PostgreSQL has a role named " + username + " that the panel did not make")
	}
	closed := []string{name}
	for _, db := range panel {
		if pgName(db) {
			closed = append(closed, db)
		}
	}
	others, after := pgOtherRoles(username, found)
	sql = append(sql, others...)
	sql = append(sql,
		// Rights on databases that are no longer this account's.
		fmt.Sprintf(`SELECT format('REVOKE %%I FROM %%I', g.rolname, u.rolname) FROM pg_auth_members m JOIN pg_roles g ON g.oid=m.roleid JOIN pg_roles u ON u.oid=m.member WHERE u.rolname='%s' AND g.rolname NOT IN (%s) \gexec`, username, strings.Join(roles, ",")),
		// Until now only owners could sign in; the account roles must not see another account's tables. A database that the panel
		// did not make keeps the rights its administrator gave it.
		pgCloseSQL(closed))
	for db, owner := range found {
		sql = append(sql,
			fmt.Sprintf(`GRANT "%s" TO "%s";`, owner, username),
			// New tables belong to the database's own user, so that the app can use them.
			fmt.Sprintf(`ALTER ROLE "%s" IN DATABASE "%s" SET role = '%s';`, username, db, owner))
	}
	_, err = ask("rights", strings.Join(append(sql, "COMMIT;", after), "\n"))
	return err
}

// pgTable reads psql's CSV: the first record is the header.
func pgTable(out string) (columns []string, rows [][]string, more bool) {
	r := csv.NewReader(strings.NewReader(out))
	r.FieldsPerRecord, r.LazyQuotes = -1, true
	rows = [][]string{}
	for {
		record, err := r.Read()
		if err != nil {
			return columns, rows, more || len(out) >= 1<<20
		}
		for i, v := range record {
			record[i] = strings.ToValidUTF8(cutText(v, 2000), "?")
		}
		switch {
		case columns == nil:
			columns = record
		case len(rows) == pgMaxRows:
			return columns, rows, true
		default:
			rows = append(rows, record)
		}
	}
}

func cutText(v string, n int) string {
	if len(v) > n {
		return v[:n] + "…"
	}
	return v
}

// pgMessage is psql's message without its prefix ("psql:<stdin>:2: ERROR:  ...").
func pgMessage(text string) string {
	lines := []string{}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if strings.HasPrefix(line, "psql:") {
			if i := strings.Index(line, ": "); i > 0 && strings.HasPrefix(line, "psql:<stdin>") {
				line = line[i+2:]
			}
		}
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return strings.ToValidUTF8(cutText(strings.Join(lines, "\n"), 2000), "?")
}
