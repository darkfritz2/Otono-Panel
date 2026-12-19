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
	"os/exec"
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
// for its own commands (\! would be a shell, \copy a file).
const pgQueryScript = "\\getenv q OTONO_SQL\nSELECT :'q' \\gexec\n"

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

// postgresQuery is the op postgres.query {username, homeDir, name, databases: [{name, username}], sql}.
// databases are all PostgreSQL databases of the account; without sql the answer is the tables.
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
	list, _ := payload["databases"].([]any)
	owners := map[string]string{}
	for _, item := range list {
		db, _ := item.(map[string]any)
		if !pgName(str(db, "name")) || !pgName(str(db, "username")) {
			return nil, errors.New("invalid database")
		}
		owners[str(db, "name")] = str(db, "username")
	}
	if owners[name] == "" {
		return nil, errors.New("this database is not the account's")
	}
	if err := pgAccountRole(username, name, owners); err != nil {
		return nil, err
	}
	// The limits stop an honest mistake. A query that lifts its own is cut after 40 seconds, with
	// its client, and prlimit keeps a huge result from filling the server's memory.
	env := []string{"OTONO_SQL=" + sql, "PGOPTIONS=-c statement_timeout=30s -c client_connection_check_interval=5s", "PGCLIENTENCODING=UTF8", "PGCONNECT_TIMEOUT=10"}
	stdout, stderr, err := pgAsUser(username, home, env, "prlimit", "--as=536870912", "psql", "-X", "--csv", "-v", "ON_ERROR_STOP=1", "-P", "null=NULL", "-U", username, "-d", name, "-f", "-")
	if err != nil {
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

func pgName(name string) bool {
	return databaseIdent(name) && len(name) <= 63 && name != "postgres" && !strings.HasPrefix(name, "template") && !strings.HasPrefix(name, "pg_")
}

// pgAccountRole makes the account's role and sets what it may open: exactly these owners' databases.
func pgAccountRole(username, name string, owners map[string]string) error {
	pgRoleMu.Lock()
	defer pgRoleMu.Unlock()
	if !pgName(username) {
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
	found := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[2] != "false" || owners[f[0]] != f[1] {
			continue
		}
		found[f[0]] = true
	}
	if !found[name] {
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
	sql = append(sql,
		// Rights on databases that are no longer this account's.
		fmt.Sprintf(`SELECT format('REVOKE %%I FROM %%I', g.rolname, u.rolname) FROM pg_auth_members m JOIN pg_roles g ON g.oid=m.roleid JOIN pg_roles u ON u.oid=m.member WHERE u.rolname='%s' AND g.rolname NOT IN (%s) \gexec`, username, strings.Join(roles, ",")),
		// PostgreSQL lets every role connect to every database. Until now only owners could sign
		// in; the account roles must not see another account's tables.
		`SELECT format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC', datname) FROM pg_database WHERE NOT datistemplate AND datname<>'postgres' AND (datacl IS NULL OR datacl::text LIKE '%{=%' OR datacl::text LIKE '%,=%') \gexec`)
	for db := range found {
		sql = append(sql,
			fmt.Sprintf(`GRANT "%s" TO "%s";`, owners[db], username),
			// New tables belong to the database's own user, so that the app can use them.
			fmt.Sprintf(`ALTER ROLE "%s" IN DATABASE "%s" SET role = '%s';`, username, db, owners[db]))
	}
	_, err = ask("rights", strings.Join(append(sql, "COMMIT;"), "\n"))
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
