// More database users, chosen privileges, and renaming, checking and repairing a MariaDB database.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// dbPrivileges are the rights a customer may hand out on a database, each with its column in
// mysql.db. GRANT OPTION is not one of them: the panel gives rights out.
var dbPrivileges = []struct{ name, column string }{
	{"SELECT", "Select_priv"}, {"INSERT", "Insert_priv"}, {"UPDATE", "Update_priv"}, {"DELETE", "Delete_priv"},
	{"CREATE", "Create_priv"}, {"DROP", "Drop_priv"}, {"INDEX", "Index_priv"}, {"ALTER", "Alter_priv"},
	{"REFERENCES", "References_priv"}, {"CREATE TEMPORARY TABLES", "Create_tmp_table_priv"}, {"LOCK TABLES", "Lock_tables_priv"},
	{"CREATE VIEW", "Create_view_priv"}, {"SHOW VIEW", "Show_view_priv"}, {"CREATE ROUTINE", "Create_routine_priv"},
	{"ALTER ROUTINE", "Alter_routine_priv"}, {"EXECUTE", "Execute_priv"}, {"EVENT", "Event_priv"}, {"TRIGGER", "Trigger_priv"},
}

// dbGrant is the rights of one user@host on one database.
type dbGrant struct {
	user, host, pattern string // pattern: the name as mysql.db has it, "_" escaped or not
	privileges          []string
}

// grants reads who has rights on these databases of one server.
func (s *dbServer) grants(databases []string) ([]dbGrant, error) {
	if len(databases) == 0 {
		return nil, nil
	}
	names := []string{}
	for _, db := range databases {
		if !databaseIdent(db) {
			return nil, errors.New("invalid database name")
		}
		names = append(names, "'"+db+"'")
	}
	columns := []string{}
	for _, p := range dbPrivileges {
		columns = append(columns, fmt.Sprintf("IF(%s='Y','%s',NULL)", p.column, p.name))
	}
	rows, err := s.query("mysql", "SELECT User,Host,Db,CONCAT_WS(',',"+strings.Join(columns, ",")+") FROM mysql.db WHERE REPLACE(Db,'\\\\','') IN ("+strings.Join(names, ",")+") ORDER BY User,Host;")
	if err != nil {
		return nil, err
	}
	out := []dbGrant{}
	for _, r := range rows {
		if len(r) == 4 && r[3] != "" {
			out = append(out, dbGrant{r[0], r[1], r[2], strings.Split(r[3], ",")})
		}
	}
	return out, nil
}

// privilegeList is the checked text for GRANT. Every right there is becomes ALL PRIVILEGES.
func privilegeList(wanted []string) (string, error) {
	picked := []string{}
	for _, p := range dbPrivileges {
		for _, w := range wanted {
			if strings.EqualFold(strings.TrimSpace(w), p.name) {
				picked = append(picked, p.name)
				break
			}
		}
	}
	if len(picked) != len(wanted) {
		return "", errors.New("unknown database privilege")
	}
	if len(picked) == len(dbPrivileges) {
		return "ALL PRIVILEGES", nil
	}
	return strings.Join(picked, ", "), nil
}

// databaseUsers is the op database.users: the rights on the databases, by user. A user with the
// same rights from several hosts is one entry.
func databaseUsers(payload map[string]any) (map[string]any, error) {
	groups, err := groupByServer(stringList(payload["databases"]))
	if err != nil {
		return nil, err
	}
	grants := []dbGrant{}
	for _, g := range groups {
		more, err := g.server.grants(g.names)
		if err != nil {
			return nil, err
		}
		grants = append(grants, more...)
	}
	out := map[string]map[string][]string{}
	for _, g := range grants {
		if out[g.user] == nil {
			out[g.user] = map[string][]string{}
		}
		out[g.user][strings.ReplaceAll(g.pattern, `\`, "")] = g.privileges
	}
	all := []string{}
	for _, p := range dbPrivileges {
		all = append(all, p.name)
	}
	return map[string]any{"grants": out, "privileges": all}, nil
}

// setDBUserPassword changes a user's password on every server and for every host it has.
func setDBUserPassword(user, password string) error {
	servers, err := userServers(user)
	if err != nil {
		return err
	}
	scripts := map[*dbServer]string{}
	for _, s := range servers { // all of them are asked before the first one changes
		hosts, err := s.userHosts(user)
		if err != nil {
			return err
		}
		for _, host := range hosts {
			scripts[s] += fmt.Sprintf("ALTER USER '%s'@'%s' IDENTIFIED BY '%s';\n", user, host, password)
		}
	}
	if len(scripts) == 0 {
		return errors.New("the database user does not exist")
	}
	for s, script := range scripts {
		if _, err := s.script("", script); err != nil {
			return err
		}
	}
	return nil
}

// userHosts are the hosts a user exists for on one server.
func (s *dbServer) userHosts(user string) ([]string, error) {
	rows, err := s.query("", fmt.Sprintf("SELECT Host FROM mysql.user WHERE User='%s' ORDER BY Host;", user))
	if err != nil {
		return nil, err
	}
	hosts := []string{}
	for _, r := range rows {
		if !databaseHost(r[0]) {
			return nil, errors.New("unexpected host of a database user")
		}
		hosts = append(hosts, r[0])
	}
	return hosts, nil
}

// databaseUser is the op database.user. action create or password (username, password), or grant
// (username, name, privileges: an empty list takes every right on that database away).
func databaseUser(payload map[string]any) (map[string]any, error) {
	user, password := str(payload, "username"), str(payload, "password")
	if !databaseIdent(user) || systemDBUsers[user] { // never root's or a service's password
		return nil, errors.New("invalid database username")
	}
	switch str(payload, "action") {
	case "create", "password":
		if len(password) < 12 || strings.ContainsAny(password, "\r\n'\\") {
			return nil, errors.New("invalid database password")
		}
		if str(payload, "action") == "create" {
			// No IF NOT EXISTS: an existing user may be another account's or a service's. It starts
			// here and goes to another server with its first right on a database there.
			_, err := localDB.script("", fmt.Sprintf("CREATE USER '%s'@'localhost' IDENTIFIED BY '%s';", user, password))
			return map[string]any{"username": user}, err
		}
		return map[string]any{"username": user}, setDBUserPassword(user, password)
	case "grant":
		name := str(payload, "name")
		if !databaseIdent(name) || !detectDBAllowed(name) {
			return nil, errors.New("invalid database name")
		}
		wanted := stringList(payload["privileges"])
		privileges, err := privilegeList(wanted)
		if err != nil {
			return nil, err
		}
		s, err := serverOf(name)
		if err != nil {
			return nil, err
		}
		// A user of this name that is not recorded for that server is somebody else's there:
		// copyDBUser refuses then.
		hosts := []string{}
		ours, err := dbUserRecorded(s, user)
		if err == nil && ours {
			hosts, err = s.userHosts(user)
		}
		if err != nil {
			return nil, err
		}
		if len(hosts) == 0 {
			if len(wanted) == 0 {
				grants, err := s.grants([]string{name})
				if err != nil {
					return nil, err
				}
				if slices.ContainsFunc(grants, func(g dbGrant) bool { return g.user == user }) {
					return nil, errors.New("the rights stay: the panel has no record that it made the user " + user + " on the database's server; take them away there")
				}
				return map[string]any{"username": user, "name": name}, nil // no rights there either
			}
			if err := copyDBUser(s, user); err != nil {
				return nil, err
			}
			hosts = []string{s.userHost()}
		}
		grants, err := s.grants([]string{name})
		if err != nil {
			return nil, err
		}
		script := ""
		for _, g := range grants {
			if g.user == user {
				script += revokeSQL(g)
			}
		}
		if len(wanted) > 0 {
			for _, host := range hosts {
				script += fmt.Sprintf("GRANT %s ON %s TO '%s'@'%s';\n", privileges, grantDB(name), user, host)
			}
		}
		_, err = s.script("", script)
		return map[string]any{"username": user, "name": name}, err
	}
	return nil, errors.New("invalid action")
}

func revokeSQL(g dbGrant) string {
	return fmt.Sprintf("REVOKE ALL PRIVILEGES ON %s.* FROM '%s'@'%s';\n", sqlIdent(g.pattern), g.user, g.host)
}

// grantsSafe: names of users and hosts that go back into SQL text.
func grantsSafe(grants []dbGrant) error {
	for _, g := range grants {
		if strings.ContainsAny(g.user+g.host, "'\\\x00\n") {
			return errors.New("a database user has a name the panel cannot handle")
		}
	}
	return nil
}

// dbProgram is a view, trigger, routine or event: its statement, and the sql_mode, character set,
// collation and (an event's) time zone it was made in. Texts in it are read and compared in those.
type dbProgram struct{ kind, name, mode, charset, collation, zone, create string }

// session is the SQL that sets what a program is made in. The statement itself is sent in utf8mb4,
// which loses no character; literals in it get the collation they had.
func (p dbProgram) session() string {
	text := "SET NAMES utf8mb4;\nSET SESSION time_zone=DEFAULT;\n"
	if dbCollationRE.MatchString(p.collation) {
		text += "SET SESSION collation_connection='" + p.collation + "';\n"
	}
	if dbZoneRE.MatchString(p.zone) {
		text += "SET SESSION time_zone='" + p.zone + "';\n"
	}
	return text + "SET SESSION sql_mode='" + strings.ReplaceAll(p.mode, "'", "") + "';\n"
}

var (
	dbCollationRE = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	dbZoneRE      = regexp.MustCompile(`^[A-Za-z0-9_+:/-]{1,64}$`)
)

// dbPrograms reads everything of a database that is not a table, or only these kinds of it. RENAME TABLE
// moves none of it.
func dbPrograms(s *dbServer, db string, kinds ...string) ([]dbProgram, error) {
	out := []dbProgram{}
	for _, k := range []struct {
		kind, list   string
		mode, create int // columns of SHOW CREATE
	}{
		{"PROCEDURE", "SELECT ROUTINE_NAME FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='%s' AND ROUTINE_TYPE='PROCEDURE'", 1, 2},
		{"FUNCTION", "SELECT ROUTINE_NAME FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='%s' AND ROUTINE_TYPE='FUNCTION'", 1, 2},
		{"PACKAGE", "SELECT ROUTINE_NAME FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='%s' AND ROUTINE_TYPE='PACKAGE'", 1, 2},
		{"PACKAGE BODY", "SELECT ROUTINE_NAME FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='%s' AND ROUTINE_TYPE='PACKAGE BODY'", 1, 2},
		{"VIEW", "SELECT TABLE_NAME FROM information_schema.VIEWS WHERE TABLE_SCHEMA='%s'", -1, 1},
		{"TRIGGER", "SELECT TRIGGER_NAME FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='%s' ORDER BY EVENT_OBJECT_TABLE,ACTION_ORDER", 1, 2},
		{"EVENT", "SELECT EVENT_NAME FROM information_schema.EVENTS WHERE EVENT_SCHEMA='%s'", 1, 3},
	} {
		if len(kinds) > 0 && !slices.Contains(kinds, k.kind) {
			continue
		}
		rows, err := s.query("", "SET NAMES utf8mb4; "+fmt.Sprintf(k.list, db)+";")
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			// In the database itself, so the statement does not name it.
			shown, err := s.query(db, "SET NAMES utf8mb4; SHOW CREATE "+k.kind+" "+sqlIdent(r[0])+";")
			if err != nil {
				return nil, err
			}
			if len(shown) != 1 || len(shown[0]) <= k.create+2 || !strings.HasPrefix(shown[0][k.create], "CREATE ") {
				return nil, fmt.Errorf("cannot read the definition of %s %s", strings.ToLower(k.kind), r[0])
			}
			p := dbProgram{kind: k.kind, name: r[0], create: shown[0][k.create], charset: shown[0][k.create+1], collation: shown[0][k.create+2]}
			if k.kind == "EVENT" {
				p.zone = shown[0][2]
			}
			if k.mode > 0 {
				p.mode = shown[0][k.mode]
			}
			out = append(out, p)
		}
	}
	return out, nil
}

// createPrograms makes them in db. One may need another (a view on a view), so what fails is tried
// again as long as something else succeeds.
//
// They are made as the administrator, because a program keeps its own definer. The mariadb client
// lets the server run several statements of one text, and a customer's body can hide a second one from
// the server it was made on (a comment for newer versions), so each goes through a connection that
// takes one statement only.
func createPrograms(s *dbServer, db string, programs []dbProgram) error {
	if len(programs) == 0 {
		return nil
	}
	pool, err := s.open(db)
	if err != nil {
		return err
	}
	defer pool.Close()
	ctx := context.Background()
	conn, err := pool.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	for len(programs) > 0 {
		var failed []dbProgram
		var last error
		for _, p := range programs {
			for _, statement := range append(strings.Split(strings.TrimSuffix(p.session(), ";\n"), ";\n"), p.create) {
				if _, err := conn.ExecContext(ctx, statement); err != nil {
					failed, last = append(failed, p), fmt.Errorf("%s %s: %w", strings.ToLower(p.kind), p.name, err)
					break
				}
			}
		}
		if len(failed) == len(programs) {
			return last
		}
		programs = failed
	}
	return nil
}

var renameMu sync.Mutex

// dbRenameState is what a rename changes before the tables move. It is on disk until the rename
// ended, so that one cut off by a crash can be taken back.
type dbRenameState struct {
	Name, NewName string
	Grants        [][3]string // user, host, rights
	Triggers      [][3]string // name, sql_mode, statement
}

func dbRenamePath(name string) string {
	return filepath.Join("/var/lib/otono-agent", "rename-"+name+".json")
}

func (st dbRenameState) grant(s *dbServer, db string) error {
	script := ""
	for _, g := range st.Grants {
		list, err := privilegeList(strings.Split(g[2], ","))
		if err != nil {
			return err
		}
		script += fmt.Sprintf("GRANT %s ON %s TO '%s'@'%s';\n", list, grantDB(db), g[0], g[1])
	}
	_, err := s.script("", script)
	return err
}

func (st dbRenameState) triggers() []dbProgram {
	out := []dbProgram{}
	for _, t := range st.Triggers {
		out = append(out, dbProgram{kind: "TRIGGER", name: t[0], mode: t[1], create: t[2]})
	}
	return out
}

func dbTables(s *dbServer, db string) ([][]string, error) {
	return s.query("", fmt.Sprintf("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA='%s' AND TABLE_TYPE<>'VIEW';", db))
}

func moveTables(s *dbServer, tables [][]string, from, to string) error {
	if len(tables) == 0 {
		return nil
	}
	parts := []string{}
	for _, t := range tables {
		parts = append(parts, fmt.Sprintf("%s.%s TO %s.%s", sqlIdent(from), sqlIdent(t[0]), sqlIdent(to), sqlIdent(t[0])))
	}
	_, err := s.script("", "RENAME TABLE "+strings.Join(parts, ", ")+";") // all or none
	return err
}

func dropTriggers(s *dbServer, db string, triggers []dbProgram) error {
	script := ""
	for _, p := range triggers {
		script += "DROP TRIGGER IF EXISTS " + sqlIdent(p.name) + ";\n"
	}
	_, err := s.script(db, script)
	return err
}

// undoRename takes a rename back that a crash cut off: tables, triggers and rights are in the old
// database again and the new one is gone. When the old one is gone, the rename had ended.
func undoRename(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var st dbRenameState
	if err := json.Unmarshal(raw, &st); err != nil || !databaseIdent(st.Name) || !databaseIdent(st.NewName) {
		return fmt.Errorf("%s is damaged", path)
	}
	s, err := serverOf(st.Name)
	if err != nil {
		return err
	}
	schemas, err := s.query("", fmt.Sprintf("SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME IN ('%s','%s');", st.Name, st.NewName))
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, r := range schemas {
		have[r[0]] = true
	}
	if !have[st.Name] {
		if err := forgetDatabase(st.Name); err != nil {
			return err
		}
		return os.Remove(path)
	}
	if have[st.NewName] {
		tables, err := dbTables(s, st.NewName)
		if err == nil {
			err = dropTriggers(s, st.NewName, st.triggers())
		}
		if err == nil {
			err = moveTables(s, tables, st.NewName, st.Name)
		}
		if err == nil {
			_, err = s.script("", "DROP DATABASE "+sqlIdent(st.NewName)+";")
		}
		if err != nil {
			return err
		}
	}
	if err := dropTriggers(s, st.Name, st.triggers()); err != nil {
		return err
	}
	if err := createPrograms(s, st.Name, st.triggers()); err != nil {
		return err
	}
	if err := st.grant(s, st.Name); err != nil {
		return err
	}
	if err := forgetDatabase(st.NewName); err != nil {
		return err
	}
	return os.Remove(path)
}

// undoRenames runs when the agent starts, beside its listener: a new rename waits for it (renameMu).
func undoRenames() {
	renameMu.Lock()
	defer renameMu.Unlock()
	paths, _ := filepath.Glob(dbRenamePath("*"))
	for _, path := range paths {
		var err error
		for attempt := 0; attempt < 30; attempt++ { // after a boot MariaDB may not be up yet
			if err = undoRename(path); err == nil {
				break
			}
			time.Sleep(2 * time.Second)
		}
		log.Printf("database rename %s taken back after a crash: %v", filepath.Base(path), err)
	}
}

// databaseRename is the op database.rename: {engine, name, newName}. MariaDB has no statement for
// it: the tables move to a new database (RENAME TABLE, which copies nothing) and the rest is made
// again there. Nobody may use the database meanwhile. On an error everything goes back.
func databaseRename(payload map[string]any) (map[string]any, error) {
	name, newName := str(payload, "name"), str(payload, "newName")
	if !databaseIdent(name) || !databaseIdent(newName) || !detectDBAllowed(name) || !detectDBAllowed(newName) || name == newName {
		return nil, errors.New("invalid database name")
	}
	renameMu.Lock() // a repeated job waits for the one a panel restart left running here
	defer renameMu.Unlock()
	if postgresEngine(str(payload, "engine")) {
		return nil, errNoPostgres
	}
	if fileExists(dbRenamePath(name)) {
		if err := undoRename(dbRenamePath(name)); err != nil {
			return nil, fmt.Errorf("an earlier rename of this database was cut off and cannot be taken back: %w", err)
		}
	}
	// After a rename only the new name is known: the job may run again after a panel restart.
	reg, err := readDBRegistry()
	if err != nil {
		return nil, err
	}
	if reg.Databases[name] == 0 && reg.Databases[newName] != 0 {
		return map[string]any{"name": newName}, nil
	}
	s, err := reg.at(name)
	if err != nil {
		return nil, err
	}
	schemas, err := s.query("", fmt.Sprintf("SELECT SCHEMA_NAME,DEFAULT_CHARACTER_SET_NAME,DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME IN ('%s','%s');", name, newName))
	if err != nil {
		return nil, err
	}
	if len(schemas) == 1 && schemas[0][0] == newName {
		return map[string]any{"name": newName}, nil // the job ran again after a panel restart: done already
	}
	if len(schemas) != 1 {
		return nil, errors.New("the database does not exist, or the new name is taken")
	}
	grants, err := s.grants([]string{name})
	if err == nil {
		err = grantsSafe(grants)
	}
	if err != nil {
		return nil, err
	}
	programs, err := dbPrograms(s, name)
	if err != nil {
		return nil, err
	}
	st, saved := dbRenameState{Name: name, NewName: newName}, dbRenamePath(name)
	for _, g := range grants {
		st.Grants = append(st.Grants, [3]string{g.user, g.host, strings.Join(g.privileges, ",")})
	}
	for _, p := range programs {
		if p.kind == "TRIGGER" {
			st.Triggers = append(st.Triggers, [3]string{p.name, p.mode, p.create})
		}
	}
	triggers := st.triggers()
	if err := claimDatabase(s, newName, ""); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(st)
	if err == nil {
		err = writeFileAtomic(saved, raw, 0600)
	}
	if err != nil {
		return nil, err
	}
	revoke := ""
	for _, g := range grants {
		revoke += revokeSQL(g)
	}
	if _, err := s.script("", revoke); err != nil {
		if st.grant(s, name) == nil && forgetDatabase(newName) == nil {
			_ = os.Remove(saved)
		}
		return nil, err
	}
	// The saved file stays when something is not back: the next start of the agent tries again.
	fail := func(cause error) (map[string]any, error) {
		if err := undoRename(saved); err != nil {
			cause = fmt.Errorf("%w; the database is not back as it was (%s): %v", cause, saved, err)
		}
		return nil, cause
	}
	// An open connection keeps the rights of its current database: end it.
	if busy, err := s.query("", fmt.Sprintf("SELECT ID FROM information_schema.PROCESSLIST WHERE DB='%s';", name)); err == nil {
		for _, r := range busy {
			_, _ = s.script("", "KILL "+r[0]+";")
		}
	}
	// Read after nobody can add one any more.
	tables, err := dbTables(s, name)
	if err != nil {
		return fail(err)
	}
	if !dbCollationRE.MatchString(schemas[0][1]) || !dbCollationRE.MatchString(schemas[0][2]) {
		return fail(errors.New("the character set of the database could not be read"))
	}
	if _, err := s.script("", fmt.Sprintf("CREATE DATABASE %s CHARACTER SET %s COLLATE %s;", sqlIdent(newName), schemas[0][1], schemas[0][2])); err != nil {
		return fail(err)
	}
	if err := dropTriggers(s, name, triggers); err != nil { // a table with triggers does not move
		return fail(err)
	}
	if err := moveTables(s, tables, name, newName); err != nil {
		return fail(err)
	}
	if err := createPrograms(s, newName, programs); err != nil {
		return fail(err)
	}
	if err := st.grant(s, newName); err != nil {
		return fail(err)
	}
	// A warning ends the rename, and the new database is the one in use: with the saved file left,
	// the next start of the agent would move the tables back.
	warn := func(text string) (map[string]any, error) {
		if err := os.Remove(saved); err != nil {
			return nil, err
		}
		// No row of the panel has the old name any more. In the list it would keep its server from
		// being removed; a new database of that name is refused as long as this one is there.
		if err := forgetDatabase(name); err != nil {
			text += "; the old name is still in the list of databases on other servers: " + err.Error()
		}
		return map[string]any{"name": newName, "warning": text}, nil
	}
	// Only its views, routines and events are left; they have their copy. A table would stop this.
	left, err := s.query("", fmt.Sprintf("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='%s' AND TABLE_TYPE<>'VIEW';", name))
	if err != nil || len(left) != 1 || left[0][0] != "0" {
		return warn("the old database " + name + " still holds tables and was not removed")
	}
	if _, err := s.script("", "DROP DATABASE "+sqlIdent(name)+";"); err != nil {
		return warn("the old, empty database " + name + " was not removed: " + err.Error())
	}
	if err := forgetDatabase(name); err != nil {
		return warn("the old database " + name + " was removed")
	}
	_ = os.Remove(saved)
	return map[string]any{"name": newName, "tables": len(tables)}, nil
}

// databaseRepair is the op database.repair: {name, repair}. It checks every table; with repair it
// repairs MyISAM and Aria tables and rebuilds InnoDB ones first. Only what is not OK comes back.
func databaseRepair(payload map[string]any) (map[string]any, error) {
	name := str(payload, "name")
	if !databaseIdent(name) || !detectDBAllowed(name) {
		return nil, errors.New("invalid database name")
	}
	repair, _ := payload["repair"].(bool)
	s, err := serverOf(name)
	if err != nil {
		return nil, err
	}
	rows, err := s.query("", fmt.Sprintf("SELECT TABLE_NAME,COALESCE(ENGINE,'') FROM information_schema.TABLES WHERE TABLE_SCHEMA='%s' AND TABLE_TYPE<>'VIEW' ORDER BY TABLE_NAME;", name))
	if err != nil {
		return nil, err
	}
	problems := []string{}
	run := func(verb, table string) {
		result, err := s.query("", verb+" TABLE "+sqlIdent(name)+"."+sqlIdent(table)+";")
		if err != nil {
			problems = append(problems, table+": "+err.Error())
		}
		for _, line := range result { // Table, Op, Msg_type, Msg_text
			// note: InnoDB has no OPTIMIZE, the server rebuilds the table and says so.
			if len(line) == 4 && line[2] != "note" && !strings.EqualFold(line[3], "OK") && !strings.Contains(line[3], "up to date") {
				problems = append(problems, table+": "+line[2]+": "+line[3])
			}
		}
	}
	for _, r := range rows {
		if repair {
			switch r[1] {
			case "MyISAM", "Aria", "ARCHIVE", "CSV", "": // "": too damaged to say
				run("REPAIR", r[0])
			default:
				run("OPTIMIZE", r[0])
			}
		}
		run("CHECK", r[0])
	}
	return map[string]any{"tables": len(rows), "problems": problems[:min(len(problems), 100)]}, nil
}
