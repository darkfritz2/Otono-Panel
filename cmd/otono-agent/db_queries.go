// Running database queries: the list, one query in full, and stopping it (docs/DATABASES.md).
//
// Query texts and database names are customer data, and texts can hold passwords: hideSecrets runs
// on every one before it leaves the agent. Who a connection belongs to is decided here, from the
// user it signed in as, both for the list and again right before a stop.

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
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dbThreadMax      = 1000 // connections of one server in a list
	dbThreadListText = 2000 // characters read for a list, of which dbThreadShown are shown
	dbThreadShown    = 300
	dbThreadFullText = 200000
)

// dbThread is one connection of a database server.
type dbThread struct {
	Engine   string `json:"engine"` // mariadb or postgres
	Server   int    `json:"server"` // 0: the local one
	ID       int64  `json:"id"`
	QueryID  string `json:"queryId"` // names the query: a connection runs many, and its id comes back after a restart
	User     string `json:"user"`
	Client   string `json:"client"`
	Database string `json:"database"`
	Command  string `json:"command"`
	State    string `json:"state"`
	Active   bool   `json:"active"`
	Seconds  int64  `json:"seconds"`
	Memory   int64  `json:"memory"`
	Rows     int64  `json:"rows"`
	Query    string `json:"query"`
	Cut      bool   `json:"cut"`
	Account  int64  `json:"account"` // 0: no account's
	System   bool   `json:"system"`  // never stopped from the panel
}

// dbThreadAccount is what an account signs in with and the databases it has.
type dbThreadAccount struct {
	ID        int64
	Users     []string // MariaDB
	Roles     []string // PostgreSQL
	Databases []string
	Owners    []string // panel users ("u12"), for their phpMyAdmin sign-ons
}

type dbThreadScope struct {
	own       bool // only the accounts' connections, for a customer
	panelUser string
	users     map[string]int64
	roles     map[string]int64
	databases map[string]int64
	reg       dbRegistry
}

// dbThreadScopeOf reads {own, panelUser, accounts}.
func dbThreadScopeOf(payload map[string]any) (*dbThreadScope, error) {
	sc := &dbThreadScope{own: boolValue(payload, "own"), panelUser: str(payload, "panelUser"), users: map[string]int64{}, roles: map[string]int64{}, databases: map[string]int64{}}
	raw, _ := json.Marshal(payload["accounts"])
	var accounts []dbThreadAccount
	if err := json.Unmarshal(raw, &accounts); err != nil || sc.panelUser == "" || sc.own && len(accounts) != 1 {
		return nil, errors.New("invalid request for the running queries")
	}
	var err error
	if sc.reg, err = readDBRegistry(); err != nil {
		return nil, err
	}
	for _, a := range accounts {
		for _, user := range a.Users {
			if dbUserRE.MatchString(user) {
				sc.users[user] = a.ID
			}
		}
		for _, role := range a.Roles {
			if pgName(role) {
				sc.roles[role] = a.ID
			}
		}
		for _, db := range a.Databases {
			if databaseIdent(db) {
				sc.databases[db] = a.ID
			}
		}
		for _, owner := range a.Owners {
			if !pmaOwnerRE.MatchString(owner) {
				continue
			}
			raw, _ := os.ReadFile(filepath.Join(pmaSSOOwners, owner)) // most never opened phpMyAdmin
			for _, line := range strings.Split(string(raw), "\n") {
				if user, _, _ := strings.Cut(line, " "); pmaSSOName(user) {
					sc.users[user] = a.ID
				}
			}
		}
	}
	return sc, nil
}

// mark sets whose connection it is and whether it may be stopped. The user decides, never the
// database alone: an administrator's phpMyAdmin is in a customer's database too.
func (sc *dbThreadScope) mark(t *dbThread, s *dbServer) {
	if t.Engine == "postgres" {
		// A role of an account's name that the panel did not make has none of its databases.
		if id := sc.roles[t.User]; id != 0 && sc.databases[t.Database] == id {
			t.Account = id
		}
		return // t.System came with the row
	}
	// On another server a user of the same name can be somebody else's, but not in our database.
	if id := sc.users[t.User]; id != 0 && (s == nil || pmaSSOName(t.User) || sc.databases[t.Database] == id && slices.Contains(sc.reg.Users[t.User], s.ID)) {
		t.Account = id
	}
	// A replica signs in as an ordinary user: its command tells.
	replication := strings.HasPrefix(t.Command, "Binlog Dump") || strings.HasPrefix(t.Command, "Slave_") || t.Command == "Daemon"
	t.System = systemDBUsers[t.User] || t.User == sc.panelUser || t.User == "roundcube" || t.User == "unauthenticated user" || replication || s != nil && t.User == s.User
}

// uses: the scope has connections on this server. A customer's request reaches no other one.
func (sc *dbThreadScope) uses(s *dbServer) bool {
	if s == nil || !sc.own {
		return true
	}
	for db := range sc.databases {
		if sc.reg.Databases[db] == s.ID {
			return true
		}
	}
	return false
}

// plain is the error a customer sees: the real one names the server and its administrator.
func (sc *dbThreadScope) plain(err error) error {
	if err == nil || !sc.own {
		return err
	}
	log.Printf("database.queries: %v", err)
	return errors.New("the database server does not answer now: try again later")
}

// secretSQLRE: words of a statement that can hold a password. post_password is a column in nearly
// every WordPress query, and is empty there.
var (
	secretSQLRE  = regexp.MustCompile(`(?i)identified|pass|pwd|secret`)
	postPassRE   = regexp.MustCompile(`(?i)post_password`)
	sqlLiteralRE = regexp.MustCompile(`['"$]|\b0[xX]`)
)

// hideSecrets hides the values of a statement that can hold a password: everything from the first
// one on. Where a value ends depends on the server's settings (backslashes, quotes in comments), and
// a wrong guess would show the password.
func hideSecrets(query string) string {
	if !secretSQLRE.MatchString(postPassRE.ReplaceAllString(query, "")) {
		return query
	}
	if at := sqlLiteralRE.FindStringIndex(query); at != nil {
		return query[:at[0]] + "… (hidden: can hold a password)"
	}
	return query
}

// text makes a query text fit to leave the agent. The panel's own are not shown at all: they hold
// its sessions and keys.
func (t *dbThread) text(panelUser string, limit int) {
	if t.User == panelUser && t.Engine == "mariadb" {
		t.Query, t.Cut = "", false
		return
	}
	t.Query = hideSecrets(strings.ToValidUTF8(t.Query, "?"))
	if r := []rune(t.Query); len(r) > limit {
		t.Query, t.Cut = string(r[:limit]), true
	}
}

// mariadbThreads lists the connections of one server, or the one named by id.
func (sc *dbThreadScope) mariadbThreads(s *dbServer, id int64, read int) ([]dbThread, error) {
	where := "ID<>CONNECTION_ID()"
	if id > 0 {
		where += fmt.Sprintf(" AND ID=%d", id)
	}
	if sc.own {
		if len(sc.users) == 0 {
			return nil, nil
		}
		names := []string{}
		for user := range sc.users { // each passed dbUserRE
			names = append(names, "'"+user+"'")
		}
		where += " AND USER IN (" + strings.Join(names, ",") + ")"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := s.scriptCtx(ctx, "", fmt.Sprintf("SELECT ID,USER,HOST,IFNULL(DB,''),COMMAND,IFNULL(TIME,0),IFNULL(STATE,''),MEMORY_USED,EXAMINED_ROWS,QUERY_ID,IFNULL(CHAR_LENGTH(INFO),0)>%[1]d,LEFT(IFNULL(INFO,''),%[1]d) FROM information_schema.PROCESSLIST WHERE %[2]s ORDER BY COMMAND IN ('Sleep','Daemon'),TIME DESC LIMIT %[3]d;", read, where, dbThreadMax+1))
	if err != nil {
		return nil, err
	}
	threads := []dbThread{}
	for _, r := range dbRows(out) {
		if len(r) != 12 {
			return nil, errors.New("unexpected answer of the database server")
		}
		t := dbThread{Engine: "mariadb", Server: s.id(), ID: atoi64(r[0]), User: r[1], Client: r[2], Database: r[3], Command: r[4], Seconds: atoi64(r[5]), State: r[6],
			Memory: atoi64(r[7]), Rows: atoi64(r[8]), QueryID: r[9], Cut: r[10] == "1", Query: r[11]}
		t.Active = t.Command != "Sleep" && t.Command != "Daemon"
		if sc.mark(&t, s); t.Account != 0 || !sc.own {
			threads = append(threads, t)
		}
	}
	return threads, nil
}

// pgThreadID names a PostgreSQL session and its query: a process id alone is used again.
const pgThreadID = `(extract(epoch FROM a.backend_start)::text||'/'||COALESCE(extract(epoch FROM a.query_start)::text,''))`

// postgresThreads is mariadbThreads for PostgreSQL. One JSON value, because a query text can hold
// whatever separates columns and rows.
func (sc *dbThreadScope) postgresThreads(id int64, read int) ([]dbThread, error) {
	where := "a.pid<>pg_backend_pid()"
	if id > 0 {
		where += fmt.Sprintf(" AND a.pid=%d", id)
	}
	if sc.own {
		if len(sc.roles) == 0 {
			return nil, nil
		}
		names := []string{}
		for role := range sc.roles { // each passed pgName
			names = append(names, "'"+role+"'")
		}
		where += " AND a.usename IN (" + strings.Join(names, ",") + ")"
	}
	// A null role is a process of the server itself.
	out, err := pgAdmin(fmt.Sprintf(`SET statement_timeout='10s';
SELECT COALESCE(json_agg(t),'[]') FROM (SELECT 'postgres' AS "engine", a.pid AS "id", %[1]s AS "queryId", COALESCE(a.usename,'') AS "user", COALESCE(host(a.client_addr),'local') AS "client", COALESCE(a.datname,'') AS "database",
COALESCE(a.state,a.backend_type,'') AS "command", COALESCE(a.wait_event_type||': '||a.wait_event,'') AS "state", COALESCE(a.state='active',false) AS "active",
GREATEST(0,COALESCE(extract(epoch FROM now()-CASE WHEN a.state='active' THEN a.query_start ELSE a.state_change END),0))::bigint AS "seconds",
CASE WHEN a.state='idle' THEN '' ELSE left(COALESCE(a.query,''),%[2]d) END AS "query", a.state<>'idle' AND length(a.query)>%[2]d AS "cut",
COALESCE(a.backend_type,'')<>'client backend' OR COALESCE(r.rolsuper OR r.rolreplication,true) AS "system"
FROM pg_stat_activity a LEFT JOIN pg_roles r ON r.oid=a.usesysid WHERE %[3]s ORDER BY COALESCE(a.state='active',false) DESC, 10 DESC LIMIT %[4]d) t;`, pgThreadID, read, where, dbThreadMax+1))
	if err != nil {
		return nil, fmt.Errorf("postgresql: %s", pgMessage(out))
	}
	var all []dbThread
	if err := json.Unmarshal([]byte(out), &all); err != nil {
		return nil, errors.New("postgresql: unexpected answer")
	}
	threads := []dbThread{}
	for _, t := range all {
		if sc.mark(&t, nil); t.Account != 0 || !sc.own {
			threads = append(threads, t)
		}
	}
	return threads, nil
}

// one reads a single connection and checks that it still is the one that was shown: {engine,
// server, id, queryId, user}.
func (sc *dbThreadScope) one(payload map[string]any) (*dbServer, dbThread, error) {
	ended := errors.New("this query has ended or the connection runs another one by now: refresh the list")
	id := int64(intValue(payload, "id", 0))
	if id <= 0 {
		return nil, dbThread{}, errors.New("invalid connection")
	}
	var s *dbServer
	var threads []dbThread
	var err error
	switch str(payload, "engine") {
	case "mariadb":
		if s, err = sc.reg.server(intValue(payload, "server", -1)); err == nil {
			if !sc.uses(s) {
				return nil, dbThread{}, ended
			}
			threads, err = sc.mariadbThreads(s, id, dbThreadFullText)
		}
	case "postgres":
		if !fileExists("/usr/bin/postgres") {
			return nil, dbThread{}, ended
		}
		threads, err = sc.postgresThreads(id, dbThreadFullText)
	default:
		err = errors.New("invalid engine")
	}
	if err != nil {
		return nil, dbThread{}, sc.plain(err)
	}
	if len(threads) != 1 || threads[0].QueryID != str(payload, "queryId") || threads[0].User != str(payload, "user") {
		return nil, dbThread{}, ended
	}
	return s, threads[0], nil
}

// databaseQueries is the op database.queries: {own, panelUser, accounts}. With an id (and the
// fields of one) it gives that query alone, in full.
func databaseQueries(payload map[string]any) (map[string]any, error) {
	sc, err := dbThreadScopeOf(payload)
	if err != nil {
		return nil, err
	}
	if payload["id"] != nil {
		_, t, err := sc.one(payload)
		if err != nil {
			return nil, err
		}
		t.text(sc.panelUser, dbThreadFullText)
		return map[string]any{"items": []dbThread{t}}, nil
	}
	lists := []func() ([]dbThread, error){func() ([]dbThread, error) { return sc.mariadbThreads(nil, 0, dbThreadListText) }}
	for i := range sc.reg.Servers {
		s := &sc.reg.Servers[i]
		if sc.uses(s) {
			lists = append(lists, func() ([]dbThread, error) { return sc.mariadbThreads(s, 0, dbThreadListText) })
		}
	}
	if fileExists("/usr/bin/postgres") {
		lists = append(lists, func() ([]dbThread, error) { return sc.postgresThreads(0, dbThreadListText) })
	}
	// At once: a server that does not answer must not hold up the others.
	found, failed := make([][]dbThread, len(lists)), make([]error, len(lists))
	var wg sync.WaitGroup
	for i, list := range lists {
		wg.Add(1)
		go func() {
			defer wg.Done()
			found[i], failed[i] = list()
		}()
	}
	wg.Wait()
	items, problems, more := []dbThread{}, []string{}, false
	for i, threads := range found {
		if failed[i] != nil {
			problems = append(problems, failed[i].Error())
		}
		if len(threads) > dbThreadMax {
			threads, more = threads[:dbThreadMax], true
		}
		for _, t := range threads {
			t.text(sc.panelUser, dbThreadShown)
			items = append(items, t)
		}
	}
	return map[string]any{"items": items, "problems": problems, "more": more}, nil
}

// databaseQueryStop is the op database.query.stop: the fields of databaseQueries with one
// connection, and action query (the connection stays) or connection.
func databaseQueryStop(payload map[string]any) (map[string]any, error) {
	action := str(payload, "action")
	if action != "query" && action != "connection" {
		return nil, errors.New("invalid action")
	}
	sc, err := dbThreadScopeOf(payload)
	if err != nil {
		return nil, err
	}
	s, t, err := sc.one(payload)
	if err != nil {
		return nil, err
	}
	if t.System {
		return nil, errors.New("this connection belongs to the panel or the database server itself: it is not stopped from here")
	}
	if action == "query" && !t.Active {
		return nil, errors.New("this connection runs no query now")
	}
	if err := stopThread(s, t, action); errors.Is(err, errThreadEnded) {
		return nil, err
	} else if err != nil {
		return nil, sc.plain(err)
	}
	return map[string]any{"stopped": true, "account": t.Account, "database": t.Database}, nil
}

// stopThread stops what one() just read. MariaDB takes the query's own number; a connection's
// number is used again only after a restart. PostgreSQL checks and stops in one statement.
func stopThread(s *dbServer, t dbThread, action string) error {
	if t.Engine == "postgres" {
		call, active := "pg_terminate_backend", ""
		if action == "query" {
			call, active = "pg_cancel_backend", " AND a.state='active'"
		}
		if !pgThreadIDRE.MatchString(t.QueryID) {
			return errors.New("invalid query")
		}
		out, err := pgAdmin(fmt.Sprintf("SELECT %s(a.pid) FROM pg_stat_activity a WHERE a.pid=%d AND %s='%s'%s;", call, t.ID, pgThreadID, t.QueryID, active))
		if err != nil {
			return fmt.Errorf("postgresql: %s", pgMessage(out))
		}
		if out != "t" {
			return errThreadEnded
		}
		return nil
	}
	query, err := strconv.ParseInt(t.QueryID, 10, 64)
	if err != nil {
		return errors.New("invalid query")
	}
	// SOFT: a repair of a MyISAM or Aria table that is cut off leaves the table damaged.
	kill := fmt.Sprintf("KILL SOFT QUERY ID %d;", query)
	if action == "connection" {
		kill = fmt.Sprintf("KILL SOFT CONNECTION %d;", t.ID)
	}
	if _, err = s.scriptSoon(kill); err != nil && (strings.Contains(err.Error(), "ERROR 1094") || strings.Contains(err.Error(), "ERROR 1957")) {
		return errThreadEnded // unknown thread id, unknown query id
	}
	return err
}

var errThreadEnded = errors.New("the query has ended already")

var pgThreadIDRE = regexp.MustCompile(`^[0-9.]{1,40}/[0-9.]{0,40}$`)
