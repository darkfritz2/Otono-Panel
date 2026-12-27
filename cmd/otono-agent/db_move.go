// Moving a customer's database between this server's MariaDB and another database server
// (docs/DATABASES.md, "Moving a database").
//
// The commit is one write of servers.json: until then the source is the database, and everything can
// go back; from then on the target is, and what is left only goes forward. A journal, written before
// each change, tells a restarted agent which of the two it is.
//
// Nothing the customer writes during the copy is lost, because the customer cannot write: the
// database's users have read rights only from before the copy until the move ends or is taken back.
// shortcut: a login with rights on every database (the server's administrator, phpMyAdmin opened by
// one) can still write, and the check after the copy counts rows only; compare checksums per table
// when administrators work on customers' databases during moves.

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

var (
	dbMoveDir = "/var/lib/otono-agent" // a test changes it
	dbMoveMu  sync.Mutex               // one move at a time
	// dbMoveNames holds a lock per database for a whole call, the search before dbMoveMu included.
	dbMoveNames sync.Map
)

// dbOldCopy is what a move left on the server the database was on before.
type dbOldCopy struct {
	Server int         `json:"server"`
	At     time.Time   `json:"at"`
	Note   string      `json:"note"`            // what the administrator has to do or know
	Users  [][2]string `json:"users,omitempty"` // user, host: they go with it when they have no other rights there
}

// dbMoveState is the journal of a move.
type dbMoveState struct {
	Name     string
	From, To int
	Grants   []dbMoveGrant   // as they were on the source
	Routines []dbMoveRoutine // the same, for single routines
	Events   []dbMoveEvent   // the ones that were on
	MadeDB   bool            // this move made the database on the target
	Made     [][2]string     // the users it made there: user, host
	NewUsers []string        // of these, the ones the panel had not on that server
	Username string
	Home     string
	Sites    []dbMoveSite // whose settings may name the target already
	Frozen   bool         // false: still checking, nothing has changed
	Tries    int          // how often a site's settings could not be put back
	Back     bool         // the source is in use again; only the target has to be cleaned
	Done     bool         // committed, and open to its users where it is now

	deadline time.Time // for the calls of WordPress: a customer's PHP must not hold up other moves
}

type dbMoveGrant struct {
	User, Host, Pattern string
	Privileges          []string
}

type dbMoveRoutine struct{ User, Host, Kind, Name, Privileges string }

type dbMoveEvent struct{ Name, User, Host, Mode, Charset, Collation, Zone string }

// dbMoveSite is a WordPress site that uses the database, and what its wp-config.php said.
type dbMoveSite struct{ Path, PHPVersion, Engine, Host, Flags string }

func dbMovePath(name string) string { return filepath.Join(dbMoveDir, "move-"+name+".json") }

func (st *dbMoveState) save() error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(dbMovePath(st.Name), raw, 0600)
}

// dbMoves are the journals there are. A damaged one is logged: it must not stop everything else.
func dbMoves() []dbMoveState {
	paths, _ := filepath.Glob(dbMovePath("*"))
	out := []dbMoveState{}
	for _, path := range paths {
		var st dbMoveState
		raw, err := os.ReadFile(path)
		if err == nil {
			err = json.Unmarshal(raw, &st)
		}
		if os.IsNotExist(err) {
			continue // it ended meanwhile
		}
		if err != nil || !databaseIdent(st.Name) || dbMovePath(st.Name) != path {
			log.Printf("database move: %s is damaged: %v", path, err)
			continue
		}
		out = append(out, st)
	}
	return out
}

// committed: the target is the database.
func (st *dbMoveState) committed(reg dbRegistry) bool {
	old, left := reg.Old[st.Name]
	return st.Done || left && old.Server == st.From && reg.Databases[st.Name] == st.To
}

// dbMoveGuarded are the operations that would change a database or a user that is being moved.
var dbMoveGuarded = map[string]bool{
	"database.delete": true, "database.password": true, "database.remote": true, "database.rename": true, "database.repair": true,
	"database.user": true, "database.user.delete": true, "database.move.clean": true, "pma.sso": true, "detect.wpadmin": true,
	"backup.restore": true, "backup.account.restore": true, "backup.home.restore": true, "migration.restore": true,
}

var (
	dbOpsMu sync.Mutex
	dbOps   = map[int]dbOp{} // the guarded operations that run now
	dbOpNo  int
)

// dbOp is what an operation works on, copied: the operation may write to its payload.
type dbOp struct {
	restore  bool
	username string
	names    []string
}

func newDBOp(op string, payload map[string]any) dbOp {
	o := dbOp{
		restore:  strings.HasSuffix(op, ".restore"), // backup.restore, migration.restore, ...
		username: str(payload, "username"),
		names:    slices.Clone(stringList(payload["databases"])),
	}
	for _, key := range []string{"name", "newName", "database", "db"} {
		o.names = append(o.names, str(payload, key))
	}
	return o
}

// touches: the operation changes the database of the move or one of its users.
func (o dbOp) touches(st *dbMoveState) bool {
	if slices.Contains(o.names, st.Name) {
		return true
	}
	if o.restore { // it writes to whatever its backup holds
		return o.username == st.Username
	}
	return slices.ContainsFunc(st.Grants, func(g dbMoveGrant) bool { return g.User == o.username })
}

// dbMoveGuard refuses them while the copy runs.
func dbMoveGuard(op string, payload map[string]any) error {
	if !dbMoveGuarded[op] {
		return nil
	}
	for _, st := range dbMoves() {
		if st.Back || st.Done { // what is left does not touch the live database and its users
			continue
		}
		if newDBOp(op, payload).touches(&st) {
			return fmt.Errorf("the database %s is being moved to another server: try again when that is over", st.Name)
		}
	}
	return nil
}

// beginDBOp is dbMoveGuard for an operation that starts now; end it with what it returns. A move that
// begins meanwhile waits for it (claim).
func beginDBOp(op string, payload map[string]any) (func(), error) {
	if !dbMoveGuarded[op] {
		return func() {}, nil
	}
	dbOpsMu.Lock()
	defer dbOpsMu.Unlock()
	if err := dbMoveGuard(op, payload); err != nil {
		return nil, err
	}
	dbOpNo++
	no := dbOpNo
	dbOps[no] = newDBOp(op, payload)
	return func() {
		dbOpsMu.Lock()
		delete(dbOps, no)
		dbOpsMu.Unlock()
	}, nil
}

// claim writes the journal: from here on the guard keeps other operations away. It waits for those
// that had begun.
func (st *dbMoveState) claim() error {
	dbOpsMu.Lock()
	err := st.save()
	dbOpsMu.Unlock()
	for deadline := time.Now().Add(2 * time.Minute); err == nil; time.Sleep(200 * time.Millisecond) {
		busy := false
		dbOpsMu.Lock()
		for _, o := range dbOps {
			busy = busy || o.touches(st)
		}
		dbOpsMu.Unlock()
		if !busy {
			return nil
		}
		if time.Now().After(deadline) {
			err = errors.New("another operation works on this database or its users: try again when it is over")
		}
	}
	return err
}

// ---- the checks ----------------------------------------------------------------------

// dbMovePlan is what the checks found out; nothing has changed yet.
type dbMovePlan struct {
	from, to           *dbServer
	st                 dbMoveState
	charset, collation string
	size               int64
	tables             int
	versions           [2]string
	create             []dbMoveUser // users to make on the target
	views              []string
	problems, notes    []string // a problem stops the move
	files              []string // settings files the panel does not change
	searchCut          bool     // the search for them did not end
}

// Limits, because names and numbers are the customer's: a message must fit where it is stored.
const (
	dbMoveMaxProblems = 20
	dbMoveMaxSites    = 20
	dbMoveMaxNote     = 16000
)

type dbMoveUser struct{ name, host, login string } // login: the rest of CREATE USER

func (p *dbMovePlan) problem(format string, args ...any) {
	switch len(p.problems) {
	case dbMoveMaxProblems:
		p.problems = append(p.problems, "and more")
	case dbMoveMaxProblems + 1:
	default:
		p.problems = append(p.problems, fmt.Sprintf(format, args...))
	}
}

var (
	dbVersionRE = regexp.MustCompile(`^(\d+)\.(\d+)\.`)
	// The head of SHOW CREATE. A role as definer has no host and does not match. The quotes depend on
	// the sql_mode the program was made in.
	dbDefinerRE = regexp.MustCompile("^(CREATE (?:OR REPLACE )?(?:ALGORITHM=\\w+ )?DEFINER=)(?:`([^`]+)`@`([^`]*)`|\"([^\"]+)\"@\"([^\"]*)\")")
	// All that may follow the name in SHOW CREATE USER. It becomes SQL that an administrator runs, and
	// another server wrote it.
	dbLoginRE   = regexp.MustCompile(`^IDENTIFIED BY PASSWORD '(\*[0-9A-F]{40})'(?: REQUIRE (?:NONE|SSL|X509))?(?: WITH(?: MAX_[A-Z_]+ [0-9.]+)+)?(?: ACCOUNT LOCK)?(?: PASSWORD EXPIRE(?: NEVER| INTERVAL [0-9]+ DAY)?)?$`)
	dbHashAnyRE = regexp.MustCompile(`\*[0-9A-Fa-f]{40}`)
	// Engines whose tables a dump holds whole. MERGE, FEDERATED, CONNECT and Spider keep the data elsewhere.
	dbMoveEngines = map[string]bool{"InnoDB": true, "MyISAM": true, "Aria": true, "MEMORY": true, "CSV": true, "ARCHIVE": true}
)

// passing are users with rights on the database that do not move: sign-ons to phpMyAdmin, an import's
// user, the detections' user.
func dbUserPassing(user string) bool {
	return strings.HasPrefix(user, pmaSSOPrefix) || strings.HasPrefix(user, "otono_imp_") || user == "otono_detect"
}

// hostOn is a user's host on the target: this server's own changes with the server.
func (p *dbMovePlan) hostOn(host string) string {
	if host == p.from.userHost() {
		return p.to.userHost()
	}
	return host
}

// definer reads the head of a program: what is before the definer, its user and host, and the rest.
func (p dbProgram) definer() (head, user, host, rest string, ok bool) {
	m := dbDefinerRE.FindStringSubmatch(p.create)
	if m == nil {
		return "", "", "", "", false
	}
	return m[1], m[2] + m[4], m[3] + m[5], p.create[len(m[0]):], true
}

// mapped is the program with the definer it has on the target; ok false when that user does not move.
func (p *dbMovePlan) mapped(program dbProgram) (dbProgram, bool) {
	head, user, host, rest, ok := program.definer()
	if !ok || !slices.ContainsFunc(p.st.Grants, func(g dbMoveGrant) bool { return g.User == user && g.Host == host && !dbUserPassing(g.User) }) {
		return program, false
	}
	program.create = head + "`" + user + "`@`" + p.hostOn(host) + "`" + rest
	return program, true
}

// planMove checks a move without changing anything. An error is a check that could not be made.
func planMove(payload map[string]any) (*dbMovePlan, error) {
	name, to := str(payload, "name"), intValue(payload, "serverId", -1)
	if !detectDBAllowed(name) || to < 0 {
		return nil, errors.New("invalid database or server")
	}
	username, home := str(payload, "username"), str(payload, "homeDir")
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	reg, err := readDBRegistry()
	if err != nil {
		return nil, err
	}
	p := &dbMovePlan{st: dbMoveState{Name: name, From: reg.Databases[name], To: to, Username: username, Home: filepath.Clean(home)}}
	if p.from, err = reg.at(name); err != nil {
		return nil, err
	}
	if p.to, err = reg.server(to); err != nil {
		return nil, err
	}
	switch old, left := reg.Old[name]; {
	case p.st.From == to:
		return nil, errors.New("the database is on this server already")
	case p.from != nil && p.to != nil:
		// shortcut: from one external server to another in two moves; build it when somebody has two.
		return nil, errors.New("move the database to this server first, then to the other database server")
	case left:
		return nil, fmt.Errorf("the copy that the last move of this database left behind (%s) must be deleted first", old.At.Format("2006-01-02"))
	}
	if there, err := p.from.hasDatabase(name); err != nil {
		return nil, err
	} else if !there {
		return nil, errors.New("the database does not exist")
	}
	if there, err := p.to.hasDatabase(name); err != nil {
		return nil, err
	} else if there {
		return nil, errors.New("a database of this name exists already on the other server")
	}
	for _, check := range []func() error{p.checkServers, p.checkTables, p.checkUsers, p.checkTarget, p.checkPrograms, p.checkSpace} {
		if err := check(); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func (p *dbMovePlan) checkServers() error {
	cases := [2]string{}
	for i, s := range []*dbServer{p.from, p.to} {
		rows, err := s.query("", "SELECT VERSION(),@@lower_case_table_names;")
		if err != nil {
			return err
		}
		p.versions[i], cases[i] = rows[0][0], rows[0][1]
	}
	number := func(version string) int {
		m := dbVersionRE.FindStringSubmatch(version)
		if m == nil {
			return 0
		}
		major, _ := strconv.Atoi(m[1])
		minor, _ := strconv.Atoi(m[2])
		return major*100 + minor
	}
	from, to := number(p.versions[0]), number(p.versions[1])
	if to < 1004 {
		p.problem("the other server runs MariaDB %s: at least 10.4 is needed", p.versions[1])
	} else if to < from {
		p.notes = append(p.notes, "The other server runs an older MariaDB ("+p.versions[1]+", here "+p.versions[0]+"). When something in the database needs the newer one, the move stops and nothing changes.")
	}
	if cases[0] != cases[1] {
		p.problem("the two servers treat upper and lower case in table names differently (lower_case_table_names)")
	}
	return nil
}

func (p *dbMovePlan) checkTables() error {
	name := p.st.Name
	rows, err := p.from.query("", "SELECT DEFAULT_CHARACTER_SET_NAME,DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='"+name+"';")
	if err != nil {
		return err
	}
	if len(rows) != 1 || !dbCollationRE.MatchString(rows[0][0]) || !dbCollationRE.MatchString(rows[0][1]) {
		return errors.New("the character set of the database could not be read")
	}
	p.charset, p.collation = rows[0][0], rows[0][1]
	if rows, err = p.from.query("", "SET NAMES utf8mb4; SELECT TABLE_NAME,TABLE_TYPE,COALESCE(ENGINE,''),COALESCE(DATA_LENGTH+INDEX_LENGTH,0) FROM information_schema.TABLES WHERE TABLE_SCHEMA='"+name+"';"); err != nil {
		return err
	}
	for _, r := range rows {
		if r[1] == "VIEW" {
			p.views = append(p.views, r[0])
			continue
		}
		size, _ := strconv.ParseInt(r[3], 10, 64)
		p.size += size
		p.tables++
		switch {
		case r[1] == "SYSTEM VERSIONED":
			p.problem("the table %s keeps its history (system versioning), which a copy would lose", wpText(r[0], 64))
		case r[2] == "":
			p.problem("the table %s is damaged: check and repair the database first", wpText(r[0], 64))
		case !dbMoveEngines[r[2]]:
			p.problem("the table %s uses the storage engine %s, which cannot be copied", wpText(r[0], 64), wpText(r[2], 30))
		}
	}
	// A foreign key to or from another database cannot cross servers.
	if n, err := p.from.count(fmt.Sprintf("SELECT COUNT(*) FROM information_schema.INNODB_SYS_FOREIGN WHERE (SUBSTRING_INDEX(FOR_NAME,'/',1)='%[1]s')<>(SUBSTRING_INDEX(REF_NAME,'/',1)='%[1]s');", name)); err != nil {
		return err
	} else if n > 0 {
		p.problem("%d foreign key(s) lead to or come from another database", n)
	}
	if rows, err = p.from.query("", fmt.Sprintf("SELECT DISTINCT TABLE_COLLATION FROM information_schema.TABLES WHERE TABLE_SCHEMA='%[1]s' AND TABLE_COLLATION IS NOT NULL UNION SELECT DISTINCT COLLATION_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA='%[1]s' AND COLLATION_NAME IS NOT NULL UNION SELECT '%[2]s';", name, p.collation)); err != nil {
		return err
	}
	for _, r := range rows {
		if !dbCollationRE.MatchString(r[0]) {
			return errors.New("unexpected name of a collation")
		}
		if _, err := p.to.script("", "SET SESSION collation_connection='"+r[0]+"';"); err != nil {
			if !strings.Contains(err.Error(), "nknown collation") {
				return err
			}
			p.problem("the other server does not know the collation %s", r[0])
		}
	}
	return nil
}

func (p *dbMovePlan) checkUsers() error {
	name := p.st.Name
	grants, err := p.from.grants([]string{name})
	if err != nil {
		return err
	}
	for _, g := range grants {
		if !databaseIdent(g.user) || !databaseHost(g.host) {
			p.problem("the user or role %s has rights on the database, and has a name the panel cannot take over", wpText(g.user, 80))
			continue
		}
		p.st.Grants = append(p.st.Grants, dbMoveGrant{g.user, g.host, g.pattern, g.privileges})
	}
	// Rights that reach the database in another way: they would stay open during the copy.
	for what, query := range map[string]string{
		"a pattern of names":       "SELECT User FROM mysql.db WHERE '%[1]s' LIKE Db AND REPLACE(Db,'\\\\','')<>'%[1]s'",
		"single tables or columns": "SELECT User FROM mysql.tables_priv WHERE Db='%[1]s' AND User<>'otono_detect'",
	} {
		rows, err := p.from.query("", fmt.Sprintf(query, name)+";")
		if err != nil {
			return err
		}
		if len(rows) > 0 {
			p.problem("the user %s has rights on the database through %s, which the panel does not move: give rights on the whole database instead", wpText(rows[0][0], 80), what)
		}
	}
	routines, err := p.from.routineRights(name)
	if err != nil {
		return err
	}
	for _, r := range routines {
		if dbUserPassing(r.User) {
			continue
		}
		if !slices.ContainsFunc(p.st.Grants, func(g dbMoveGrant) bool { return g.User == r.User && g.Host == r.Host }) {
			p.problem("the user %s has rights on a single routine only: give rights on the database instead", wpText(r.User, 80))
			continue
		}
		p.st.Routines = append(p.st.Routines, r)
	}
	return p.checkLogins()
}

// routineRights are the rights on single routines. MariaDB gives them by itself to who makes one.
func (s *dbServer) routineRights(db string) ([]dbMoveRoutine, error) {
	rows, err := s.query("", "SET NAMES utf8mb4; SELECT User,Host,Routine_type,Routine_name,Proc_priv FROM mysql.procs_priv WHERE Db='"+db+"';")
	if err != nil {
		return nil, err
	}
	out := []dbMoveRoutine{}
	for _, r := range rows {
		rights := []string{}
		for _, right := range strings.Split(strings.ToUpper(r[4]), ",") {
			if right == "EXECUTE" || right == "ALTER ROUTINE" {
				rights = append(rights, right)
			}
		}
		if len(rights) == 0 {
			continue
		}
		if !databaseIdent(r[0]) || !databaseHost(r[1]) || !slices.Contains([]string{"PROCEDURE", "FUNCTION", "PACKAGE", "PACKAGE BODY"}, r[2]) {
			return nil, fmt.Errorf("the user %s has rights on a routine that the panel cannot take over", wpText(r[0], 80))
		}
		out = append(out, dbMoveRoutine{r[0], r[1], r[2], r[3], strings.Join(rights, ", ")})
	}
	return out, nil
}

// checkTarget: MariaDB keeps the rights on a database that was dropped. Whoever has some from before
// would read the customer's data as soon as the copy begins.
func (p *dbMovePlan) checkTarget() error {
	name, users := p.st.Name, []string{}
	grants, err := p.to.grants([]string{name})
	if err != nil {
		return err
	}
	for _, g := range grants {
		users = append(users, g.user)
	}
	rows, err := p.to.query("", fmt.Sprintf("SELECT User FROM mysql.db WHERE '%[1]s' LIKE Db AND REPLACE(Db,'\\\\','')<>'%[1]s' UNION SELECT User FROM mysql.tables_priv WHERE Db='%[1]s' UNION SELECT User FROM mysql.procs_priv WHERE Db='%[1]s';", name))
	if err != nil {
		return err
	}
	for _, r := range rows {
		users = append(users, r[0])
	}
	for _, user := range users {
		if !dbUserPassing(user) && (p.to == nil || user != p.to.User) {
			p.problem("the user %s has rights on databases of this name on the other server already: take them away there first", wpText(user, 80))
		}
	}
	return nil
}

// checkLogins finds the users to make on the target: the same password, never somebody else's user.
func (p *dbMovePlan) checkLogins() error {
	for _, g := range p.st.Grants {
		if dbUserPassing(g.User) {
			continue
		}
		login, hash, err := p.from.userLogin(g.User, g.Host)
		if err != nil {
			return err
		}
		if hash == "" {
			p.problem("the password or the limits of the user %s cannot be taken over: set a new password first", g.User)
			continue
		}
		ours, err := dbUserRecorded(p.to, g.User)
		if err != nil {
			return err
		}
		hosts, err := p.to.userHosts(g.User)
		if err != nil {
			return err
		}
		if !ours && len(hosts) > 0 {
			p.problem("a user named %s exists already on the other server, and the panel did not make it", g.User)
			continue
		}
		if host := p.hostOn(g.Host); slices.Contains(hosts, host) {
			if _, there, err := p.to.userLogin(g.User, host); err != nil {
				return err
			} else if there != hash {
				p.problem("the user %s has another password on the other server: set a new password first", g.User)
			}
		} else if i := slices.IndexFunc(p.create, func(u dbMoveUser) bool { return u.name == g.User && u.host == host }); i < 0 {
			p.create = append(p.create, dbMoveUser{g.User, host, login})
		} else if p.create[i].login != login {
			p.problem("the user %s has two passwords, and only one place on the other server: set a new password first", g.User)
		}
		if !ours && !slices.Contains(p.st.NewUsers, g.User) {
			p.st.NewUsers = append(p.st.NewUsers, g.User)
		}
	}
	return nil
}

// userLogin is what SHOW CREATE USER says after the name, and the password's hash ("" for another method).
func (s *dbServer) userLogin(user, host string) (login, hash string, err error) {
	rows, err := s.query("", fmt.Sprintf("SHOW CREATE USER '%s'@'%s';", user, host))
	if err != nil {
		return "", "", err
	}
	if len(rows) != 1 {
		return "", "", errors.New("unexpected answer of the database server")
	}
	login, found := strings.CutPrefix(rows[0][0], "CREATE USER `"+user+"`@`"+host+"` ")
	if m := dbLoginRE.FindStringSubmatch(login); found && m != nil {
		return login, m[1], nil
	}
	return "", "", nil
}

func (p *dbMovePlan) checkPrograms() error {
	programs, err := dbPrograms(p.from, p.st.Name)
	if err != nil {
		return err
	}
	on, err := p.from.query("", "SET NAMES utf8mb4; SELECT EVENT_NAME FROM information_schema.EVENTS WHERE EVENT_SCHEMA='"+p.st.Name+"' AND STATUS='ENABLED';")
	if err != nil {
		return err
	}
	for _, program := range programs {
		if _, ok := p.mapped(program); !ok {
			// With another user's name it would run with that user's rights over there, or not at all.
			p.problem("the %s %s belongs to a user (its DEFINER) that has no rights on this database, such as an administrator: make it again as the database's own user first", strings.ToLower(program.kind), wpText(program.name, 64))
			continue
		}
		if program.kind != "EVENT" || !slices.ContainsFunc(on, func(r []string) bool { return r[0] == program.name }) {
			continue
		}
		_, user, host, _, _ := program.definer()
		e := dbMoveEvent{program.name, user, host, program.mode, program.charset, program.collation, program.zone}
		if strings.ContainsFunc(e.Name, func(r rune) bool { return r < 32 || r > 126 }) || !dbCollationRE.MatchString(e.Charset) {
			p.problem("the event %s has a name with special characters: rename it first", wpText(e.Name, 64))
			continue
		}
		p.st.Events = append(p.st.Events, e)
	}
	if len(p.st.Events) > 0 {
		rows, err := p.to.query("", "SELECT @@event_scheduler;")
		if err != nil {
			return err
		}
		if rows[0][0] != "ON" {
			p.notes = append(p.notes, "The database has events, and the event scheduler of the other server is off: they run only when you turn it on there.")
		}
	}
	return nil
}

func (p *dbMovePlan) checkSpace() error {
	rows, err := p.to.query("", "SELECT @@log_bin,@@datadir;")
	if err != nil {
		return err
	}
	need := p.size
	if rows[0][0] == "1" {
		need *= 2 // the binary log takes the copy too
	}
	if p.to == nil {
		if err := diskFits([]diskNeed{{rows[0][1], need}}); err != nil {
			p.problem("%v", err)
		}
		return nil
	}
	// Only a server with MariaDB's DISKS plugin says how much room it has.
	rows, err = p.to.query("", "SELECT Available FROM information_schema.DISKS WHERE LEFT(@@datadir,LENGTH(Path))=Path ORDER BY LENGTH(Path) DESC LIMIT 1;")
	if err != nil || len(rows) != 1 {
		p.notes = append(p.notes, fmt.Sprintf("The other server does not say how much disk space it has free (its plugin DISKS is not installed). Check there: the database needs %d MB.", need>>20+1))
		return nil
	}
	if free, _ := strconv.ParseInt(rows[0][0], 10, 64); need+1<<30 > free<<10 {
		p.problem("not enough disk space on the other server: %d MB is needed, and 1 GB must stay free; %d MB is free", need>>20+1, free>>10)
	}
	return nil
}

// checkRows looks for rows that the target refuses: the copy writes a large row as one statement, and
// a server takes at most max_allowed_packet at once. Not part of planMove, which a move runs a second
// time under the lock: this reads whole tables, and a MyISAM one cannot be written meanwhile.
func (p *dbMovePlan) checkRows() error {
	if len(p.problems) > 0 { // the move does not start anyway
		return nil
	}
	limit, err := p.to.count("SELECT @@max_allowed_packet;")
	if err != nil {
		return err
	}
	// shortcut: geometry (no CHARACTER_OCTET_LENGTH) and columns up to TEXT are not measured; when only
	// they make a row too large, the copy stops there.
	rows, err := p.from.query("", fmt.Sprintf("SET NAMES utf8mb4; SELECT TABLE_NAME,COLUMN_NAME,CHARACTER_OCTET_LENGTH,CHARACTER_SET_NAME IS NOT NULL FROM information_schema.COLUMNS WHERE TABLE_SCHEMA='%s' AND CHARACTER_OCTET_LENGTH>65535 AND GENERATION_EXPRESSION IS NULL ORDER BY TABLE_NAME;", p.st.Name))
	if err != nil {
		return err
	}
	const around = 1 << 10 // the rest of the statement: names, numbers, dates
	tables, length, room := []string{}, map[string]string{}, map[string]int{}
	for _, r := range rows {
		table, column := r[0], sqlIdent(r[1])
		if slices.Contains(p.views, table) {
			continue
		}
		if r[3] == "1" { // the copy is utf8mb4, whatever the column is
			column = "CONVERT(" + column + " USING utf8mb4)"
		}
		if length[table] == "" {
			tables = append(tables, table)
			length[table] = "0"
		}
		most, _ := strconv.Atoi(r[2])
		length[table] += "+COALESCE(LENGTH(" + column + "),0)"
		room[table] += most
	}
	for _, table := range tables {
		if room[table]*4+around <= limit { // no row can be that large, also with longer characters and all of them escaped
			continue
		}
		longest, err := p.from.query(p.st.Name, "SET NAMES utf8mb4; SET SESSION max_statement_time=0; SELECT COALESCE(MAX("+length[table]+"),0) FROM "+sqlIdent(table)+";")
		if err != nil {
			return err
		}
		n, _ := strconv.Atoi(longest[0][0])
		switch {
		case n+around > limit:
			p.problem("the table %s has a row of %d MB, and the other server takes at most %d MB at once: raise max_allowed_packet there", wpText(table, 64), n>>20+1, limit>>20)
		case n*2+around > limit:
			// How many characters the copy escapes is not counted: REPLACE takes minutes on such a row.
			p.notes = append(p.notes, fmt.Sprintf("The table %s has a row of %d MB, and the other server takes at most %d MB at once (max_allowed_packet), where quotes and line breaks count double. When the row does not fit, the move stops and nothing changes.", wpText(table, 64), n>>20+1, limit>>20))
		}
	}
	return nil
}

// ---- the apps ------------------------------------------------------------------------

// dbConfigNames are files in which apps keep the address of their database.
var dbConfigNames = append([]string{"database.php", "db.php", "database.yml", "settings.py", "local.xml", "config.json", "config.yml", "config.yaml",
	"docker-compose.yml", "*.ini", "*.cnf", "*.properties", "*.sh"}, secretFiles...)

// findApps looks for settings files that name the database: WordPress ones are changed with the move,
// the others are told to the administrator. {sites: [{path, phpVersion, engine}]} are the account's
// site folders, which say what PHP a site runs on.
func (p *dbMovePlan) findApps(payload map[string]any) error {
	args := []string{"/usr/bin/find", p.st.Home, "-xdev", "-maxdepth", "9", "(", "-name", "node_modules", "-o", "-name", "wp-includes", "-o", "-name", "wp-admin", "-o", "-name", ".git", ")", "-prune", "-o", "-type", "f", "-size", "-1024k", "("}
	for i, name := range dbConfigNames {
		if i > 0 {
			args = append(args, "-o")
		}
		args = append(args, "-name", name)
	}
	args = append(args, ")", "-exec", "/usr/bin/grep", "-lwsF", "--", p.st.Name, "{}", "+")
	out, err := userRun(p.st.Username, p.st.Home, 5*time.Minute, "", nil, args...)
	if errors.Is(err, errRunTimeout) { // grep's own "nothing found" is an error as well
		p.searchCut = true
	}
	p.st.deadline = time.Now().Add(5 * time.Minute)
	tried := 0
	folders := []dbMoveSite{}
	for _, raw := range asList(payload["sites"]) {
		if site, ok := raw.(map[string]any); ok {
			if path := strings.Trim(str(site, "path"), "/"); appRootRE.MatchString(path) && !strings.Contains(path, "..") {
				folders = append(folders, dbMoveSite{Path: path, PHPVersion: str(site, "phpVersion"), Engine: str(site, "engine")})
			}
		}
	}
	for _, file := range strings.Split(out, "\n") {
		rel, inside := strings.CutPrefix(file, p.st.Home+"/")
		if !inside {
			continue
		}
		if filepath.Base(file) == "wp-config.php" {
			if tried++; tried > 50 {
				p.problem("more than 50 files wp-config.php name this database: delete the old ones first")
				break
			}
		}
		if site, ok := p.wordpress(file, folders); ok {
			if p.st.Sites = append(p.st.Sites, site); len(p.st.Sites) > dbMoveMaxSites {
				p.problem("more than %d WordPress sites use this database", dbMoveMaxSites)
				break
			}
		} else if len(p.files) < 50 {
			p.files = append(p.files, wpText(rel, 200))
		}
	}
	return nil
}

// wordpress is the site of a wp-config.php that really uses this database on this server.
func (p *dbMovePlan) wordpress(file string, folders []dbMoveSite) (site dbMoveSite, ok bool) {
	if filepath.Base(file) != "wp-config.php" || !fileExists(wpBinary) {
		return site, false
	}
	dir, best := strings.TrimPrefix(filepath.Dir(file), p.st.Home+"/"), -1
	for _, f := range folders {
		if p.st.wpSite(f).config() == file { // also for a file in the folder above the site
			site, best = f, len(f.Path)
			break
		}
		if (dir == f.Path || strings.HasPrefix(dir, f.Path+"/")) && len(f.Path) > best {
			site, best = dbMoveSite{Path: dir, PHPVersion: f.PHPVersion, Engine: f.Engine}, len(f.Path)
		}
	}
	wp := p.st.wpSite(site)
	if best < 0 || !appRootRE.MatchString(site.Path) || wp.config() != file || !fileExists(filepath.Join(wp.path, "wp-settings.php")) {
		return site, false
	}
	db, err := wp.constant("DB_NAME")
	host := ""
	if err == nil {
		host, err = wp.constant("DB_HOST")
	}
	if err != nil { // not one more file on the list: the site would stop working with the move
		p.problem("the settings of WordPress in %s name this database and cannot be read: %v", wpText(site.Path, 200), err)
		return site, false
	}
	if db != p.st.Name || !p.from.namedBy(host) {
		return site, false
	}
	site.Host = host
	if flags, err := wp.constant("MYSQL_CLIENT_FLAGS"); err == nil {
		if _, err := strconv.ParseUint(flags, 10, 32); err == nil {
			site.Flags = flags
		}
	}
	return site, true
}

// namedBy: an app with this address in its settings uses this server.
func (s *dbServer) namedBy(host string) bool {
	if s != nil {
		return strings.EqualFold(host, s.appHost()) || strings.EqualFold(host, fmt.Sprintf("%s:%d", s.Host, s.Port))
	}
	name, _, _ := strings.Cut(host, ":")
	return host == "" || strings.EqualFold(name, "localhost") || name == "127.0.0.1" || strings.HasPrefix(host, "::1") || strings.HasPrefix(host, "[::1]")
}

func (st *dbMoveState) wpSite(site dbMoveSite) wpSite {
	return wpSite{username: st.Username, home: st.Home, path: filepath.Join(st.Home, site.Path), php: wpPHP(site.PHPVersion, site.Engine), deadline: st.deadline}
}

// constant reads a constant of wp-config.php without starting WordPress.
func (s wpSite) constant(name string) (string, error) {
	out, err := s.wp(false, 30*time.Second, "config", "get", name, "--type=constant")
	return strings.TrimSpace(lastLines(out, 1)), err
}

func (s wpSite) setDatabaseHost(host string) error {
	if _, err := s.wp(false, 30*time.Second, "config", "set", "DB_HOST", host, "--type=constant"); err != nil {
		return fmt.Errorf("wp-config.php: %w", err)
	}
	return nil
}

func (s wpSite) databaseTLS(server *dbServer) error {
	return wpDatabaseTLS(server, func(args ...string) error {
		_, err := s.wp(false, 30*time.Second, args...)
		return err
	})
}

// moveSite points a site at the target and makes sure that it is there.
func (st *dbMoveState) moveSite(site dbMoveSite, to *dbServer) error {
	wp := st.wpSite(site)
	if err := wp.setDatabaseHost(to.appHost()); err != nil {
		return err
	}
	if err := wp.databaseTLS(to); err != nil {
		return err
	}
	// The host the server sees the user at is another one on each of the two.
	// The answer is a marked line of its own: the database takes no changes now, so WordPress' own
	// cron writes "command denied" errors behind it.
	out, err := wp.wp(false, time.Minute, "eval", `global $wpdb; echo "\notono-user=" . $wpdb->get_var( 'SELECT CURRENT_USER()' ) . "\n";`)
	if err != nil {
		return fmt.Errorf("the site does not work with the other server: %w", err)
	}
	if !slices.ContainsFunc(strings.Split(out, "\n"), func(line string) bool {
		return strings.HasPrefix(line, "otono-user=") && strings.HasSuffix(strings.TrimSpace(line), "@"+to.userHost())
	}) {
		return errors.New("the site did not take the new address: something else sets its database")
	}
	return nil
}

// siteBack puts the old address back. A site that is gone, or that names a third place, stays as it is.
func (st *dbMoveState) siteBack(site dbMoveSite, to *dbServer) error {
	wp := st.wpSite(site)
	if wp.config() == "" {
		return nil
	}
	if host, err := wp.constant("DB_HOST"); err != nil {
		return err
	} else if host != to.appHost() {
		return nil
	}
	// The address last: while it names the target, a try that was cut off is made again.
	if site.Flags != "" {
		if _, err := wp.wp(false, 30*time.Second, "config", "set", "MYSQL_CLIENT_FLAGS", site.Flags, "--raw", "--type=constant"); err != nil {
			return err
		}
	} else if err := wp.databaseTLS(nil); err != nil { // takes the constant out
		return err
	}
	return wp.setDatabaseHost(site.Host)
}

// ---- rights and events ---------------------------------------------------------------

// dbReadRights stay during the copy: visitors still see the site. EXECUTE may stay because every
// routine runs as one of these users (checkPrograms).
var dbReadRights = []string{"SELECT", "SHOW VIEW", "EXECUTE"}

func (r dbMoveRoutine) on(db string) string {
	return r.Kind + " " + sqlIdent(db) + "." + sqlIdent(r.Name)
}

// Errors of MariaDB for a right or a user that is gone already: a sign-on to phpMyAdmin may end at any
// time, a routine may be dropped, and a user that had only write rights has none left after freeze.
var dbRightGoneRE = regexp.MustCompile(`ERROR (1133|1141|1147|1269|1305|1403) `)

// rights runs GRANT or REVOKE statements one by one. gone: what concerns a right or a user that is
// not there any more is left out.
func (s *dbServer) rights(statements []string, gone bool) error {
	for _, statement := range statements {
		// Without NO_AUTO_CREATE_USER a GRANT to a user that is gone would make it, without a password.
		if _, err := s.script("", "SET NAMES utf8mb4;\nSET SESSION sql_mode='NO_AUTO_CREATE_USER';\n"+statement+";"); err != nil && !(gone && dbRightGoneRE.MatchString(err.Error())) {
			return err
		}
	}
	return nil
}

// freeze takes the write rights on the source away.
func (st *dbMoveState) freeze(from *dbServer) error {
	revokes := []string{}
	for _, g := range st.Grants {
		if write := slices.DeleteFunc(slices.Clone(g.Privileges), func(p string) bool { return slices.Contains(dbReadRights, p) }); len(write) > 0 {
			revokes = append(revokes, fmt.Sprintf("REVOKE %s ON %s.* FROM '%s'@'%s'", strings.Join(write, ", "), sqlIdent(g.Pattern), g.User, g.Host))
		}
	}
	for _, r := range st.Routines {
		if strings.Contains(r.Privileges, "ALTER ROUTINE") {
			revokes = append(revokes, fmt.Sprintf("REVOKE ALTER ROUTINE ON %s FROM '%s'@'%s'", r.on(st.Name), r.User, r.Host))
		}
	}
	if err := from.rights(revokes, true); err != nil {
		return err
	}
	left, err := from.grants([]string{st.Name})
	for _, g := range left {
		if slices.ContainsFunc(g.privileges, func(p string) bool { return !slices.Contains(dbReadRights, p) }) {
			return fmt.Errorf("the user %s still has rights to change the database", wpText(g.user, 80))
		}
	}
	return err
}

// lateRoutines takes care of routines made since the check, when nobody can make another one: their
// makers got rights on them.
func (st *dbMoveState) lateRoutines(from *dbServer) error {
	routines, err := from.routineRights(st.Name)
	if err != nil {
		return err
	}
	revokes := []string{}
	for _, r := range routines {
		known := slices.ContainsFunc(st.Routines, func(k dbMoveRoutine) bool {
			return k.User == r.User && k.Host == r.Host && k.Kind == r.Kind && k.Name == r.Name
		})
		if !known && !dbUserPassing(r.User) {
			st.Routines = append(st.Routines, r)
		}
		if dbUserPassing(r.User) {
			revokes = append(revokes, fmt.Sprintf("REVOKE %s ON %s FROM '%s'@'%s'", r.Privileges, r.on(st.Name), r.User, r.Host))
		} else if strings.Contains(r.Privileges, "ALTER ROUTINE") {
			revokes = append(revokes, fmt.Sprintf("REVOKE ALTER ROUTINE ON %s FROM '%s'@'%s'", r.on(st.Name), r.User, r.Host))
		}
	}
	if err := st.save(); err != nil {
		return err
	}
	return from.rights(revokes, true)
}

// closeSource takes the rest away: the old copy is nobody's.
func (st *dbMoveState) closeSource(from *dbServer) error {
	revokes := []string{}
	for _, g := range st.Grants {
		revokes = append(revokes, fmt.Sprintf("REVOKE ALL PRIVILEGES ON %s.* FROM '%s'@'%s'", sqlIdent(g.Pattern), g.User, g.Host))
	}
	routines, err := from.routineRights(st.Name)
	if err != nil {
		return err
	}
	for _, r := range routines {
		revokes = append(revokes, fmt.Sprintf("REVOKE %s ON %s FROM '%s'@'%s'", r.Privileges, r.on(st.Name), r.User, r.Host))
	}
	if err := from.rights(revokes, true); err != nil {
		return err
	}
	left, err := from.grants([]string{st.Name})
	if err != nil {
		return err
	}
	if len(left) > 0 {
		return fmt.Errorf("the user %s still has rights on the old copy", wpText(left[0].user, 80))
	}
	if routines, err = from.routineRights(st.Name); err == nil && len(routines) > 0 {
		return fmt.Errorf("the user %s still has rights on a routine of the old copy", wpText(routines[0].User, 80))
	}
	return err
}

// open lists the rights to give: on the source as they were, or on the target (p set).
func (st *dbMoveState) open(p *dbMovePlan, readOnly bool) ([]string, error) {
	grants := []string{}
	for _, g := range st.Grants {
		if dbUserPassing(g.User) {
			continue
		}
		target, host, rights := sqlIdent(g.Pattern)+".*", g.Host, slices.Clone(g.Privileges)
		if p != nil {
			target, host = grantDB(st.Name), p.hostOn(g.Host)
		}
		if readOnly {
			rights = slices.DeleteFunc(rights, func(r string) bool { return !slices.Contains(dbReadRights, r) })
		}
		if len(rights) == 0 {
			continue
		}
		list, err := privilegeList(rights)
		if err != nil {
			return nil, err
		}
		grants = append(grants, fmt.Sprintf("GRANT %s ON %s TO '%s'@'%s'", list, target, g.User, host))
	}
	for _, r := range st.Routines {
		host := r.Host
		if p != nil {
			host = p.hostOn(host)
		}
		if !readOnly {
			grants = append(grants, fmt.Sprintf("GRANT %s ON %s TO '%s'@'%s'", r.Privileges, r.on(st.Name), r.User, host))
		}
	}
	return grants, nil
}

// events turns the events that were on, on or off. ALTER EVENT gives an event to whoever runs it and
// to the settings of the session, unless both are said. host maps the definer's host.
func (st *dbMoveState) events(s *dbServer, on bool, host func(string) string) error {
	for _, e := range st.Events {
		state := "DISABLE"
		if on {
			state = "ENABLE"
		}
		script := dbProgram{mode: e.Mode, collation: e.Collation, zone: e.Zone}.session()
		script += fmt.Sprintf("SET SESSION character_set_client='%s';\nALTER DEFINER='%s'@'%s' EVENT %s.%s %s;\n", e.Charset, e.User, host(e.Host), sqlIdent(st.Name), sqlIdent(e.Name), state)
		if _, err := s.script("", script); err != nil && !strings.Contains(err.Error(), "ERROR 1539") { // dropped by its owner meanwhile
			return err
		}
	}
	return nil
}

func sameHost(host string) string { return host }

// disconnect ends the connections that may still write with the rights they began with, and waits
// until what they were doing is rolled back.
func (st *dbMoveState) disconnect(s *dbServer) error {
	users := []string{"''"}
	for _, g := range st.Grants {
		users = append(users, "'"+g.User+"'")
	}
	where := fmt.Sprintf("(DB='%s' OR USER IN (%s)) AND ID<>CONNECTION_ID()", st.Name, strings.Join(users[1:], ","))
	if len(users) == 1 {
		where = "DB='" + st.Name + "' AND ID<>CONNECTION_ID()"
	}
	rows, err := s.query("", "SELECT ID FROM information_schema.PROCESSLIST WHERE "+where+";")
	if err != nil || len(rows) == 0 {
		return err
	}
	ids := []string{}
	for _, r := range rows {
		if _, err := strconv.ParseUint(r[0], 10, 64); err != nil {
			return errors.New("unexpected answer of the database server")
		}
		ids = append(ids, r[0])
		_, _ = s.script("", "KILL "+r[0]+";") // it may have ended by itself
	}
	for deadline := time.Now().Add(5 * time.Minute); ; time.Sleep(time.Second) {
		left, err := s.count("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID IN (" + strings.Join(ids, ",") + ");")
		if err != nil || left == 0 {
			return err
		}
		if time.Now().After(deadline) {
			return errors.New("a connection to the database does not end")
		}
	}
}

// ---- the move ------------------------------------------------------------------------

// databaseMoveCheck is the op database.move.check: the checks of a move, and what it would do.
func databaseMoveCheck(payload map[string]any) (map[string]any, error) {
	p, err := planMove(payload)
	if err == nil {
		err = p.findApps(payload)
	}
	if err == nil {
		err = p.checkRows()
	}
	if err != nil {
		return nil, err
	}
	sites := []string{}
	for _, s := range p.st.Sites {
		sites = append(sites, s.Path)
	}
	return map[string]any{"size": p.size, "tables": p.tables, "from": p.versions[0], "to": p.versions[1], "host": p.to.appHost(), "oldHost": p.from.appHost(),
		"problems": append([]string{}, p.problems...), "notes": append([]string{}, p.allNotes()...), "sites": sites, "files": append([]string{}, p.files...)}, nil
}

// databaseMove is the op database.move: {name, serverId (0: this server), username, homeDir, sites}.
// It may run again: a move that had ended says so, and one that was cut off starts from the source.
func databaseMove(payload map[string]any) (map[string]any, error) {
	name, to := str(payload, "name"), intValue(payload, "serverId", -1)
	if !databaseIdent(name) {
		return nil, errors.New("invalid database name")
	}
	// A job repeated after a restart of the panel waits here for the move that still runs, and then gets
	// its answer (endedMove). Before lockAccount, which does not wait.
	running, _ := dbMoveNames.LoadOrStore(name, &sync.Mutex{})
	running.(*sync.Mutex).Lock()
	defer running.(*sync.Mutex).Unlock()
	unlock, err := lockAccount(str(payload, "username")) // no WordPress update or push meanwhile
	if err != nil {
		return nil, err
	}
	defer unlock()
	if ended, err := endedMove(name, to); ended != nil || err != nil {
		return ended, err
	}
	jobStep(payload, "checking both servers")
	// Before the lock: the search in the home may take minutes, and other moves need not wait for it.
	before, err := planMove(payload)
	if err == nil {
		err = before.findApps(payload)
	}
	if err == nil {
		err = before.checkRows()
	}
	if err != nil {
		return nil, err
	}
	if len(before.problems) > 0 {
		return nil, errors.New(strings.Join(before.problems, "; "))
	}
	dbMoveMu.Lock()
	defer dbMoveMu.Unlock()
	// Now with the guard: passwords, rights and users may have changed since.
	if err := before.st.claim(); err != nil {
		_ = os.Remove(dbMovePath(name))
		return nil, err
	}
	p, err := planMove(payload)
	if err == nil && len(p.problems) > 0 {
		err = errors.New(strings.Join(p.problems, "; "))
	}
	if err == nil && slices.ContainsFunc(p.st.Grants, func(g dbMoveGrant) bool {
		return !dbUserPassing(g.User) && !slices.ContainsFunc(before.st.Grants, func(b dbMoveGrant) bool { return b.User == g.User })
	}) {
		err = errors.New("the users of the database changed during the check: start the move again")
	}
	if err != nil {
		_ = os.Remove(dbMovePath(name))
		return nil, err
	}
	p.st.Sites, p.files, p.searchCut, p.st.Frozen = before.st.Sites, before.files, before.searchCut, true
	st := &p.st
	if err := st.save(); err != nil {
		_ = os.Remove(dbMovePath(name)) // or the guard refuses this database's operations for good
		return nil, err
	}
	note, err := p.run(payload)
	if err != nil {
		err = errors.New(dbHashAnyRE.ReplaceAllString(err.Error(), "*"))
		jobStep(payload, "the move failed, opening the database again where it was")
		if back := st.settle(); back != nil {
			go settleMoves()
			if !st.Back {
				return nil, fmt.Errorf("%w; the database is not wholly in use again where it was, the agent goes on trying: %v", err, back)
			}
			return nil, fmt.Errorf("%w. The database is in use where it was. What the move made on the other server is not removed yet, the agent goes on trying: %v", err, back)
		}
		return nil, fmt.Errorf("%w. The database is in use where it was, nothing else changed", err)
	}
	if err := st.settle(); err != nil { // forward: the write rights and the events
		go settleMoves()
		if !st.Done {
			note += "\nThe database can only be read yet, the agent goes on trying to open it: " + err.Error()
		} else {
			note += "\nThe database's events are still off, the agent goes on trying to turn them on: " + err.Error()
		}
	}
	return map[string]any{"name": name, "serverId": to, "note": note}, nil
}

// endedMove finishes what earlier moves left, and answers for one that had ended: the job was repeated
// after a restart of the panel.
func endedMove(name string, to int) (map[string]any, error) {
	dbMoveMu.Lock()
	defer dbMoveMu.Unlock()
	for _, st := range dbMoves() {
		if err := st.settle(); err != nil && st.Name == name {
			return nil, fmt.Errorf("an earlier move of this database is not finished: %w", err)
		}
	}
	reg, err := readDBRegistry()
	if err != nil {
		return nil, err
	}
	if old, left := reg.Old[name]; left && reg.Databases[name] == to && old.Server != to {
		return map[string]any{"name": name, "serverId": to, "note": old.Note}, nil
	}
	return nil, nil
}

// run does the move up to the commit. After an error the caller takes it back.
func (p *dbMovePlan) run(payload map[string]any) (note string, err error) {
	st, name := &p.st, p.st.Name
	jobStep(payload, "closing the database for changes")
	if err := st.freeze(p.from); err != nil {
		return "", err
	}
	if err := st.events(p.from, false, sameHost); err != nil {
		return "", err
	}
	if err := st.disconnect(p.from); err != nil {
		return "", err
	}
	if err := st.lateRoutines(p.from); err != nil {
		return "", err
	}
	// Read again now that nobody can change it any more.
	programs, err := dbPrograms(p.from, name)
	if err != nil {
		return "", err
	}
	for i := range programs {
		var ok bool
		if programs[i], ok = p.mapped(programs[i]); !ok {
			return "", fmt.Errorf("the %s %s was made by another user meanwhile", strings.ToLower(programs[i].kind), wpText(programs[i].name, 64))
		}
	}

	st.MadeDB = true // before it is: a crash in between must not leave it
	if err := st.save(); err != nil {
		return "", err
	}
	if _, err := p.to.script("", fmt.Sprintf("CREATE DATABASE %s CHARACTER SET %s COLLATE %s;", sqlIdent(name), p.charset, p.collation)); err != nil {
		// The server refused it, or somebody made it since the check: nothing of ours is there. Only when
		// the connection broke in between is that not known.
		if serverRefused(err) {
			st.MadeDB = false
			_ = st.save()
		}
		return "", err
	}
	if err := p.makeUsers(); err != nil {
		return "", err
	}
	// Read rights only, until the commit: what a site saved there would be lost when a later step fails.
	// Before the views: one that uses another needs its definer's rights to be made.
	grants, err := st.open(p, true)
	if err != nil {
		return "", err
	}
	if err := p.to.rights(grants, false); err != nil {
		return "", err
	}
	jobStep(payload, "copying %d tables, %d MB", p.tables, p.size>>20)
	if err := p.copyTables(clockOf(payload)); err != nil {
		return "", err
	}
	jobStep(payload, "copying views, routines, triggers and events")
	if err := createPrograms(p.to, name, programs); err != nil {
		return "", err
	}
	jobStep(payload, "comparing the copy")
	if err := p.compare(clockOf(payload)); err != nil {
		return "", err
	}

	st.deadline = time.Now().Add(10 * time.Minute) // the database can only be read meanwhile
	for _, site := range st.Sites {
		jobStep(payload, "changing the settings of the WordPress site in %s", site.Path)
		if err := st.moveSite(site, p.to); err != nil {
			return "", fmt.Errorf("WordPress in %s: %w", site.Path, err)
		}
	}
	jobStep(payload, "switching over")
	if err := st.closeSource(p.from); err != nil {
		return "", err
	}
	if err := st.disconnect(p.from); err != nil {
		return "", err
	}
	note = p.note()
	old := dbOldCopy{Server: st.From, At: time.Now().UTC(), Note: note}
	for _, g := range st.Grants {
		if !dbUserPassing(g.User) {
			old.Users = append(old.Users, [2]string{g.User, g.Host})
		}
	}
	return note, changeDBRegistry(func(reg *dbRegistry) error {
		if reg.Old[name] = old; st.To == 0 {
			delete(reg.Databases, name)
		} else {
			reg.Databases[name] = st.To
		}
		return nil
	})
}

// note tells the administrator what the panel changed and what it could not.
func (p *dbMovePlan) note() string {
	lines := []string{}
	for _, s := range p.st.Sites {
		lines = append(lines, "The WordPress site in "+s.Path+" uses the new address.")
	}
	lines = append(lines, fmt.Sprintf("Every other program that uses this database needs the host %s instead of %s; its name, user and password stay.", p.to.appHost(), p.from.appHost()))
	if p.to != nil && p.to.TLS {
		lines = append(lines, "The connection should use TLS.")
	}
	if len(p.files) > 0 {
		lines = append(lines, "The panel did not change these files, which name the database: "+strings.Join(p.files, ", ")+".")
	}
	note := strings.Join(append(lines, p.allNotes()...), "\n")
	if len(note) > dbMoveMaxNote {
		note = strings.ToValidUTF8(note[:dbMoveMaxNote], "") + " ..."
	}
	return note
}

func (p *dbMovePlan) allNotes() []string {
	if p.searchCut {
		return append(slices.Clone(p.notes), "The search for apps that use the database took too long: check their settings yourself.")
	}
	return p.notes
}

var dbRefusedRE = regexp.MustCompile(`ERROR 1\d{3} `)

// serverRefused: the server answered with an error, so the statement did nothing. The client's own
// errors (2000 and up: no connection, or one that broke) say less.
func serverRefused(err error) bool { return dbRefusedRE.MatchString(err.Error()) }

// makeUsers makes the users that the target does not have, without rights.
func (p *dbMovePlan) makeUsers() error {
	for _, user := range p.st.NewUsers {
		if err := rememberDBUser(p.to, user, true); err != nil {
			return err
		}
	}
	for _, u := range p.create {
		p.st.Made = append(p.st.Made, [2]string{u.name, u.host})
		if err := p.st.save(); err != nil { // before it is made: a crash in between must not leave it
			return err
		}
		if _, err := p.to.script("", fmt.Sprintf("CREATE USER '%s'@'%s' %s;", u.name, u.host, u.login)); err != nil {
			if serverRefused(err) { // somebody else's of this name since the check: never dropped as ours
				p.st.Made = p.st.Made[:len(p.st.Made)-1]
				_ = p.st.save()
			}
			return err
		}
	}
	return nil
}

// copyTables streams the tables from one server into the other. No file: the password hashes and the
// data are nowhere on disk, and no room is needed here. Without --hex-blob, which doubles binary data: a
// file of 9 MB in a row would pass the 16 MB that a server takes in one statement by default.
func (p *dbMovePlan) copyTables(clock *copyClock) error {
	args := []string{"--single-transaction", "--quick", "--skip-triggers", "--skip-comments", "--no-tablespaces", "--default-character-set=utf8mb4", "--max-allowed-packet=1G"}
	for _, view := range p.views { // createPrograms makes them
		args = append(args, "--ignore-table="+p.st.Name+"."+view)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dump := p.from.command(ctx, "mariadb-dump", append(args, p.st.Name)...)
	stderr := &cappedBuffer{limit: 1 << 14}
	dump.Stderr = stderr
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	dump.Stdout = w
	err = dump.Start()
	w.Close()
	if err != nil {
		return err
	}
	failed := p.to.importSQL(clock, p.st.Name, "the tables", r)
	if failed != nil {
		cancel()
	}
	// A dump that broke off looks like a whole one to the import.
	if err := dump.Wait(); err != nil && failed == nil {
		return fmt.Errorf("reading the database: %s", lastLines(stderr.String()+"\n"+err.Error(), 3))
	}
	return failed
}

// compare checks that both hold the same: tables with their engine, columns, indexes and rows, and
// every view, routine, trigger and event.
func (p *dbMovePlan) compare(clock *copyClock) error {
	sides := [2]map[string]string{}
	for i, s := range []*dbServer{p.from, p.to} {
		side, err := dbContents(clock, s, p.st.Name)
		if err != nil {
			return err
		}
		sides[i] = side
	}
	for what, want := range sides[0] {
		if got, there := sides[1][what]; !there {
			return fmt.Errorf("the copy is not whole: %s is missing", wpText(what, 100))
		} else if got != want {
			return fmt.Errorf("the copy differs: %s has %s, the original %s", wpText(what, 100), wpText(got, 60), wpText(want, 60))
		}
	}
	if len(sides[0]) != len(sides[1]) {
		return errors.New("the copy holds more than the original")
	}
	return nil
}

func dbContents(clock *copyClock, s *dbServer, db string) (map[string]string, error) {
	out := map[string]string{}
	rows, err := s.query("", fmt.Sprintf(`SET NAMES utf8mb4;
SELECT 'table',TABLE_NAME,CONCAT(TABLE_TYPE,' ',COALESCE(ENGINE,'')) FROM information_schema.TABLES WHERE TABLE_SCHEMA='%[1]s'
UNION ALL SELECT 'columns of',TABLE_NAME,COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA='%[1]s' GROUP BY TABLE_NAME
UNION ALL SELECT 'indexes of',TABLE_NAME,COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA='%[1]s' GROUP BY TABLE_NAME
UNION ALL SELECT 'foreign keys of',TABLE_NAME,COUNT(*) FROM information_schema.TABLE_CONSTRAINTS WHERE TABLE_SCHEMA='%[1]s' AND CONSTRAINT_TYPE='FOREIGN KEY' GROUP BY TABLE_NAME;`, db))
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r[0]+" "+r[1]] = r[2]
	}
	for _, r := range rows {
		if r[0] != "table" || strings.HasPrefix(r[2], "VIEW") {
			continue
		}
		what := "COUNT(*)"
		if strings.HasPrefix(r[2], "SEQUENCE") {
			what = "next_not_cached_value"
		}
		n, err := s.query(db, "SET NAMES utf8mb4; SELECT "+what+" FROM "+sqlIdent(r[1])+";")
		if err != nil {
			return nil, err
		}
		if len(n) != 1 {
			return nil, errors.New("unexpected answer of the database server")
		}
		out["rows of "+r[1]] = n[0][0]
		clock.touch()
	}
	programs, err := dbPrograms(s, db)
	if err != nil {
		return nil, err
	}
	for _, program := range programs {
		out[strings.ToLower(program.kind)+" "+program.name] = "sql_mode " + program.mode
	}
	return out, nil
}

// settle ends a move whose run is over or was cut off: back before the commit, forward after it. It
// may run any number of times.
func (st *dbMoveState) settle() error {
	reg, err := readDBRegistry()
	if err != nil {
		return err
	}
	from, err := reg.server(st.From)
	if err != nil {
		return err
	}
	if st.committed(reg) {
		to, err := reg.server(st.To)
		if err != nil {
			return err
		}
		p := &dbMovePlan{from: from, to: to}
		if !st.Done {
			grants, err := st.open(p, false)
			if err != nil {
				return err
			}
			if err := to.rights(grants, true); err != nil {
				return err
			}
			st.Done = true
			if err := st.save(); err != nil {
				return err
			}
		}
		if there, err := to.hasDatabase(st.Name); err != nil {
			return err
		} else if there {
			if err := st.events(to, true, p.hostOn); err != nil {
				return err
			}
		}
		return os.Remove(dbMovePath(st.Name))
	}
	if !st.Frozen {
		return os.Remove(dbMovePath(st.Name))
	}
	if !st.Back {
		grants, err := st.open(nil, false)
		if err != nil {
			return err
		}
		// The rights first and alone: nothing else that fails may keep the database closed.
		if err := from.rights(grants, true); err != nil {
			return err
		}
		if err := st.events(from, true, sameHost); err != nil {
			return err
		}
	}
	to, err := reg.server(st.To) // only now: a target with a fault must not keep the source closed
	if err != nil {
		return err
	}
	if !st.Back {
		failed := []error{}
		if err := panelUserHome(st.Username, st.Home); err != nil && len(st.Sites) > 0 {
			failed = append(failed, err)
		} else {
			st.deadline = time.Now().Add(5 * time.Minute)
			for _, site := range st.Sites {
				if err := st.siteBack(site, to); err != nil {
					failed = append(failed, fmt.Errorf("WordPress in %s: %w", site.Path, err))
				}
			}
		}
		// A few times only: the file is the customer's, and one that never can be read must not keep the
		// copy on the target for good.
		if err := errors.Join(failed...); err != nil {
			if st.Tries++; st.Tries < 5 {
				_ = st.save()
				return err
			}
			log.Printf("database move of %s taken back, but the address of its database is not: %v", st.Name, err)
		}
		st.Back = true
		if err := st.save(); err != nil {
			return err
		}
	}
	if st.MadeDB {
		if _, err := to.script("", "DROP DATABASE IF EXISTS "+sqlIdent(st.Name)+";"); err != nil {
			return err
		}
	}
	if err := st.dropMade(to); err != nil {
		return err
	}
	return os.Remove(dbMovePath(st.Name))
}

// dropMade takes the rights and the users of the move from the target. A user that has got rights on
// another database there meanwhile stays.
func (st *dbMoveState) dropMade(to *dbServer) error {
	grants, err := to.grants([]string{st.Name})
	if err != nil {
		return err
	}
	revokes := []string{}
	for _, g := range grants {
		if slices.ContainsFunc(st.Grants, func(m dbMoveGrant) bool { return m.User == g.user }) && st.MadeDB && databaseHost(g.host) {
			revokes = append(revokes, strings.TrimSuffix(revokeSQL(g), ";\n"))
		}
	}
	if err := to.rights(revokes, true); err != nil {
		return err
	}
	kept := map[string]bool{}
	for _, u := range st.Made {
		used, err := to.count(fmt.Sprintf("SELECT (SELECT COUNT(*) FROM mysql.db WHERE User='%[1]s')+(SELECT COUNT(*) FROM mysql.tables_priv WHERE User='%[1]s')+(SELECT COUNT(*) FROM mysql.procs_priv WHERE User='%[1]s' AND Db<>'%[2]s');", u[0], st.Name))
		if err != nil {
			return err
		}
		if used > 0 {
			kept[u[0]] = true
		} else if _, err := to.script("", fmt.Sprintf("DROP USER IF EXISTS '%s'@'%s';", u[0], u[1])); err != nil {
			return err
		}
	}
	for _, user := range st.NewUsers {
		if !kept[user] {
			if err := rememberDBUser(to, user, false); err != nil {
				return err
			}
		}
	}
	return nil
}

// settleMoves runs when the agent starts and after a move that could not end, until none is left.
func settleMoves() {
	for wait := 2 * time.Second; ; wait = min(2*wait, 5*time.Minute) {
		dbMoveMu.Lock()
		moves, left := dbMoves(), 0
		for i := range moves {
			if err := moves[i].settle(); err != nil {
				left++
				log.Printf("database move of %s cut off, not settled yet: %s", moves[i].Name, dbHashAnyRE.ReplaceAllString(err.Error(), "*"))
			}
		}
		dbMoveMu.Unlock()
		if left == 0 {
			return
		}
		time.Sleep(wait)
	}
}

// databaseMoveClean is the op database.move.clean: {name, serverId}. It deletes the copy that a move
// left on that server, and never the database in use: only the registry's list of old copies says
// what one is. It does not wait for a move of another database; dbMoveGuard keeps it from this one's.
func databaseMoveClean(payload map[string]any) (map[string]any, error) {
	name, server := str(payload, "name"), intValue(payload, "serverId", -1)
	if !detectDBAllowed(name) || server < 0 {
		return nil, errors.New("invalid database or server")
	}
	if err := dbMoveGuard("database.move.clean", payload); err != nil {
		return nil, err
	}
	reg, err := readDBRegistry()
	if err != nil {
		return nil, err
	}
	old, left := reg.Old[name]
	if !left {
		return map[string]any{"name": name, "deleted": true}, nil // it ran before
	}
	if old.Server != server {
		return nil, errors.New("the old copy is on another server: load the page again")
	}
	s, err := reg.server(server)
	if err != nil {
		return nil, err
	}
	if _, err := s.script("", "DROP DATABASE IF EXISTS "+sqlIdent(name)+";"); err != nil {
		return nil, err
	}
	for _, u := range old.Users {
		if !databaseIdent(u[0]) || !databaseHost(u[1]) || systemDBUsers[u[0]] {
			continue
		}
		if err := s.dropMovedUser(u[0], u[1]); err != nil {
			return nil, err
		}
	}
	return map[string]any{"name": name, "deleted": true}, changeDBRegistry(func(reg *dbRegistry) error { delete(reg.Old, name); return nil })
}

// dropMovedUser drops a user that has no rights left on s and lives on another server. One that is
// only here stays: it may be a further user the customer keeps for later.
func (s *dbServer) dropMovedUser(user, host string) error {
	if ours, err := dbUserRecorded(s, user); err != nil || !ours {
		return err
	}
	rights, err := s.count(fmt.Sprintf("SELECT (SELECT COUNT(*) FROM mysql.db WHERE User='%[1]s')+(SELECT COUNT(*) FROM mysql.tables_priv WHERE User='%[1]s')+(SELECT COUNT(*) FROM mysql.procs_priv WHERE User='%[1]s');", user))
	if err != nil || rights > 0 {
		return err
	}
	servers, err := userServers(user)
	if err != nil {
		return err
	}
	for _, other := range servers {
		if other.id() == s.id() {
			continue
		}
		there, err := other.hasUser(user)
		if err != nil {
			return err
		}
		if there {
			if _, err := s.script("", fmt.Sprintf("DROP USER IF EXISTS '%s'@'%s';", user, host)); err != nil {
				return err
			}
			if hosts, err := s.userHosts(user); err != nil || len(hosts) > 0 {
				return err
			}
			return rememberDBUser(s, user, false)
		}
	}
	return nil
}
