// Customer databases on another MariaDB server (docs/DATABASES.md).
//
// Every MariaDB client call of the agent goes through dbServer: nil is the local server (the
// socket, as root), anything else is a server the administrator added. The agent keeps its own
// record of which database is where, because some work has no panel behind it (the cleanup of
// sign-on users, a rename cut off by a crash) and because a name that is not found must never be
// taken for a local one: DROP DATABASE IF EXISTS would report success and leave the real one.
//
// The panel's own database is always local, and a server that holds it is refused.

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
)

var (
	dbServersDir = "/etc/otono/db-servers" // 0700, root only: the files hold the passwords
	dbCADir      = "/etc/pki/tls/certs"    // phpMyAdmin's PHP reads the CA certificates here
	dbSystemCA   = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
	dbServersMu  sync.Mutex // one change of the registry at a time
)

// dbServer is a MariaDB server for customer databases; nil is the local one.
type dbServer struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	Host string `json:"host"`
	Port int    `json:"port"`
	User string `json:"user"`
	TLS  bool   `json:"tls"`
	CA   bool   `json:"ca"` // a certificate of its own; otherwise the system's list is asked
	// ClientHost is this panel server as that server sees it: users are made for it, never for %.
	ClientHost string `json:"clientHost"`
}

var localDB *dbServer

// dbRegistry is servers.json. Databases and Users name only what is not local.
type dbRegistry struct {
	Default   int              `json:"default"` // for databases nobody chose a server for; 0: local
	Servers   []dbServer       `json:"servers"`
	Databases map[string]int   `json:"databases"`
	Users     map[string][]int `json:"users"`
	// Old are the copies that moves left behind (db_move.go), by name. Nobody may use one, and
	// nothing else is made or opened in its place.
	Old map[string]dbOldCopy `json:"old,omitempty"`
}

func (s *dbServer) id() int {
	if s == nil {
		return 0
	}
	return s.ID
}

// userHost is the host part of the database users this server's sites sign in with.
func (s *dbServer) userHost() string {
	if s == nil {
		return "localhost"
	}
	return s.ClientHost
}

// appHost is what an app on this server puts in its configuration.
func (s *dbServer) appHost() string {
	switch {
	case s == nil:
		return "127.0.0.1"
	case s.Port == 3306:
		return s.Host
	}
	return fmt.Sprintf("%s:%d", s.Host, s.Port)
}

// appArgs are the address and TLS settings for a client that an account runs.
func (s *dbServer) appArgs() []string {
	if s == nil {
		return []string{"--host=127.0.0.1"}
	}
	args := []string{"--host=" + s.Host, fmt.Sprintf("--port=%d", s.Port)}
	return append(args, s.tlsArgs()...)
}

func (s *dbServer) tlsArgs() []string {
	switch {
	case s == nil:
		return nil
	case s.TLS:
		return []string{"--ssl", "--ssl-verify-server-cert", "--ssl-ca=" + s.caFile()}
	}
	return []string{"--skip-ssl"}
}

func (s *dbServer) confFile() string {
	return filepath.Join(dbServersDir, fmt.Sprintf("%d.cnf", s.ID))
}

func (s *dbServer) caFile() string {
	if s.CA {
		return filepath.Join(dbCADir, fmt.Sprintf("otono-db-%d.pem", s.ID))
	}
	return dbSystemCA
}

// conf is a [client] file for user. The quoting is the option file's own: \ and " are escaped,
// and a # in quotes does not start a comment.
func (s *dbServer) conf(user, password string) string {
	quote := func(v string) string { return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"` }
	text := "[client]\nuser=" + quote(user) + "\npassword=" + quote(password) + "\n"
	if s == nil {
		return text
	}
	text += fmt.Sprintf("host=%s\nport=%d\nprotocol=tcp\n", s.Host, s.Port)
	if s.TLS {
		// Both, always: without the check a client takes any certificate (10.11 does by default).
		text += "ssl\nssl-verify-server-cert\nssl-ca=" + s.caFile() + "\n"
	} else {
		text += "skip-ssl\n"
	}
	return text + "\n[mysql]\nconnect-timeout=10\n" // the mariadb client's own group; a dump does not know it
}

// defaultsArg names a login file to a client. A remote server's is the only file read: the local
// my.cnf may name a socket.
func (s *dbServer) defaultsArg(path string) string {
	if s == nil {
		return "--defaults-extra-file=" + path
	}
	return "--defaults-file=" + path
}

// command runs a MariaDB client as the administrator of the server.
func (s *dbServer) command(ctx context.Context, program string, args ...string) *exec.Cmd {
	first := "-uroot"
	if s != nil {
		first = "--defaults-file=" + s.confFile() // must be the first argument
	}
	cmd := exec.CommandContext(ctx, program, append([]string{first}, args...)...)
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

// open is a connection to a database as the server's administrator that takes one statement at a time.
func (s *dbServer) open(database string) (*sql.DB, error) {
	cfg := mysql.NewConfig()
	cfg.DBName, cfg.Timeout = database, 10*time.Second
	if s == nil { // root signs in by the socket, like the client in command
		rows, err := s.query("", "SELECT @@socket;")
		if err != nil {
			return nil, err
		}
		cfg.User, cfg.Net, cfg.Addr = "root", "unix", rows[0][0]
	} else {
		raw, err := os.ReadFile(s.confFile())
		if err != nil {
			return nil, err
		}
		cfg.User, cfg.Passwd = s.User, confPassword(string(raw))
		cfg.Net, cfg.Addr = "tcp", net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
		if s.TLS {
			pem, err := os.ReadFile(s.caFile())
			if err != nil {
				return nil, err
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(pem) {
				return nil, errors.New("the CA certificate of the database server cannot be read")
			}
			cfg.TLS = &tls.Config{RootCAs: roots, ServerName: s.Host}
		}
	}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(connector), nil
}

// confPassword reads the password back from a file that conf wrote.
func confPassword(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if value, ok := strings.CutPrefix(line, `password="`); ok {
			return strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(strings.TrimSuffix(value, `"`))
		}
	}
	return ""
}

// script runs SQL as the server's administrator. It goes in through stdin: arguments show in the
// process list, and some of it holds passwords.
func (s *dbServer) script(database, script string) (string, error) {
	return s.scriptCtx(context.Background(), database, script)
}

// scriptSoon is for short statements that hold up others: a server that accepts the connection and
// then says nothing must not stop every job behind it.
func (s *dbServer) scriptSoon(script string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return s.scriptCtx(ctx, "", script)
}

func (s *dbServer) scriptCtx(ctx context.Context, database, script string) (string, error) {
	args := []string{"-N", "-B", "--binary-mode", "--sandbox", "--comments"}
	if database != "" {
		args = append(args, database)
	}
	cmd := s.command(ctx, "mariadb", args...)
	cmd.Stdin = strings.NewReader(script)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		what := clientError(stderr.String())
		if what == "" {
			what = err.Error()
		}
		if s != nil {
			return "", fmt.Errorf("database server %s: %s", s.Name, what)
		}
		return "", fmt.Errorf("mysql: %s", what)
	}
	return strings.TrimRight(string(out), "\n"), nil
}

// clientError is what the MariaDB client said, without the statement that it prints between two
// lines of dashes before the error: that one can hold a password or rows of a customer's table, and
// errors go into the panel's jobs and logs.
func clientError(text string) string {
	const line = "--------------\n"
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if from := strings.Index(text, line); from >= 0 {
		end := strings.LastIndex(text, line)
		if end == from { // cut off: nothing of the statement may stay
			return strings.TrimSpace(text[:from])
		}
		text = text[:from] + strings.TrimLeft(text[end+len(line):], "\n")
	}
	return strings.TrimSpace(text)
}

// query returns the rows of a query: fields by tab, with the client's escapes taken back.
func (s *dbServer) query(database, query string) ([][]string, error) {
	out, err := s.script(database, query)
	if err != nil {
		return nil, err
	}
	return dbRows(out), nil
}

// dbRows splits what scriptCtx returned.
func dbRows(out string) [][]string {
	if out == "" {
		return nil
	}
	unescape := strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t", `\0`, "\x00")
	rows := [][]string{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Split(line, "\t")
		for i := range fields {
			fields[i] = unescape.Replace(fields[i])
		}
		rows = append(rows, fields)
	}
	return rows
}

// count runs a SELECT COUNT(*).
func (s *dbServer) count(query string) (int, error) {
	rows, err := s.query("", query)
	if err != nil {
		return 0, err
	}
	n := 0
	if len(rows) != 1 {
		return 0, errors.New("unexpected answer of the database server")
	}
	_, err = fmt.Sscan(rows[0][0], &n)
	return n, err
}

func (s *dbServer) hasDatabase(name string) (bool, error) {
	n, err := s.count("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='" + name + "';")
	return n > 0, err
}

func (s *dbServer) hasUser(name string) (bool, error) {
	n, err := s.count("SELECT COUNT(*) FROM mysql.user WHERE User='" + name + "';")
	return n > 0, err
}

// ---- the registry --------------------------------------------------------------------

func dbRegistryFile() string { return filepath.Join(dbServersDir, "servers.json") }

// readDBRegistry: no file is a server without remote databases. Login files without it mean it
// was lost, and then no database may be taken for a local one.
func readDBRegistry() (dbRegistry, error) {
	reg := dbRegistry{Databases: map[string]int{}, Users: map[string][]int{}, Old: map[string]dbOldCopy{}}
	raw, err := os.ReadFile(dbRegistryFile())
	if os.IsNotExist(err) {
		if left, _ := filepath.Glob(filepath.Join(dbServersDir, "[0-9]*.cnf")); len(left) > 0 {
			return reg, errors.New("the list of databases on other servers is missing (" + dbRegistryFile() + "); restart the panel to write it again")
		}
		return reg, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &reg)
	}
	if err != nil {
		return reg, fmt.Errorf("list of database servers: %w", err)
	}
	if reg.Databases == nil {
		reg.Databases = map[string]int{}
	}
	if reg.Users == nil {
		reg.Users = map[string][]int{}
	}
	if reg.Old == nil {
		reg.Old = map[string]dbOldCopy{}
	}
	return reg, nil
}

// changeDBRegistry changes the file under the lock.
func changeDBRegistry(change func(*dbRegistry) error) error {
	dbServersMu.Lock()
	defer dbServersMu.Unlock()
	reg, err := readDBRegistry()
	if err != nil {
		return err
	}
	if err := change(&reg); err != nil {
		return err
	}
	return writeDBRegistry(reg)
}

func writeDBRegistry(reg dbRegistry) error {
	raw, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dbServersDir, 0700); err != nil {
		return err
	}
	return writeFileAtomic(dbRegistryFile(), raw, 0600)
}

func (reg dbRegistry) server(id int) (*dbServer, error) {
	if id == 0 {
		return nil, nil
	}
	for i := range reg.Servers {
		if reg.Servers[i].ID == id {
			if reg.Servers[i].ClientHost == "" {
				return nil, fmt.Errorf("the database server %s has not been reached yet: test it under Databases, Database servers", reg.Servers[i].Name)
			}
			return &reg.Servers[i], nil
		}
	}
	return nil, errors.New("the database's server is not known here")
}

// errOnlyOldCopy: the database is gone, and what has its name is the copy that a move left behind.
var errOnlyOldCopy = errors.New("only the old copy of this database is left, from a move to another server: delete it under Databases, Database servers")

// at is the server a database is on; nil is the local one.
func (reg dbRegistry) at(database string) (*dbServer, error) {
	id := reg.Databases[database]
	if old, left := reg.Old[database]; left && old.Server == id {
		return nil, errOnlyOldCopy
	}
	return reg.server(id)
}

// serverOf is at for the registry as it is now.
func serverOf(database string) (*dbServer, error) {
	reg, err := readDBRegistry()
	if err != nil {
		return nil, err
	}
	return reg.at(database)
}

// defaultDBServer is where an installer's database goes.
func defaultDBServer() (*dbServer, error) {
	reg, err := readDBRegistry()
	if err != nil {
		return nil, err
	}
	return reg.server(reg.Default)
}

// databasePlaceNote says where imported or restored databases are when there are other servers: the
// settings that come with them may name another place. A backup does not say where they were.
// foreign: the settings come from another panel and cannot name one of these servers.
func databasePlaceNote(databases []string, foreign bool) string {
	reg, err := readDBRegistry()
	if err != nil {
		return ""
	}
	here, elsewhere, notes := false, []string{}, []string{}
	for _, db := range databases {
		if s, err := reg.server(reg.Databases[db]); err == nil && s != nil {
			elsewhere = append(elsewhere, db+" on "+s.appHost())
		} else {
			here = true
		}
	}
	if here && len(reg.Servers) > 0 {
		notes = append(notes, "the databases were made on this server, not on another database server; a site whose settings name another one needs 127.0.0.1 there")
	}
	if foreign && len(elsewhere) > 0 {
		notes = append(notes, "the site's settings must name the server of these databases: "+strings.Join(elsewhere, ", "))
	}
	return strings.Join(notes, "; ")
}

// rememberDatabase records where a database is, and its user; before they are made, so that one
// made just before a crash is not lost.
func rememberDatabase(s *dbServer, database, user string) error {
	if s == nil {
		return nil
	}
	return changeDBRegistry(func(reg *dbRegistry) error {
		if id, ok := reg.Databases[database]; ok && id != s.ID {
			return errors.New("the database is on another server")
		}
		reg.Databases[database] = s.ID
		if user != "" && !slices.Contains(reg.Users[user], s.ID) {
			reg.Users[user] = append(reg.Users[user], s.ID)
		}
		return nil
	})
}

// claimDatabase records a new database before it is made, when nobody has the names yet: CREATE
// DATABASE IF NOT EXISTS would otherwise open somebody else's database on that server.
func claimDatabase(s *dbServer, database, user string) error {
	if !detectDBAllowed(database) {
		return errors.New("invalid database name")
	}
	reg, err := readDBRegistry()
	if err != nil {
		return err
	}
	for _, st := range dbMoves() { // a move that failed still has to drop what it made there
		if st.Name == database && st.To == s.id() && !st.Done && !st.committed(reg) {
			return errors.New("a move of a database of this name is not cleaned up yet: try again later")
		}
	}
	at, known := reg.Databases[database]
	if known && at != s.id() {
		return errors.New("a database of this name exists already on another server")
	}
	// The live database is made again where it is (a job that runs twice), never the copy.
	if old, left := reg.Old[database]; left && (!known && s != nil || old.Server == s.id()) {
		return errOnlyOldCopy
	}
	if s == nil {
		return nil
	}
	if !known {
		for _, where := range []*dbServer{nil, s} {
			there, err := where.hasDatabase(database)
			if err != nil {
				return err
			}
			if there {
				return errors.New("a database of this name exists already")
			}
		}
	}
	if user != "" && !slices.Contains(reg.Users[user], s.ID) {
		there, err := s.hasUser(user)
		if err != nil {
			return err
		}
		if there {
			return errors.New("a database user of this name exists already on " + s.Name)
		}
	}
	return rememberDatabase(s, database, user)
}

// createEmptyDatabase makes a database for an import or a restore: where it was, otherwise here and
// not on the server for new databases. The site that comes with it names localhost in its settings.
func createEmptyDatabase(database string) error {
	s, err := serverOf(database)
	if err != nil {
		return err
	}
	return createDatabaseOn(s, database)
}

func createDatabaseOn(s *dbServer, database string) error {
	if err := claimDatabase(s, database, ""); err != nil {
		return err
	}
	_, err := s.script("", "CREATE DATABASE "+sqlIdent(database)+" CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
	if err != nil {
		if there, checked := s.hasDatabase(database); checked == nil && !there {
			_ = forgetDatabase(database)
		}
	}
	return err
}

func forgetDatabase(database string) error {
	reg, err := readDBRegistry()
	if _, known := reg.Databases[database]; err != nil || !known {
		return err
	}
	return changeDBRegistry(func(reg *dbRegistry) error { delete(reg.Databases, database); return nil })
}

// rememberDBUser records that a user is on s, or (there false) no longer is.
func rememberDBUser(s *dbServer, user string, there bool) error {
	if s == nil {
		return nil
	}
	return changeDBRegistry(func(reg *dbRegistry) error {
		ids := slices.DeleteFunc(reg.Users[user], func(id int) bool { return id == s.ID })
		if there {
			ids = append(ids, s.ID)
		}
		if reg.Users[user] = ids; len(ids) == 0 {
			delete(reg.Users, user)
		}
		return nil
	})
}

// dropNewDatabase undoes a database, and its user when there is one, after a failed install.
func dropNewDatabase(database, user string) {
	s, err := serverOf(database)
	if err != nil {
		return
	}
	script := "DROP DATABASE IF EXISTS " + sqlIdent(database) + ";"
	if ours, err := dbUserRecorded(s, user); err != nil || !ours {
		user = "" // the claim was refused: a user of this name there is somebody else's
	}
	if user != "" {
		script += fmt.Sprintf(" DROP USER IF EXISTS '%s'@'%s';", user, s.userHost())
	}
	if _, err := s.script("", script); err != nil {
		return // still recorded, so it can be deleted later
	}
	if user != "" {
		_ = rememberDBUser(s, user, false)
	}
	_ = forgetDatabase(database)
}

// dropDBUser drops a user on every server it is on.
func dropDBUser(user string) error {
	servers, err := userServers(user)
	if err != nil {
		return err
	}
	for _, s := range servers {
		if err := s.dropUser(user); err != nil {
			return err
		}
	}
	return nil
}

func (s *dbServer) dropUser(user string) error {
	if _, err := s.script("", fmt.Sprintf("DROP USER IF EXISTS '%s'@'%s'; FLUSH PRIVILEGES;", user, s.userHost())); err != nil {
		return err
	}
	return rememberDBUser(s, user, false)
}

// dbUserRecorded: the panel made this user on s. On another server, a user that is not recorded
// belongs to somebody else who uses that server. Here every name is the panel's.
func dbUserRecorded(s *dbServer, user string) (bool, error) {
	if s == nil {
		return true, nil
	}
	reg, err := readDBRegistry()
	return slices.Contains(reg.Users[user], s.ID), err
}

// userServers are the servers a database user may exist on: always the local one, first.
func userServers(user string) ([]*dbServer, error) {
	reg, err := readDBRegistry()
	if err != nil {
		return nil, err
	}
	out := []*dbServer{nil}
	for _, id := range reg.Users[user] {
		s, err := reg.server(id)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// dbUserAnywhere: the user exists here or where the registry says.
func dbUserAnywhere(user string) (bool, error) {
	if !databaseIdent(user) {
		return false, errors.New("invalid user")
	}
	servers, err := userServers(user)
	if err != nil {
		return false, err
	}
	for _, s := range servers {
		if there, err := s.hasUser(user); err != nil || there {
			return there, err
		}
	}
	return false, nil
}

// dbServerGroup is some databases of one server.
type dbServerGroup struct {
	server *dbServer
	names  []string
}

// list is the names for an SQL IN (...). groupByServer checked them.
func (g dbServerGroup) list() string { return "'" + strings.Join(g.names, "','") + "'" }

// groupByServer splits databases by the server they are on.
func groupByServer(databases []string) ([]dbServerGroup, error) {
	reg, err := readDBRegistry()
	if err != nil {
		return nil, err
	}
	out := []dbServerGroup{}
	at := map[int]int{}
	for _, name := range databases {
		if !databaseIdent(name) {
			return nil, errors.New("invalid database name")
		}
		id := reg.Databases[name]
		i, seen := at[id]
		s, err := reg.at(name)
		if errors.Is(err, errOnlyOldCopy) {
			continue // the database is gone; one leftover must not stop the others
		}
		if err != nil {
			return nil, err
		}
		if !seen {
			i, at[id] = len(out), len(out)
			out = append(out, dbServerGroup{server: s})
		}
		out[i].names = append(out[i].names, name)
	}
	return out, nil
}

// dbHashRE: the password hash of MariaDB's usual login method. Another method has none that can
// be given to a second server.
var dbHashRE = regexp.MustCompile(`IDENTIFIED BY PASSWORD '(\*[0-9A-F]{40})'`)

// copyDBUser makes a user on s with the password it has on another server: the panel keeps no
// passwords, and the customer has one user with one password.
func copyDBUser(s *dbServer, user string) error {
	servers, err := userServers(user)
	if err != nil {
		return err
	}
	for _, from := range servers {
		if from.id() == s.id() {
			continue
		}
		rows, err := from.query("", fmt.Sprintf("SHOW CREATE USER '%s'@'%s';", user, from.userHost()))
		if err != nil || len(rows) == 0 {
			continue
		}
		m := dbHashRE.FindStringSubmatch(rows[0][0])
		if m == nil {
			return errors.New("the user's password cannot be taken to the database's server; set a new password for the user first")
		}
		if s != nil {
			// There but not recorded: somebody else's. Its password must not change.
			there, err := s.hasUser(user)
			if err != nil {
				return err
			}
			if there {
				return fmt.Errorf("a user of this name exists already on %s", s.Name)
			}
		}
		if _, err := s.script("", fmt.Sprintf("CREATE USER '%s'@'%s' IDENTIFIED BY PASSWORD '%s';", user, s.userHost(), m[1])); err != nil {
			return err
		}
		return rememberDBUser(s, user, true)
	}
	return errors.New("the database user does not exist")
}

// runRestoreGrants runs a backup's grants. Backups name users at localhost, whatever server they
// were on; each right goes to the server its database is on now.
func runRestoreGrants(script string) error {
	reg, err := readDBRegistry()
	if err != nil {
		return err
	}
	if len(reg.Servers) == 0 && len(reg.Old) == 0 {
		_, err := localDB.script("", script)
		return err
	}
	const nowhere = -1 // rights on an old copy: it stays closed
	places := maps.Clone(reg.Databases)
	for name := range reg.Old {
		if _, err := reg.at(name); errors.Is(err, errOnlyOldCopy) {
			places[name] = nowhere
		}
	}
	perServer, users, err := splitRestoreGrants(script, places)
	if err != nil {
		return err
	}
	delete(perServer, nowhere)
	for id, part := range perServer {
		s, err := reg.server(id)
		if err != nil {
			return err
		}
		if s != nil {
			part = strings.NewReplacer("@`localhost`", "@`"+s.ClientHost+"`", "@'localhost'", "@'"+s.ClientHost+"'").Replace(part)
		}
		for _, user := range users[id] {
			// The backup's statement would set the password of somebody else's user.
			if ours, err := dbUserRecorded(s, user); err != nil {
				return err
			} else if ours {
				continue
			}
			if there, err := s.hasUser(user); err != nil {
				return err
			} else if there {
				return fmt.Errorf("a user named %s exists already on %s", user, s.Name)
			}
		}
		if _, err := s.script("", part+"FLUSH PRIVILEGES;\n"); err != nil {
			return err
		}
		for _, user := range users[id] {
			if err := rememberDBUser(s, user, true); err != nil {
				return err
			}
		}
	}
	return nil
}

// splitRestoreGrants sorts the statements by server. "GRANT USAGE ON *.*" carries the password:
// it goes, first, to every server its user has a right on.
func splitRestoreGrants(script string, databases map[string]int) (map[int]string, map[int][]string, error) {
	rights, users := map[int]string{}, map[int][]string{}
	usage := map[string]string{}
	for _, line := range strings.Split(script, "\n") {
		stmt := strings.TrimSpace(line)
		user, target := grantUser(stmt), grantTarget(stmt)
		switch {
		case user == "" || target == "":
			if stmt != "" && !strings.HasPrefix(stmt, "--") && !strings.HasPrefix(stmt, "FLUSH PRIVILEGES") {
				return nil, nil, errors.New("a database right in the backup has a form the restore does not take")
			}
		case target == "*":
			usage[user] += stmt + "\n"
		default:
			id := databases[target]
			rights[id] += stmt + "\n"
			if !slices.Contains(users[id], user) {
				users[id] = append(users[id], user)
			}
		}
	}
	for id := range rights {
		first := ""
		for _, user := range users[id] {
			first += usage[user]
		}
		rights[id] = first + rights[id]
	}
	return rights, users, nil
}

// ---- adding and testing a server -------------------------------------------------------

var (
	dbHostNameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	dbAdminRE    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}$`)
	dbLabelRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}$`)
)

// dbServerPayload checks one server of a payload: {id, name, host, port, user, password, tls, ca}.
func dbServerPayload(p map[string]any) (s dbServer, password, ca string, err error) {
	s = dbServer{ID: intValue(p, "id", 0), Name: str(p, "name"), Host: str(p, "host"), Port: intValue(p, "port", 3306), User: str(p, "user"), TLS: boolValue(p, "tls")}
	password, _ = p["password"].(string)
	ca, _ = p["ca"].(string)
	s.CA = strings.TrimSpace(ca) != ""
	switch {
	case s.ID < 0 || !dbLabelRE.MatchString(s.Name):
		err = errors.New("invalid name of the database server")
	case !dbHostNameRE.MatchString(s.Host): // no IPv6: "host:port" in an app's settings would not name it
		err = errors.New("invalid address of the database server")
	case s.Port < 1 || s.Port > 65535:
		err = errors.New("invalid port of the database server")
	case !dbAdminRE.MatchString(s.User):
		err = errors.New("invalid administrator name of the database server")
	case password == "" || len(password) > 200 || strings.ContainsFunc(password, func(r rune) bool { return r < 32 || r == 127 }):
		err = errors.New("the database server's password is missing or holds control characters")
	case s.CA && !s.TLS:
		err = errors.New("a CA certificate needs TLS")
	case s.CA && (len(ca) > 1<<16 || strings.Contains(ca, "PRIVATE KEY") || !x509.NewCertPool().AppendCertsFromPEM([]byte(ca))):
		err = errors.New("the CA certificate is not a PEM certificate")
	}
	return s, password, ca, err
}

// install writes the server's login file and CA certificate.
func (s *dbServer) install(password, ca string) error {
	if err := os.MkdirAll(dbServersDir, 0700); err != nil {
		return err
	}
	if s.CA {
		if err := writeFileAtomic(s.caFile(), []byte(strings.TrimSpace(ca)+"\n"), 0644); err != nil {
			return err
		}
		_ = exec.Command("restorecon", s.caFile()).Run()
	}
	return writeFileAtomic(s.confFile(), []byte(s.conf(s.User, password)), 0600)
}

func (s *dbServer) uninstall() {
	_ = os.Remove(s.confFile())
	_ = os.Remove(s.detectFile())
	_ = os.Remove(filepath.Join(dbCADir, fmt.Sprintf("otono-db-%d.pem", s.ID)))
}

// probe signs in and checks that the panel may use the server; it sets ClientHost.
func (s *dbServer) probe() (map[string]any, error) {
	if ip := net.ParseIP(s.Host); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) || strings.EqualFold(s.Host, "localhost") {
		return nil, errors.New("this is the panel's own server; databases here need no database server")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	out, err := s.scriptCtx(ctx, "", "SELECT VERSION(), SUBSTRING_INDEX(USER(),'@',-1); SHOW SESSION STATUS LIKE 'Ssl_cipher'; SHOW GRANTS;")
	if err != nil {
		return nil, err
	}
	lines := strings.Split(out, "\n")
	first := strings.Split(lines[0], "\t")
	if len(lines) < 3 || len(first) != 2 {
		return nil, errors.New("unexpected answer of the database server")
	}
	version, seen := first[0], first[1]
	_, cipher, _ := strings.Cut(lines[1], "\t")
	if !strings.Contains(version, "MariaDB") {
		return nil, errors.New("the server is not MariaDB (it says " + version + "); MySQL keeps users and passwords in another way and is not supported")
	}
	if s.TLS && cipher == "" {
		return nil, errors.New("TLS is on, but the connection is not encrypted")
	}
	full := false
	for _, g := range lines[2:] {
		full = full || strings.HasPrefix(g, "GRANT ALL PRIVILEGES ON *.* TO ") && strings.HasSuffix(g, "WITH GRANT OPTION")
	}
	if !full {
		return nil, errors.New("the administrator needs all rights on the server: GRANT ALL PRIVILEGES ON *.* TO the user WITH GRANT OPTION")
	}
	// Whatever way leads there (a second address, a tunnel), the server with a panel's own
	// database is never one for customers.
	panel := []string{"otono_v3"}
	if own, err := panelDBName(); err == nil && tableNameRE.MatchString(own) {
		panel = append(panel, own)
	}
	n, err := s.count("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME IN ('" + strings.Join(panel, "','") + "');")
	if err != nil {
		return nil, err
	}
	if n > 0 {
		return nil, errors.New("this server holds a panel database; it cannot take customer databases")
	}
	// It goes into every CREATE USER: an exact host, no pattern.
	if !databaseHost(seen) || strings.ContainsAny(seen, "%_") {
		return nil, errors.New("the server does not say from which host it sees this server")
	}
	s.ClientHost = seen
	return map[string]any{"version": version, "clientHost": seen, "cipher": cipher, "encrypted": cipher != ""}, nil
}

// dbServerTest is the op dbserver.test: {server}. Nothing is kept.
func dbServerTest(payload map[string]any) (map[string]any, error) {
	server, _ := payload["server"].(map[string]any)
	s, password, ca, err := dbServerPayload(server)
	if err != nil {
		return nil, err
	}
	known := s.ID
	s.ID = -int(time.Now().UnixNano() % 1e12) // its own files, not those of the server in use
	defer s.uninstall()
	if err := s.install(password, ca); err != nil {
		return nil, err
	}
	result, err := s.probe()
	if err != nil {
		return nil, err
	}
	if reg, err := readDBRegistry(); err == nil && known != 0 {
		for _, old := range reg.Servers {
			if old.ID == known && old.ClientHost != "" && old.ClientHost != s.ClientHost {
				result["warning"] = "The database users were made for " + old.ClientHost + ", but the server now sees this server as " + s.ClientHost + ". Sites cannot sign in until this server has its old address again."
			}
		}
	}
	return result, nil
}

// dbServerSync is the op dbserver.sync: {servers, default, databases: {name: id}}. The panel sends
// its whole list at every start and change. What this server knows about a database wins over the
// panel's copy, which only fills in what is missing here (a lost file). A server goes away only
// when no database is on it. Returns the databases and, per server, why it cannot be used.
func dbServerSync(payload map[string]any) (map[string]any, error) {
	dbServersMu.Lock()
	defer dbServersMu.Unlock()
	lost := !fileExists(dbRegistryFile())
	reg, err := readDBRegistry()
	if err != nil && !lost {
		return nil, err // damaged, not missing: it may name databases the panel does not know
	}
	list, _ := payload["servers"].([]any)
	if lost && len(list) == 0 {
		return map[string]any{"databases": reg.Databases, "old": reg.Old, "errors": map[string]string{}}, nil
	}
	// Old copies this agent does not know: its list was lost, or the account came from another server.
	// One on this very server counts only in the first case, or it could be a new database by now.
	olds, _ := payload["old"].(map[string]any)
	for name := range olds {
		id := intValue(olds, name, -1)
		listed := slices.ContainsFunc(list, func(raw any) bool { p, _ := raw.(map[string]any); return intValue(p, "id", 0) == id })
		if _, known := reg.Old[name]; !known && databaseIdent(name) && (id == 0 && lost || id > 0 && listed && reg.Databases[name] != id) {
			// The panel's list may be older than a deletion that just ended.
			if s, err := reg.server(id); err == nil && !lost {
				if there, err := s.hasDatabase(name); err == nil && !there {
					continue
				}
			}
			reg.Old[name] = dbOldCopy{Server: id, At: time.Now().UTC()}
		}
	}
	databases, _ := payload["databases"].(map[string]any)
	for name := range databases {
		if _, known := reg.Databases[name]; !known && databaseIdent(name) {
			if id := intValue(databases, name, 0); id > 0 {
				// The panel's list is from before a move here: what is there is the old copy.
				if old, left := reg.Old[name]; left && old.Server == id {
					continue
				}
				// The panel's list may be older than a drop that just ended: only what is really
				// there comes back. When the server does not answer the entry comes back too,
				// because a database that is elsewhere must not be taken for a local one.
				if s, err := reg.server(id); err == nil && !lost {
					if there, err := s.hasDatabase(name); err == nil && !there {
						continue
					}
				}
				reg.Databases[name] = id
			}
		}
	}
	type entry struct {
		dbServer
		password, ca string
	}
	next := []entry{}
	has := func(id int) bool { return slices.ContainsFunc(next, func(e entry) bool { return e.ID == id }) }
	for _, raw := range list {
		p, _ := raw.(map[string]any)
		s, password, ca, err := dbServerPayload(p)
		if err != nil {
			return nil, err
		}
		if s.ID == 0 || has(s.ID) {
			return nil, errors.New("invalid list of database servers")
		}
		for _, old := range reg.Servers {
			if old.ID == s.ID && old.Host == s.Host && old.Port == s.Port {
				s.ClientHost = old.ClientHost // otherwise asked again below
			}
		}
		next = append(next, entry{s, password, ca})
	}
	// Everything is checked before the first file changes.
	for _, id := range reg.Databases {
		if !has(id) {
			return nil, errors.New("a database server that still holds databases cannot be removed")
		}
	}
	for name, old := range reg.Old {
		if old.Server != 0 && !has(old.Server) {
			return nil, errors.New("the old copy of the database " + name + " is still on that database server: delete it first")
		}
	}
	for _, st := range dbMoves() {
		if st.From != 0 && !has(st.From) || st.To != 0 && !has(st.To) {
			return nil, errors.New("the database " + st.Name + " is being moved from or to that database server")
		}
		for _, old := range reg.Servers {
			if (old.ID == st.From || old.ID == st.To) && slices.ContainsFunc(next, func(e entry) bool { return e.ID == old.ID && (e.Host != old.Host || e.Port != old.Port) }) {
				return nil, errors.New("the address stays while the database " + st.Name + " is being moved from or to that database server")
			}
		}
	}
	if reg.Default = intValue(payload, "default", 0); reg.Default != 0 && !has(reg.Default) {
		return nil, errors.New("the server for new databases is not in the list")
	}
	problems := map[string]string{}
	servers := []dbServer{}
	for _, e := range next {
		if err := e.install(e.password, e.ca); err != nil {
			return nil, err
		}
		if e.ClientHost == "" {
			if _, err := e.probe(); err != nil {
				problems[fmt.Sprint(e.ID)] = err.Error()
			}
		}
		servers = append(servers, e.dbServer)
	}
	gone := slices.DeleteFunc(slices.Clone(reg.Servers), func(s dbServer) bool { return has(s.ID) })
	for user, ids := range reg.Users {
		if reg.Users[user] = slices.DeleteFunc(ids, func(id int) bool { return !has(id) }); len(reg.Users[user]) == 0 {
			delete(reg.Users, user)
		}
	}
	reg.Servers = servers
	if lost {
		reg.findUsers()
	}
	if err := writeDBRegistry(reg); err != nil {
		return nil, err
	}
	for i := range gone {
		gone[i].uninstall()
	}
	return map[string]any{"databases": reg.Databases, "old": reg.Old, "errors": problems}, nil
}

// findUsers reads which users are on the other servers from their rights, after the file was lost.
func (reg *dbRegistry) findUsers() {
	for name, id := range reg.Databases {
		s, err := reg.server(id)
		if err != nil {
			continue
		}
		rows, err := s.query("", fmt.Sprintf("SELECT DISTINCT User FROM mysql.db WHERE REPLACE(Db,'\\\\','')='%s';", name))
		if err != nil {
			continue
		}
		for _, r := range rows {
			if databaseIdent(r[0]) && !slices.Contains(reg.Users[r[0]], id) {
				reg.Users[r[0]] = append(reg.Users[r[0]], id)
			}
		}
	}
}
