// Database servers besides the panel's own (administrators; docs/DATABASES.md).

package api

import (
	"database/sql"
	"errors"
	"maps"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/worker"
)

var (
	dbServerNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}$`)
	dbServerHostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	dbServerUserRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}$`)
)

type databaseServer struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	User      string `json:"user"`
	Password  string `json:"password,omitempty"` // taken, never given
	TLS       bool   `json:"tls"`
	CA        string `json:"ca"`
	Default   bool   `json:"default"`
	Databases int    `json:"databases"`
}

// check is the first check of what the administrator typed; the agent checks again.
func (d *databaseServer) check() error {
	d.Name, d.Host, d.User, d.CA = strings.TrimSpace(d.Name), strings.ToLower(strings.TrimSpace(d.Host)), strings.TrimSpace(d.User), strings.TrimSpace(d.CA)
	if d.Port == 0 {
		d.Port = 3306
	}
	ip := net.ParseIP(d.Host)
	switch {
	case !dbServerNameRE.MatchString(d.Name):
		return errors.New("Give the server a name of letters, digits, spaces, dots and dashes")
	case !dbServerHostRE.MatchString(d.Host):
		return errors.New("Enter the server's host name or IPv4 address")
	case d.Host == "localhost" || ip != nil && (ip.IsLoopback() || ip.IsUnspecified()):
		return errors.New("This is the panel's own server: databases here need no entry")
	case d.Port < 1 || d.Port > 65535:
		return errors.New("Invalid port")
	case !dbServerUserRE.MatchString(d.User):
		return errors.New("Invalid administrator name")
	case len(d.Password) > 200 || strings.ContainsFunc(d.Password, func(r rune) bool { return r < 32 || r == 127 }):
		return errors.New("The password is too long or holds control characters")
	case d.CA != "" && !d.TLS:
		return errors.New("A CA certificate needs TLS")
	}
	return nil
}

func (s *Server) databaseServerList() ([]databaseServer, error) {
	rows, err := s.Store.DB.Query(`SELECT s.id,s.name,s.host,s.port,s.username,s.tls,s.ca,s.is_default,(SELECT COUNT(*) FROM database_locations l WHERE l.server_id=s.id) FROM database_servers s ORDER BY s.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []databaseServer{}
	for rows.Next() {
		var d databaseServer
		if err := rows.Scan(&d.ID, &d.Name, &d.Host, &d.Port, &d.User, &d.TLS, &d.CA, &d.Default, &d.Databases); err != nil {
			return nil, err
		}
		items = append(items, d)
	}
	return items, rows.Err()
}

// databaseServers: GET /api/server/database-servers lists them; POST adds one, after the agent
// signed in there and found it fit.
func (s *Server) databaseServers(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		items, err := s.databaseServerList()
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"items": items})
		return
	}
	s.saveDatabaseServer(w, r, 0)
}

// databaseServer: PATCH changes one (an empty password keeps the old one), DELETE removes one
// that holds no databases.
func (s *Server) databaseServer(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid database server")
		return
	}
	if r.Method == http.MethodPatch {
		s.saveDatabaseServer(w, r, id)
		return
	}
	// An app removed with its database leaves its entry until the next look at the agent's list.
	_, _ = worker.SyncDatabaseServers(s.Store, s.Agent)
	var name string
	var used, copies, moves int
	if err := s.Store.DB.QueryRow(`SELECT name,(SELECT COUNT(*) FROM database_locations WHERE server_id=s.id),(SELECT COUNT(*) FROM database_old_copies WHERE server_id=s.id),
		(SELECT COUNT(*) FROM jobs WHERE type='database.move' AND status IN ('queued','running') AND JSON_VALUE(payload,'$.serverId')=s.id) FROM database_servers s WHERE id=?`, id).Scan(&name, &used, &copies, &moves); err != nil {
		writeError(w, 404, "not_found", "Database server not found")
		return
	}
	if used > 0 {
		writeError(w, 409, "conflict", strconv.Itoa(used)+" database(s) are on this server: move or delete them first")
		return
	}
	if copies > 0 || moves > 0 {
		writeError(w, 409, "conflict", "Old copies of moved databases are on this server, or a database is being moved to it: delete the copies or wait for the move first")
		return
	}
	// Inside a transaction: when the agent still knows databases there, the row stays.
	if err := s.changeDatabaseServers(new(int64), func(tx *sql.Tx) error {
		_, err := tx.Exec("DELETE FROM database_servers WHERE id=?", id)
		return err
	}); err != nil {
		writeError(w, 409, "agent_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "database_server.delete", "database_server", name, nil)
	writeJSON(w, 200, map[string]any{"deleted": true})
}

func (s *Server) saveDatabaseServer(w http.ResponseWriter, r *http.Request, id int64) {
	var body databaseServer
	if !decode(w, r, &body) {
		return
	}
	if err := body.check(); err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	// Sealed or not stored: without the key SealTOTP gives the password back as it is.
	if !security.TOTPKeyLoaded() {
		writeError(w, 409, "no_key", "The panel has no key to seal the password with ("+security.TOTPKeyFile+"). Restart the panel, then try again")
		return
	}
	if body.Password == "" {
		old, err := worker.DatabaseServerPayload(s.Store, id)
		if err != nil {
			writeError(w, 400, "validation_failed", "Enter the administrator's password")
			return
		}
		// The stored password only goes to the server it was given for.
		if old["host"] != body.Host || old["port"] != body.Port || old["user"] != body.User || (old["tls"] == true && !body.TLS) || old["ca"] != body.CA {
			writeError(w, 400, "validation_failed", "Enter the password again when the address, the administrator or the encryption changes")
			return
		}
		body.Password = old["password"].(string)
	}
	if id != 0 {
		var host string
		var port, used int
		if err := s.Store.DB.QueryRow("SELECT host,port,(SELECT COUNT(*) FROM database_locations WHERE server_id=s.id)+(SELECT COUNT(*) FROM database_old_copies WHERE server_id=s.id)+(SELECT COUNT(*) FROM jobs WHERE type='database.move' AND status IN ('queued','running') AND JSON_VALUE(payload,'$.serverId')=s.id) FROM database_servers s WHERE id=?", id).Scan(&host, &port, &used); err != nil {
			writeError(w, 404, "not_found", "Database server not found")
			return
		}
		if used > 0 && (host != body.Host || port != body.Port) {
			writeError(w, 409, "conflict", "The address stays while databases are on the server or move there: sites have it in their settings")
			return
		}
	}
	// The panel's own server must reach it. Another one that does not is only named in the answer: it may
	// be offline now.
	tested, err := s.testFromServers(w, map[string]any{"id": id, "name": body.Name, "host": body.Host, "port": body.Port, "user": body.User, "password": body.Password, "tls": body.TLS, "ca": body.CA})
	if err != nil {
		writeError(w, 400, "connection_failed", err.Error())
		return
	}
	err = s.changeDatabaseServers(&id, func(tx *sql.Tx) error {
		if id == 0 {
			res, err := tx.Exec("INSERT INTO database_servers(name,host,port,username,tls,ca) VALUES (?,?,?,?,?,?)", body.Name, body.Host, body.Port, body.User, body.TLS, body.CA)
			if err != nil {
				return err
			}
			if id, err = res.LastInsertId(); err != nil {
				return err
			}
		}
		sealed, err := security.SealTOTP(worker.DatabaseServerSecret(id), body.Password)
		if err != nil {
			return err
		}
		_, err = tx.Exec("UPDATE database_servers SET name=?,host=?,port=?,username=?,password=?,tls=?,ca=? WHERE id=?", body.Name, body.Host, body.Port, body.User, sealed, body.TLS, body.CA, id)
		return err
	})
	if err != nil {
		if isUnique(err) {
			writeError(w, 409, "conflict", "There is a database server of this name")
			return
		}
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "database_server.save", "database_server", body.Name, map[string]any{"host": body.Host, "port": body.Port, "user": body.User, "tls": body.TLS})
	tested["id"] = id
	writeJSON(w, 200, tested)
}

// changeDatabaseServers changes the table, then gives the agents the new list; when the panel's
// agent refuses it, the rows go back. id is the server that must answer (0: none, change may set
// it): another one that is down must not stop the administrator from moving away from it.
func (s *Server) changeDatabaseServers(id *int64, change func(*sql.Tx) error) error {
	before, err := s.databaseServerRows()
	if err != nil {
		return err
	}
	tx, err := s.Store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := change(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	problems, err := worker.SyncDatabaseServers(s.Store, s.Agent)
	if text := problems[strconv.FormatInt(*id, 10)]; err == nil && text != "" {
		err = errors.New(text)
	}
	if err != nil {
		if back := s.restoreDatabaseServers(before); back != nil {
			err = errors.Join(err, back)
		}
	}
	return err
}

// databaseServerRows are the rows as they are, sealed passwords included.
func (s *Server) databaseServerRows() ([][]any, error) {
	rows, err := s.Store.DB.Query("SELECT id,name,host,port,username,password,tls,ca,is_default FROM database_servers")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := [][]any{}
	for rows.Next() {
		var id, port int64
		var name, host, user, password, ca string
		var tls, def bool
		if err := rows.Scan(&id, &name, &host, &port, &user, &password, &tls, &ca, &def); err != nil {
			return nil, err
		}
		out = append(out, []any{id, name, host, port, user, password, tls, ca, def})
	}
	return out, rows.Err()
}

func (s *Server) restoreDatabaseServers(before [][]any) error {
	tx, err := s.Store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	keep := []any{int64(0)}
	for _, row := range before {
		keep = append(keep, row[0])
		if _, err := tx.Exec("INSERT INTO database_servers(id,name,host,port,username,password,tls,ca,is_default) VALUES (?,?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE name=VALUES(name),host=VALUES(host),port=VALUES(port),username=VALUES(username),password=VALUES(password),tls=VALUES(tls),ca=VALUES(ca),is_default=VALUES(is_default)", row...); err != nil {
			return err
		}
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(keep)), ",")
	if _, err := tx.Exec("DELETE FROM database_servers WHERE id NOT IN ("+marks+") AND id NOT IN (SELECT server_id FROM database_locations) AND id NOT IN (SELECT server_id FROM database_old_copies)", keep...); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_, err = worker.SyncDatabaseServers(s.Store, s.Agent)
	return err
}

// testFromServers has every server for accounts sign in to a database server: each has its own address
// there. The answer is the panel's own server's, with all of them in "servers"; the error too.
func (s *Server) testFromServers(w http.ResponseWriter, server map[string]any) (map[string]any, error) {
	extendWriteDeadline(w, 3*time.Minute)
	answers, err := s.askJoined("dbserver.test", map[string]any{"server": server})
	if err != nil {
		return nil, err
	}
	return databaseTestResult(answers)
}

func databaseTestResult(answers []askedServer) (map[string]any, error) {
	if len(answers) == 0 {
		return nil, errors.New("the servers could not be read")
	}
	servers := []map[string]any{}
	for _, a := range answers {
		row := map[string]any{"name": a.name}
		if a.err != nil {
			row["error"] = a.err.Error()
		}
		for _, key := range []string{"version", "clientHost", "encrypted", "warning"} {
			if value, ok := a.result[key]; ok && a.err == nil {
				row[key] = value
			}
		}
		servers = append(servers, row)
	}
	if answers[0].err != nil { // askJoined puts the panel's own server first
		if len(answers) == 1 {
			return nil, answers[0].err
		}
		problems := []string{}
		for _, a := range answers {
			if a.err != nil {
				problems = append(problems, a.name+": "+a.err.Error())
			}
		}
		return nil, errors.New(strings.Join(problems, "; "))
	}
	result := maps.Clone(answers[0].result)
	result["servers"] = servers
	return result, nil
}

// testDatabaseServer: POST /api/server/database-servers/{id}/test.
func (s *Server) testDatabaseServer(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid database server")
		return
	}
	server, err := worker.DatabaseServerPayload(s.Store, id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, 404, "not_found", "Database server not found")
		return
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	result, err := s.testFromServers(w, server)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// defaultDatabaseServer: PUT /api/server/database-servers/default {id}: where new databases go;
// 0 is the panel's own server.
func (s *Server) defaultDatabaseServer(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		ID int64 `json:"id"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.ID != 0 {
		var n int
		if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM database_servers WHERE id=?", body.ID).Scan(&n); err != nil || n == 0 {
			writeError(w, 404, "not_found", "Database server not found")
			return
		}
	}
	if err := s.changeDatabaseServers(&body.ID, func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE database_servers SET is_default=(id=?)", body.ID)
		return err
	}); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "database_server.default", "database_server", strconv.FormatInt(body.ID, 10), nil)
	writeJSON(w, 200, map[string]any{"id": body.ID})
}

// newDatabaseServer is the server for a new database: the one an administrator chose, otherwise
// the one for new databases.
func (s *Server) newDatabaseServer(chosen *int64, admin bool) (int64, error) {
	var id int64
	if chosen == nil || !admin {
		err := s.Store.DB.QueryRow("SELECT id FROM database_servers WHERE is_default=1 LIMIT 1").Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
		return id, err
	}
	if *chosen == 0 {
		return 0, nil
	}
	if err := s.Store.DB.QueryRow("SELECT id FROM database_servers WHERE id=?", *chosen).Scan(&id); err != nil {
		return 0, errors.New("database server not found")
	}
	return id, nil
}

// databaseSignOnServer is the server phpMyAdmin opens, and the caller's databases there. Without
// a choice it is the panel's own when the account has a database on it.
func (s *Server) databaseSignOnServer(choice string, dbs []string) (int64, []string, error) {
	at := map[string]int64{}
	rows, err := s.Store.DB.Query("SELECT name,server_id FROM database_locations")
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var id int64
		if err := rows.Scan(&name, &id); err != nil {
			return 0, nil, err
		}
		at[name] = id
	}
	id, err := pickSignOnServer(choice, dbs, at)
	if err != nil {
		return 0, nil, err
	}
	there := []string{}
	for _, db := range dbs {
		if at[db] == id {
			there = append(there, db)
		}
	}
	return id, there, nil
}

func pickSignOnServer(choice string, dbs []string, at map[string]int64) (int64, error) {
	if choice != "" {
		id, err := strconv.ParseInt(choice, 10, 64)
		if err != nil || id < 0 {
			return 0, errors.New("invalid database server")
		}
		return id, nil
	}
	if len(dbs) == 0 {
		return 0, nil
	}
	first := at[dbs[0]]
	for _, db := range dbs {
		if at[db] == 0 {
			return 0, nil
		}
	}
	return first, nil
}

// databaseServersOf lists the servers phpMyAdmin can open for the caller: every one for an
// administrator, those with a database of the account (app databases too) for a customer, who sees
// the address only. 0 is the panel's own.
func (s *Server) databaseServersOf(scope int64, servers map[int64]databaseServer) ([]map[string]any, error) {
	out := []map[string]any{}
	add := func(id int64) {
		item := map[string]any{"id": id, "host": "localhost"}
		if d, ok := servers[id]; ok {
			item["host"] = d.Host
			if scope == 0 {
				item["name"], item["default"] = d.Name, d.Default
			}
		}
		out = append(out, item)
	}
	if scope == 0 {
		add(0)
		for id := range servers {
			add(id)
		}
	} else {
		rows, err := s.Store.DB.Query(`SELECT DISTINCT COALESCE(l.server_id,0) FROM (SELECT name FROM account_databases WHERE account_id=? AND engine='mariadb' AND status='active'
			UNION SELECT db_name FROM app_services WHERE account_id=? AND db_name<>'') x LEFT JOIN database_locations l ON l.name=x.name`, scope, scope)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return nil, err
			}
			add(id)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["id"].(int64) < out[j]["id"].(int64) })
	return out, nil
}

// databaseServerAddresses gives each server's address by id, for the host a customer's app uses.
func (s *Server) databaseServerAddresses() (map[int64]databaseServer, error) {
	list, err := s.databaseServerList()
	out := map[int64]databaseServer{}
	for _, d := range list {
		out[d.ID] = d
	}
	return out, err
}
