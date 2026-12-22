package api

// Databases: further users of an account, their rights per database, and renaming, checking and
// repairing a database. MariaDB only, but for the rename.

import (
	"errors"
	"net/http"
	"sort"
	"strings"

	"otonopanel/v3/internal/security"
)

// maxDatabaseUsers is per account.
// shortcut: one number for everybody; make it a package limit when a plan sells users.
const maxDatabaseUsers = 100

// accountName builds "<account user>_<suffix>" for a database or a database user, and refuses a
// name that could be another account's: "_" is allowed in user names, so bob's "x_app" would be
// the "app" of the account bob_x, and bob's "x" a user named like that account itself.
func (s *Server) accountName(accountID int64, suffix string, limit int) (string, error) {
	suffix = strings.ToLower(strings.TrimSpace(suffix))
	if suffix == "" || !isSafeName(suffix) {
		return "", errors.New("Use letters, digits and _ for the name")
	}
	var username string
	if err := s.Store.DB.QueryRow("SELECT username FROM accounts WHERE id=?", accountID).Scan(&username); err != nil {
		return "", errors.New("Account not found")
	}
	name := username + "_" + suffix
	var other int
	// One count per table, not a UNION: on a new installation the two columns have different
	// collations, the UNION failed (error 1271) and every name was refused.
	const taken = `username=? OR LENGTH(username)>LENGTH(?) AND LEFT(?,LENGTH(username)+1)=CONCAT(username,'_')`
	if err := s.Store.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM accounts WHERE `+taken+`)+(SELECT COUNT(*) FROM account_former_names WHERE `+taken+`)`,
		name, username, name, name, username, name).Scan(&other); err != nil {
		return "", errors.New("The name could not be checked: " + err.Error())
	} else if other > 0 {
		return "", errors.New("This name belongs to another account: choose another one")
	}
	if len(name) > limit {
		return "", errors.New("The name is too long: at most " + security.Itoa(int64(limit-len(username)-1)) + " characters")
	}
	return name, nil
}

// databaseUserScope is the account a request is about: the caller's, or ?accountId= for an
// administrator.
func (s *Server) databaseUserScope(w http.ResponseWriter, r *http.Request) (accountID int64, endpoint string, ok bool) {
	accountID, ok = s.accountScope(w, r, "databases")
	if !ok {
		return 0, "", false
	}
	if accountID == 0 {
		accountID, _ = parseInt64(r.URL.Query().Get("accountId"))
	}
	if err := s.Store.DB.QueryRow("SELECT n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status='active'", accountID).Scan(&endpoint); err != nil {
		writeError(w, 404, "not_found", "Active account not found")
		return 0, "", false
	}
	return accountID, endpoint, true
}

// accountDBNames are the account's databases (app databases too) and its users; main marks the
// users made with a database, which go with it.
func (s *Server) accountDBNames(accountID int64) (databases []string, users map[string]bool, err error) {
	databases, users = []string{}, map[string]bool{}
	rows, err := s.Store.DB.Query(`SELECT name,username FROM account_databases WHERE account_id=? AND engine<>'postgres' AND status='active'
		UNION SELECT db_name,db_user FROM app_services WHERE account_id=? AND db_name<>''
		UNION SELECT '',username FROM account_database_users WHERE account_id=?`, accountID, accountID, accountID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, user string
		if err := rows.Scan(&name, &user); err != nil {
			return nil, nil, err
		}
		if name != "" {
			databases = append(databases, name)
		}
		if user != "" {
			users[user] = users[user] || name != ""
		}
	}
	sort.Strings(databases)
	return databases, users, rows.Err()
}

// listDatabaseUsers: GET /api/databases/users. Every database user with its rights, read from
// MariaDB: a restore or an import can have set them outside the panel.
func (s *Server) listDatabaseUsers(w http.ResponseWriter, r *http.Request) {
	accountID, endpoint, ok := s.databaseUserScope(w, r)
	if !ok {
		return
	}
	databases, users, err := s.accountDBNames(accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	result, err := s.Agent.Call(endpoint, "database.users", map[string]any{"databases": databases})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	grants, _ := result["grants"].(map[string]any)
	items := []map[string]any{}
	for user, main := range users {
		items = append(items, map[string]any{"username": user, "main": main, "grants": grants[user]})
	}
	sort.Slice(items, func(i, j int) bool { return items[i]["username"].(string) < items[j]["username"].(string) })
	writeJSON(w, 200, map[string]any{"items": items, "databases": databases, "allPrivileges": result["privileges"]})
}

// createDatabaseUser: POST /api/databases/users {name}. The password is shown once.
func (s *Server) createDatabaseUser(w http.ResponseWriter, r *http.Request) {
	accountID, endpoint, ok := s.databaseUserScope(w, r)
	if !ok {
		return
	}
	var body struct{ Name string }
	if !decode(w, r, &body) {
		return
	}
	name, err := s.accountName(accountID, body.Name, 64)
	if err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	var count, taken int
	if err := s.Store.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM account_database_users WHERE account_id=?),
		(SELECT COUNT(*) FROM account_databases WHERE username=?)+(SELECT COUNT(*) FROM app_services WHERE db_user=?)`, accountID, name, name).Scan(&count, &taken); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if count >= maxDatabaseUsers {
		writeError(w, 400, "limit_reached", "An account can have at most 100 further database users")
		return
	}
	if taken > 0 {
		writeError(w, 409, "conflict", "This database user exists")
		return
	}
	if _, err := s.Store.DB.Exec("INSERT INTO account_database_users(account_id,username) VALUES (?,?)", accountID, name); err != nil {
		writeError(w, 409, "conflict", "This database user exists")
		return
	}
	password := security.RandomToken(18)
	if _, err := s.Agent.Call(endpoint, "database.user", map[string]any{"action": "create", "username": name, "password": password}); err != nil {
		_, _ = s.Store.DB.Exec("DELETE FROM account_database_users WHERE username=?", name)
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	s.auditDatabase(r, "database.user.create", accountID, map[string]any{"user": name})
	writeJSON(w, 201, map[string]any{"username": name, "password": password})
}

// databaseUserPassword: POST /api/databases/users/{name}/password.
func (s *Server) databaseUserPassword(w http.ResponseWriter, r *http.Request) {
	accountID, endpoint, name, _, ok := s.ownDatabaseUser(w, r, r.PathValue("name"))
	if !ok {
		return
	}
	password := security.RandomToken(18)
	if _, err := s.Agent.Call(endpoint, "database.user", map[string]any{"action": "password", "username": name, "password": password}); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	s.auditDatabase(r, "database.user.password", accountID, map[string]any{"user": name})
	writeJSON(w, 200, map[string]any{"username": name, "password": password})
}

// deleteDatabaseUser: DELETE /api/databases/users/{name}.
func (s *Server) deleteDatabaseUser(w http.ResponseWriter, r *http.Request) {
	accountID, endpoint, name, main, ok := s.ownDatabaseUser(w, r, r.PathValue("name"))
	if !ok {
		return
	}
	if main {
		writeError(w, 400, "main_user", "This user was made with a database and goes with it")
		return
	}
	if _, err := s.Agent.Call(endpoint, "database.user.delete", map[string]any{"username": name, "account": s.Store.NameOfDatabaseUser(accountID, name)}); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	_, _ = s.Store.DB.Exec("DELETE FROM account_database_users WHERE username=? AND account_id=?", name, accountID)
	s.auditDatabase(r, "database.user.delete", accountID, map[string]any{"user": name})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ownDatabaseUser checks that the named user belongs to the request's account.
func (s *Server) ownDatabaseUser(w http.ResponseWriter, r *http.Request, name string) (accountID int64, endpoint, user string, main, ok bool) {
	accountID, endpoint, ok = s.databaseUserScope(w, r)
	if !ok {
		return 0, "", "", false, false
	}
	_, users, err := s.accountDBNames(accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return 0, "", "", false, false
	}
	main, known := users[name]
	if !known {
		writeError(w, 404, "not_found", "Database user not found")
		return 0, "", "", false, false
	}
	return accountID, endpoint, name, main, true
}

// setDatabaseGrant: PUT /api/databases/grants {username, database, privileges}. The list replaces
// the user's rights on that database; an empty one takes them all away.
func (s *Server) setDatabaseGrant(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username, Database string
		Privileges         []string
	}
	if !decode(w, r, &body) {
		return
	}
	accountID, endpoint, name, _, ok := s.ownDatabaseUser(w, r, body.Username)
	if !ok {
		return
	}
	databases, _, err := s.accountDBNames(accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if !containsString(databases, body.Database) {
		writeError(w, 404, "not_found", "Database not found")
		return
	}
	if _, err := s.Agent.Call(endpoint, "database.user", map[string]any{"action": "grant", "username": name, "name": body.Database, "privileges": body.Privileges}); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	s.auditDatabase(r, "database.grant", accountID, map[string]any{"user": name, "database": body.Database, "privileges": body.Privileges})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ownDatabase reads the database {id} when the caller may use it.
func (s *Server) ownDatabase(w http.ResponseWriter, r *http.Request) (id, accountID int64, name, engine, endpoint string, ok bool) {
	scope, ok := s.accountScope(w, r, "databases")
	if !ok {
		return
	}
	id, ok = parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid database")
		return
	}
	if ok = s.ownedRow(w, scope, ownerDatabase, id); !ok {
		return
	}
	var status string
	err := s.Store.DB.QueryRow("SELECT d.account_id,d.name,d.engine,d.status,n.endpoint FROM account_databases d JOIN accounts a ON a.id=d.account_id JOIN nodes n ON n.id=a.node_id WHERE d.id=?", id).Scan(&accountID, &name, &engine, &status, &endpoint)
	if err != nil || status != "active" {
		writeError(w, 409, "not_active", "The database is not active")
		return id, accountID, name, engine, endpoint, false
	}
	if engine == "postgres" { // a row from before the removal: only deleting it is left (docs/DATABASES.md)
		writeError(w, 400, "unsupported", "PostgreSQL databases are not supported: this one can only be deleted")
		return id, accountID, name, engine, endpoint, false
	}
	return id, accountID, name, engine, endpoint, true
}

// renameDatabase: POST /api/databases/{id}/rename {name}: the new suffix.
func (s *Server) renameDatabase(w http.ResponseWriter, r *http.Request) {
	id, accountID, old, _, _, ok := s.ownDatabase(w, r)
	if !ok {
		return
	}
	var body struct{ Name string }
	if !decode(w, r, &body) {
		return
	}
	name, err := s.accountName(accountID, body.Name, 64)
	if err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	var taken int
	if err := s.Store.DB.QueryRow("SELECT (SELECT COUNT(*) FROM account_databases WHERE name=?)+(SELECT COUNT(*) FROM app_services WHERE db_name=?)", name, name).Scan(&taken); err != nil || taken > 0 {
		writeError(w, 409, "conflict", "A database of this name exists")
		return
	}
	// The status check lets only one of two requests through.
	res, err := s.Store.DB.Exec("UPDATE account_databases SET status='renaming' WHERE id=? AND status='active'", id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, 409, "not_active", "The database is not active")
		return
	}
	if s.queueJob("database.rename", map[string]any{"accountId": accountID, "databaseId": id, "name": name}) == 0 {
		_, _ = s.Store.DB.Exec("UPDATE account_databases SET status='active' WHERE id=?", id)
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	s.auditDatabase(r, "database.rename", accountID, map[string]any{"from": old, "to": name})
	writeJSON(w, 202, map[string]any{"status": "queued", "name": name})
}

// repairDatabase: POST /api/databases/{id}/repair {repair}. Without repair it only checks.
func (s *Server) repairDatabase(w http.ResponseWriter, r *http.Request) {
	_, accountID, name, _, endpoint, ok := s.ownDatabase(w, r)
	if !ok {
		return
	}
	var body struct{ Repair bool }
	if !decode(w, r, &body) {
		return
	}
	result, err := s.Agent.Call(endpoint, "database.repair", map[string]any{"name": name, "repair": body.Repair})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	s.auditDatabase(r, "database.repair", accountID, map[string]any{"database": name, "repair": body.Repair})
	writeJSON(w, 200, result)
}

func (s *Server) auditDatabase(r *http.Request, action string, accountID int64, meta map[string]any) {
	meta["ip"] = clientIP(r)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, action, "account", security.Itoa(accountID), meta)
}
