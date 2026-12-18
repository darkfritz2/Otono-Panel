package api

// App Manager: long-running Node, Python and Ruby apps and WordPress installs of an
// account. Rows live in app_services; the worker and the agent do the real work.

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// listApps returns the apps of one account.
func (s *Server) listApps(w http.ResponseWriter, r *http.Request, accountID int64) {
	rows, err := s.Store.DB.Query(`SELECT id,name,runtime,command,port,app_root,domain,url,db_name,db_user,status,last_error FROM app_services WHERE account_id=? ORDER BY id DESC`, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var name, runtime, command, root, domain, u, dbName, dbUser, status, lastError string
		var port int
		if rows.Scan(&id, &name, &runtime, &command, &port, &root, &domain, &u, &dbName, &dbUser, &status, &lastError) == nil {
			items = append(items, map[string]any{"id": id, "name": name, "runtime": runtime, "command": command, "port": port, "appRoot": root, "domain": domain, "url": u, "dbName": dbName, "dbUser": dbUser, "status": status, "lastError": lastError})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// publicHost is the host name put into app URLs: the configured public URL, else the
// Host header of this request without its port.
func (s *Server) publicHost(r *http.Request) string {
	base := s.Cfg.PublicURL
	if u, err := url.Parse(base); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	host := r.Host
	if i := strings.LastIndex(host, ":"); i > 0 {
		host = host[:i]
	}
	return host
}

var (
	appNameRE      = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`) // same as the agent
	appRootRE      = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,200}$`)
	appNameCleanRE = regexp.MustCompile(`[^a-z0-9-]+`)
)

// createApp registers an app on a free port in 30000..32767 and queues its deployment.
// The agent checks the command and the app root again before it writes the unit file.
func (s *Server) createApp(w http.ResponseWriter, r *http.Request, accountID int64) {
	var body struct {
		Name, Runtime, Command, AppRoot string
		Port                            int
	}
	if !decode(w, r, &body) {
		return
	}
	body.Name = strings.ToLower(strings.TrimSpace(body.Name))
	body.Runtime = strings.ToLower(body.Runtime)
	if body.Name == "" || body.Port < 30000 || body.Port > 32767 || (body.Runtime != "node" && body.Runtime != "python" && body.Runtime != "ruby") {
		writeError(w, 400, "validation_failed", "Name, node/python/ruby runtime and port 30000..32767 are required")
		return
	}
	if !appNameRE.MatchString(body.Name) {
		writeError(w, 400, "validation_failed", "App name: lowercase letters, digits and dashes, starting with a letter")
		return
	}
	if body.AppRoot != "" && !appRootRE.MatchString(body.AppRoot) {
		writeError(w, 400, "validation_failed", "Invalid app root")
		return
	}
	root := body.AppRoot
	if root == "" {
		root = "apps/" + body.Name
	}
	appURL := fmt.Sprintf("http://%s:%d/", s.publicHost(r), body.Port)
	// One statement, so two requests cannot both take the port.
	res, err := s.Store.DB.Exec(`INSERT INTO app_services(account_id,name,runtime,command,port,app_root,url,status)
		SELECT ?,?,?,?,?,?,?,'queued' FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM app_services WHERE port=?)`, accountID, body.Name, body.Runtime, body.Command, body.Port, root, appURL, body.Port)
	if err != nil {
		writeError(w, 409, "conflict", "App name already exists")
		return
	}
	if added, _ := res.RowsAffected(); added == 0 {
		writeError(w, 409, "conflict", "Port is already used by another app")
		return
	}
	id, _ := res.LastInsertId()
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('app.deploy','queued',?)`, fmt.Sprintf(`{"appId":%d}`, id))
	writeJSON(w, 201, map[string]any{"id": id, "status": "queued", "url": appURL})
}

// createWordPress registers a WordPress install below the account home and queues it.
// It counts against max_databases because the install creates a database.
func (s *Server) createWordPress(w http.ResponseWriter, r *http.Request, accountID int64) {
	var body struct{ Path, Title, AdminUser, AdminPassword, AdminEmail string }
	if !decode(w, r, &body) {
		return
	}
	if body.Path == "" {
		body.Path = "public_html/wp"
	}
	if body.AdminUser == "" {
		body.AdminUser = "admin"
	}
	if len(body.AdminPassword) < 8 {
		writeError(w, 400, "validation_failed", "Admin password must be at least 8 characters")
		return
	}
	var domain string
	if err := s.Store.DB.QueryRow("SELECT domain FROM accounts WHERE id=?", accountID).Scan(&domain); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	if s.softwareJobBusy(w, accountID) {
		return
	}
	if !s.underLimitFor(w, accountID, "max_databases", databaseCountQuery) {
		return
	}
	if !appRootRE.MatchString(body.Path) || strings.Contains(body.Path, "..") {
		writeError(w, 400, "validation_failed", "Invalid path")
		return
	}
	// The name becomes a systemd-safe app name: lowercase letters, digits and dashes.
	name := "wordpress-" + strings.Trim(appNameCleanRE.ReplaceAllString(strings.ToLower(strings.TrimPrefix(body.Path, "public_html/")), "-"), "-")
	if len(name) > 40 {
		name = strings.TrimRight(name[:40], "-")
	}
	appURL := "http://" + domain + "/" + strings.TrimPrefix(body.Path, "public_html/")
	res, err := s.Store.DB.Exec(`INSERT INTO app_services(account_id,name,runtime,app_root,domain,url,status) VALUES (?,?, 'wordpress',?,?,?,'queued')`, accountID, name, body.Path, domain, appURL)
	if err != nil {
		writeError(w, 409, "conflict", "WordPress path already registered")
		return
	}
	id, _ := res.LastInsertId()
	// The worker removes adminPassword from the payload when the job ends.
	if _, ok := s.queueAppJob(w, id, "wordpress.install", map[string]any{"appId": id, "accountId": accountID, "title": body.Title, "adminUser": body.AdminUser, "adminPassword": body.AdminPassword, "adminEmail": body.AdminEmail}); !ok {
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "status": "queued", "url": appURL})
}

// appAction starts, stops, restarts or deletes one app. accountID 0 means an
// administrator: then the owner is not checked, so the caller must be an admin.
func (s *Server) appAction(w http.ResponseWriter, r *http.Request, accountID int64) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid app")
		return
	}
	action := strings.TrimSpace(r.URL.Query().Get("action"))
	if action == "" {
		var body struct{ Action string }
		if !decode(w, r, &body) {
			return // decode already answered
		}
		action = body.Action
	}
	if action != "start" && action != "stop" && action != "restart" && action != "delete" {
		writeError(w, 400, "validation_failed", "Invalid action")
		return
	}
	var owner int64
	var name, username, endpoint, dbName, dbUser string
	if err := s.Store.DB.QueryRow(`SELECT a.account_id,a.name,ac.username,n.endpoint,a.db_name,a.db_user FROM app_services a JOIN accounts ac ON ac.id=a.account_id JOIN nodes n ON n.id=ac.node_id WHERE a.id=?`, id).Scan(&owner, &name, &username, &endpoint, &dbName, &dbUser); err != nil || (accountID > 0 && owner != accountID) {
		writeError(w, 404, "not_found", "App not found")
		return
	}
	result, err := s.Agent.Call(endpoint, "app.control", map[string]any{"username": username, "name": name, "action": action})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	if action == "delete" && dbName != "" {
		// WordPress keeps its database only on the app row: drop it with the app.
		if _, err := s.Agent.Call(endpoint, "database.delete", map[string]any{"name": dbName, "username": dbUser, "engine": "mysql"}); err != nil {
			writeError(w, 502, "agent_error", "app removed, database not: "+err.Error())
			return
		}
	}
	if action == "delete" {
		_, _ = s.Store.DB.Exec("DELETE FROM app_services WHERE id=?", id)
	} else if action == "stop" {
		_, _ = s.Store.DB.Exec("UPDATE app_services SET status='stopped' WHERE id=?", id)
	} else {
		_, _ = s.Store.DB.Exec("UPDATE app_services SET status='active' WHERE id=?", id)
	}
	writeJSON(w, 200, result)
}

// adminApps is the admin entry: the account comes from ?accountId=.
func (s *Server) adminApps(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, err := parseInt64(r.URL.Query().Get("accountId"))
	if err != nil {
		writeError(w, 400, "invalid_account", "Invalid account")
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.listApps(w, r, accountID)
	case http.MethodPost:
		if strings.Contains(r.URL.Path, "wordpress") {
			s.createWordPress(w, r, accountID)
		} else {
			s.createApp(w, r, accountID)
		}
	}
}

// accountApps is the account entry: the account is the caller's own.
func (s *Server) accountApps(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "app_manager")
	if !ok {
		return
	}
	switch {
	case r.Method == http.MethodGet:
		s.listApps(w, r, accountID)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/action"):
		s.appAction(w, r, accountID)
	case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "wordpress"):
		s.createWordPress(w, r, accountID)
	case r.Method == http.MethodPost:
		s.createApp(w, r, accountID)
	case r.Method == http.MethodDelete:
		s.appAction(w, r, accountID)
	}
}
