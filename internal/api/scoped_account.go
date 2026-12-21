package api

// Account tools shared by both ports: .user.ini PHP options, disk usage and site logs.
// scopedAccount and siteAgentTarget are the ownership helpers many other files use.

import (
	"net/http"
	"otonopanel/v3/internal/phprt"
	"strings"
)

// scopedAccount resolves the account an account-tool request acts on: the
// caller's own account, or ?accountId= for administrators.
func (s *Server) scopedAccount(w http.ResponseWriter, r *http.Request, feature string) (int64, bool) {
	scope, ok := s.accountScope(w, r, feature)
	if !ok {
		return 0, false
	}
	if scope != 0 {
		return scope, true
	}
	id, err := parseInt64(r.URL.Query().Get("accountId"))
	if err != nil || id <= 0 {
		writeError(w, 400, "invalid_account", "accountId is required")
		return 0, false
	}
	return id, true
}

// siteAgentTarget loads what the agent needs to act on one site of an account.
func (s *Server) siteAgentTarget(w http.ResponseWriter, accountID, siteID int64) (username, home, domain, docroot, endpoint string, ok bool) {
	err := s.Store.DB.QueryRow(`SELECT a.username,a.home_dir,s.domain,s.document_root,n.endpoint FROM sites s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=s.node_id
		WHERE s.id=? AND s.account_id=? AND a.status<>'terminated'`, siteID, accountID).Scan(&username, &home, &domain, &docroot, &endpoint)
	if err != nil {
		writeError(w, 404, "not_found", "Site not found")
		return "", "", "", "", "", false
	}
	return username, home, domain, docroot, endpoint, true
}

// phpUserINI reads or updates the allow-listed php.ini overrides (.user.ini) of one site.
func (s *Server) phpUserINI(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "php_selectors")
	if !ok {
		return
	}
	siteID, err := parseInt64(r.URL.Query().Get("siteId"))
	if err != nil {
		writeError(w, 400, "invalid_id", "siteId is required")
		return
	}
	username, home, _, docroot, endpoint, ok := s.siteAgentTarget(w, accountID, siteID)
	if !ok {
		return
	}
	// The agent gets a path relative to the home, so a root outside it cannot be served.
	if docroot != home && !strings.HasPrefix(docroot, home+"/") {
		writeError(w, 409, "conflict", "Site document root is outside the account home")
		return
	}
	payload := map[string]any{"username": username, "homeDir": home, "documentRoot": strings.TrimPrefix(docroot, home)}
	var version, engine string
	_ = s.Store.DB.QueryRow("SELECT php_version,engine FROM sites WHERE id=?", siteID).Scan(&version, &engine)
	payload["version"], payload["handler"] = version, phprt.HandlerFor(engine, version)
	if r.Method == http.MethodPatch {
		var body struct {
			Settings map[string]string `json:"settings"`
		}
		if !decode(w, r, &body) {
			return
		}
		settings := map[string]any{}
		for key, value := range body.Settings {
			settings[key] = value
		}
		payload["settings"] = settings
	}
	result, err := s.Agent.Call(endpoint, "php.userini", payload)
	if err != nil {
		writeError(w, 400, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// diskUsage reports the largest directories of the account home and its mail storage.
func (s *Server) diskUsage(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "disk_usage")
	if !ok {
		return
	}
	var username, home, endpoint string
	if err := s.Store.DB.QueryRow(`SELECT a.username,a.home_dir,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status<>'terminated'`, accountID).Scan(&username, &home, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	domains := []any{}
	rows, err := s.Store.DB.Query("SELECT domain FROM mail_domains WHERE account_id=?", accountID)
	if err == nil {
		for rows.Next() {
			var d string
			if rows.Scan(&d) == nil {
				domains = append(domains, d)
			}
		}
		rows.Close()
	}
	result, err := s.Agent.Call(endpoint, "account.diskusage", map[string]any{"username": username, "homeDir": home, "mailDomains": domains})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// siteLog returns the tail of a site's Apache access or error log.
func (s *Server) siteLog(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "metrics")
	if !ok {
		return
	}
	siteID, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid site")
		return
	}
	_, _, domain, _, endpoint, ok := s.siteAgentTarget(w, accountID, siteID)
	if !ok {
		return
	}
	var engine string
	_ = s.Store.DB.QueryRow("SELECT engine FROM sites WHERE id=?", siteID).Scan(&engine)
	if engine != "apache" {
		writeError(w, 409, "not_available", "Site logs are kept by Apache; not available for sites on "+engine)
		return
	}
	kind := r.URL.Query().Get("kind")
	if kind == "" {
		kind = "access"
	}
	// The account area shows the error log only; access logs are for administrators.
	if kind != "error" && currentUser(r).Role != "admin" && currentUser(r).Role != "reseller" {
		writeError(w, 403, "forbidden", "Only the error log is available here")
		return
	}
	lines, _ := parseInt64(r.URL.Query().Get("lines"))
	result, err := s.Agent.Call(endpoint, "site.log", map[string]any{"domain": domain, "kind": kind, "lines": lines})
	if err != nil {
		writeError(w, 400, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}
