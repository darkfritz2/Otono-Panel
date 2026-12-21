package api

// Cron jobs of an account. The crontab lives on the node; the agent reads and edits it.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// cronAccount loads the Linux user, home and node endpoint of an account.
func (s *Server) cronAccount(accountID int64) (string, string, string, error) {
	var username, home, endpoint string
	err := s.Store.DB.QueryRow(`SELECT a.username,a.home_dir,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status<>'terminated'`, accountID).Scan(&username, &home, &endpoint)
	return username, home, endpoint, err
}

// listCronFor returns the account's crontab lines.
func (s *Server) listCronFor(w http.ResponseWriter, accountID int64) {
	username, home, endpoint, err := s.cronAccount(accountID)
	if err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	result, err := s.Agent.Call(endpoint, "cron.list", map[string]any{"username": username, "homeDir": home})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// addCronFor appends one crontab line. A line break is refused here, so one request
// adds one job; the package limit max_cron is checked against the live crontab.
func (s *Server) addCronFor(w http.ResponseWriter, r *http.Request, accountID int64) {
	var body struct{ Line string }
	if !decode(w, r, &body) {
		return
	}
	line := strings.TrimSpace(body.Line)
	if line == "" || strings.ContainsAny(line, "\r\n") {
		writeError(w, 400, "validation_failed", "Cron line is required")
		return
	}
	username, home, endpoint, err := s.cronAccount(accountID)
	if err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	var maxCron int
	_ = s.Store.DB.QueryRow(`SELECT p.max_cron FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?`, accountID).Scan(&maxCron)
	if maxCron > 0 {
		result, err := s.Agent.Call(endpoint, "cron.list", map[string]any{"username": username, "homeDir": home})
		if err != nil { // unknown count: the limit would be skipped
			writeError(w, 502, "agent_error", err.Error())
			return
		}
		if lines, _ := result["lines"].([]any); len(lines) >= maxCron {
			writeError(w, 409, "limit_reached", fmt.Sprintf("Package allows %d cron jobs", maxCron))
			return
		}
	}
	auditNote(r, "account", username)
	if _, err := s.Agent.Call(endpoint, "cron.add", map[string]any{"username": username, "homeDir": home, "line": line}); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	_, _ = s.Store.DB.Exec("INSERT INTO jobs(type,status,payload) VALUES ('cron.add','completed',?)", fmt.Sprintf(`{"accountId":%d}`, accountID))
	writeJSON(w, 201, map[string]any{"ok": true, "line": line})
}

// deleteCronFor removes the crontab line with the 1-based index in the URL. A body {"line": ...}
// names the line the caller saw: the agent then refuses when another line has that number now.
func (s *Server) deleteCronFor(w http.ResponseWriter, r *http.Request, accountID int64) {
	index, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/")))
	if err != nil || index < 1 {
		// The account route has a shorter prefix.
		parts := strings.Split(strings.TrimRight(r.URL.Path, "/"), "/")
		index, err = strconv.Atoi(parts[len(parts)-1])
	}
	if err != nil || index < 1 {
		writeError(w, 400, "invalid_id", "Invalid cron index")
		return
	}
	username, home, endpoint, err := s.cronAccount(accountID)
	if err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	var body struct {
		Line string `json:"line"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body) // optional: API clients send none
	auditNote(r, "account", username)
	if _, err := s.Agent.Call(endpoint, "cron.delete", map[string]any{"username": username, "homeDir": home, "index": index, "line": body.Line}); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// adminCron is the admin entry: the account comes from ?accountId=.
func (s *Server) adminCron(w http.ResponseWriter, r *http.Request) {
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
		s.listCronFor(w, accountID)
	case http.MethodPost:
		s.addCronFor(w, r, accountID)
	case http.MethodDelete:
		s.deleteCronFor(w, r, accountID)
	}
}

// accountCron is the account entry (feature cron_jobs).
func (s *Server) accountCron(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "cron_jobs")
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.listCronFor(w, accountID)
	case http.MethodPost:
		s.addCronFor(w, r, accountID)
	case http.MethodDelete:
		s.deleteCronFor(w, r, accountID)
	}
}
