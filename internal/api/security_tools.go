package api

// Per-account security tools: the ModSecurity WAF switch and the malware scanner.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// getWAF returns the WAF switch and mode of one account.
func (s *Server) getWAF(w http.ResponseWriter, r *http.Request, accountID int64) {
	var enabled int
	var mode string
	if err := s.Store.DB.QueryRow("SELECT waf_enabled,waf_mode FROM accounts WHERE id=?", accountID).Scan(&enabled, &mode); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	writeJSON(w, 200, map[string]any{"enabled": enabled != 0, "mode": mode, "unavailable": s.wafOff()})
}

// saveWAF stores the switch and mode, then queues site.apply for every site of the account.
func (s *Server) saveWAF(w http.ResponseWriter, r *http.Request, accountID int64) {
	var body struct {
		Enabled bool
		Mode    string
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Mode == "" {
		body.Mode = "on"
	}
	if body.Mode != "on" && body.Mode != "detection" {
		writeError(w, 400, "validation_failed", "Mode must be on or detection")
		return
	}
	if _, err := s.Store.DB.Exec("UPDATE accounts SET waf_enabled=?,waf_mode=? WHERE id=?", body.Enabled, body.Mode, accountID); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	rows, err := s.Store.DB.Query("SELECT id FROM sites WHERE account_id=?", accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	ids := []int64{}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('site.apply','queued',?)`, fmt.Sprintf(`{"siteId":%d}`, id))
	}
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": body.Enabled, "mode": body.Mode, "sites": len(ids)})
}

// accountWAF is the account entry (feature modsecurity_waf).
func (s *Server) accountWAF(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "modsecurity_waf")
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		s.getWAF(w, r, accountID)
		return
	}
	s.saveWAF(w, r, accountID)
}

// adminWAF is the admin entry for /api/accounts/{id}/waf.
func (s *Server) adminWAF(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_account", "Invalid account")
		return
	}
	if r.Method == http.MethodGet {
		s.getWAF(w, r, accountID)
		return
	}
	s.saveWAF(w, r, accountID)
}

// accountMalwareScans returns the last 20 scans of one account.
func (s *Server) accountMalwareScans(w http.ResponseWriter, r *http.Request, accountID int64) {
	rows, err := s.Store.DB.Query("SELECT id,status,infected,findings,started_at,finished_at FROM malware_scans WHERE account_id=? ORDER BY id DESC LIMIT 20", accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var status string
		var infected int
		var findings []byte
		var started, finished any
		if rows.Scan(&id, &status, &infected, &findings, &started, &finished) == nil {
			var parsed any = []any{}
			_ = json.Unmarshal(findings, &parsed)
			items = append(items, map[string]any{"id": id, "status": status, "infected": infected, "findings": parsed, "startedAt": started, "finishedAt": finished})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// runMalwareScan scans the account home now and waits for the result (up to 10
// minutes on the agent). The home path comes from the database.
func (s *Server) runMalwareScan(w http.ResponseWriter, r *http.Request, accountID int64) {
	var home, endpoint, status string
	if err := s.Store.DB.QueryRow(`SELECT a.home_dir,n.endpoint,a.status FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, accountID).Scan(&home, &endpoint, &status); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	if status == "terminated" {
		writeError(w, 400, "invalid_account", "Account is terminated")
		return
	}
	res, err := s.Store.DB.Exec("INSERT INTO malware_scans(account_id,status) VALUES (?, 'scanning')", accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	scanID, _ := res.LastInsertId()
	result, callErr := s.Agent.Call(endpoint, "security.scan", map[string]any{"homeDir": home, "timeoutSeconds": 600})
	if callErr != nil {
		_, _ = s.Store.DB.Exec("UPDATE malware_scans SET status='failed',finished_at=UTC_TIMESTAMP(3) WHERE id=?", scanID)
		writeError(w, 502, "scan_failed", callErr.Error())
		return
	}
	raw, _ := json.Marshal(result["findings"])
	infected, _ := result["infected"].(float64)
	_, _ = s.Store.DB.Exec("UPDATE malware_scans SET status='completed',infected=?,findings=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", int(infected), string(raw), scanID)
	writeJSON(w, 200, map[string]any{"id": scanID, "status": "completed", "infected": infected, "findings": result["findings"]})
}

// accountMalware is the account entry (feature malware_scanner).
func (s *Server) accountMalware(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "malware_scanner")
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		s.accountMalwareScans(w, r, accountID)
		return
	}
	s.runMalwareScan(w, r, accountID)
}

// adminMalware is the admin entry: the account comes from ?accountId=.
func (s *Server) adminMalware(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, err := parseInt64(r.URL.Query().Get("accountId"))
	if err != nil {
		writeError(w, 400, "invalid_account", "Invalid account")
		return
	}
	if r.Method == http.MethodGet {
		s.accountMalwareScans(w, r, accountID)
		return
	}
	s.runMalwareScan(w, r, accountID)
}

var _ = strings.TrimSpace
