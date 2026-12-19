package api

// Per-account security tools: the ModSecurity WAF switch. The malware scanner is in malware.go.

import (
	"fmt"
	"net/http"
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
		s.queueSiteApplyOnce(id)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": body.Enabled, "mode": body.Mode, "sites": len(ids)})
}

// queueSiteApplyOnce queues a site.apply unless the same one already waits: the job reads the
// settings when it runs, so a customer who saves again and again must not fill the queue. A
// running one does not count, it may have read the old values.
func (s *Server) queueSiteApplyOnce(siteID int64) {
	payload := fmt.Sprintf(`{"siteId":%d}`, siteID)
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',? FROM DUAL
		WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE type='site.apply' AND status='queued' AND payload=?)`, payload, payload)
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
