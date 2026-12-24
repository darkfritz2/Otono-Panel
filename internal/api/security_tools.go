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
	writeJSON(w, 200, map[string]any{"enabled": enabled != 0, "mode": mode, "unavailable": s.wafOff(s.accountNode(accountID))})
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

// wafRules: the administrator's part of the WAF page. GET /api/server/waf?site=&ip=&rule= lists
// requests ModSecurity blocked or flagged and the rules switched off; POST {"action":"off"|"on",
// "rule":942100,"site":"example.com"|"" for the whole server,"reason":""} switches one rule.
func (s *Server) wafRules(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		q := r.URL.Query()
		if result, ok := s.chosenCall(w, r, "waf.hits", map[string]any{"site": q.Get("site"), "ip": q.Get("ip"), "rule": q.Get("rule")}); ok {
			writeJSON(w, 200, result)
		}
		return
	}
	var body struct {
		Action string `json:"action"`
		Rule   int    `json:"rule"`
		Site   string `json:"site"`
		Reason string `json:"reason"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Action != "off" && body.Action != "on" || body.Rule < 1 || len(body.Reason) > 800 {
		writeError(w, 400, "validation_failed", "send action (off or on), the number of the rule and a short reason")
		return
	}
	user := currentUser(r)
	result, ok := s.chosenCall(w, r, "waf.rule", map[string]any{"action": body.Action, "rule": body.Rule, "site": body.Site, "reason": body.Reason, "by": user.Username})
	if !ok {
		return
	}
	_ = s.Store.Audit(user.ID, user.Username, "security.waf.rule_"+body.Action, "server", "modsecurity", onNode(r, map[string]any{"rule": body.Rule, "site": result["site"], "reason": body.Reason}))
	writeJSON(w, 200, result)
}

// wafRuleList: the Rules tab. GET /api/server/waf/rules?q=&vendor=&state=on|off&page= lists the
// loaded rules, ?id= gives one with its text; POST {"action":"save","old":0,"text":"SecRule ..."}
// adds or replaces (old = its number) an own rule, {"action":"delete","old":1001} removes one.
func (s *Server) wafRuleList(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		q := r.URL.Query()
		if result, ok := s.chosenCall(w, r, "waf.rules", map[string]any{"q": q.Get("q"), "vendor": q.Get("vendor"), "state": q.Get("state"), "page": q.Get("page"), "id": q.Get("id")}); ok {
			writeJSON(w, 200, result)
		}
		return
	}
	var body struct {
		Action string `json:"action"`
		Old    int    `json:"old"`
		Text   string `json:"text"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Action != "save" && body.Action != "delete" || body.Old < 0 {
		writeError(w, 400, "validation_failed", "send action (save or delete), the number of the rule to replace and its text")
		return
	}
	user := currentUser(r)
	result, ok := s.chosenCall(w, r, "waf.own", map[string]any{"action": body.Action, "old": body.Old, "text": body.Text, "by": user.Username})
	if !ok {
		return
	}
	_ = s.Store.Audit(user.ID, user.Username, "security.waf.own_"+body.Action, "server", "modsecurity", onNode(r, map[string]any{"rule": result["rule"], "old": body.Old, "text": body.Text}))
	writeJSON(w, 200, result)
}
