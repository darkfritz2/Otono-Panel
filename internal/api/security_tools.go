package api

// Per-account security tools: the ModSecurity WAF switch. The malware scanner is in malware.go.

import (
	"cmp"
	"database/sql"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// getWAF returns the WAF switch and mode of one account. automatic: the account has no choice of
// its own, so the firewall blocks while the OWASP rules are on for its server.
func (s *Server) getWAF(w http.ResponseWriter, r *http.Request, accountID int64) {
	var enabled sql.NullBool
	var mode string
	if err := s.Store.DB.QueryRow("SELECT waf_enabled,waf_mode FROM accounts WHERE id=?", accountID).Scan(&enabled, &mode); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	off := s.wafOff(s.accountNode(accountID))
	if !enabled.Valid {
		enabled.Bool, mode = off == "", "on"
	}
	writeJSON(w, 200, map[string]any{"automatic": !enabled.Valid, "enabled": enabled.Bool, "mode": mode, "unavailable": off})
}

// saveWAF stores the switch and mode, then queues site.apply for every site of the account.
func (s *Server) saveWAF(w http.ResponseWriter, r *http.Request, accountID int64) {
	var body struct {
		Automatic bool
		Enabled   bool
		Mode      string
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
	enabled := sql.NullBool{Bool: body.Enabled, Valid: !body.Automatic}
	if body.Automatic {
		body.Mode = "on"
	}
	if _, err := s.Store.DB.Exec("UPDATE accounts SET waf_enabled=?,waf_mode=? WHERE id=?", enabled, body.Mode, accountID); err != nil {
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
	writeJSON(w, 200, map[string]any{"ok": true, "automatic": body.Automatic, "enabled": body.Enabled, "mode": body.Mode, "sites": len(ids)})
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
// requests ModSecurity blocked or flagged and the rules switched off, with &node=all of every
// server; POST {"action":"off"|"on",
// "rule":942100,"site":"example.com"|"" for the whole server,"reason":""} switches one rule.
func (s *Server) wafRules(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		q := r.URL.Query()
		payload := map[string]any{"site": q.Get("site"), "ip": q.Get("ip"), "rule": q.Get("rule")}
		if q.Get("node") == "all" {
			s.wafHitsAll(w, payload)
			return
		}
		if result, ok := s.chosenCall(w, r, "waf.hits", payload); ok {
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
// loaded rules, with &node=all of every server; ?id= gives one with its text; POST {"action":"save","old":0,"text":"SecRule ..."}
// adds or replaces (old = its number) an own rule, {"action":"delete","old":1001} removes one.
func (s *Server) wafRuleList(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		q := r.URL.Query()
		payload := map[string]any{"q": q.Get("q"), "vendor": q.Get("vendor"), "state": q.Get("state"), "page": q.Get("page"), "id": q.Get("id")}
		if q.Get("node") == "all" {
			delete(payload, "id") // the text of one rule is asked of its own server
			s.wafRulesAll(w, payload)
			return
		}
		if result, ok := s.chosenCall(w, r, "waf.rules", payload); ok {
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

// ofServer marks the rows of a list in a server's answer with that server, for a table of several.
func ofServer(server askedServer, list string) []map[string]any {
	rows, _ := server.result[list].([]any)
	out := []map[string]any{}
	for _, v := range rows {
		if row, ok := v.(map[string]any); ok {
			row["server"], row["node"] = server.name, server.id
			out = append(out, row)
		}
	}
	return out
}

// newestFirst sorts rows by time; servers may write other time zones.
func newestFirst(rows []map[string]any) {
	at := func(row map[string]any) time.Time {
		text, _ := row["time"].(string)
		t, _ := time.Parse(time.RFC3339, text)
		return t
	}
	slices.SortStableFunc(rows, func(a, b map[string]any) int { return at(b).Compare(at(a)) })
}

const wafHitsAllMax = 200

// wafHitsAll is the hits list of every server for accounts, each row with its server.
func (s *Server) wafHitsAll(w http.ResponseWriter, payload map[string]any) {
	servers, notes, ok := s.everyServer(w, "waf.hits", payload)
	if !ok {
		return
	}
	hits, off := []map[string]any{}, []map[string]any{}
	for _, server := range servers {
		hits, off = append(hits, ofServer(server, "hits")...), append(off, ofServer(server, "off")...)
		if note, _ := server.result["note"].(string); note != "" {
			notes = append(notes, server.name+": "+note)
		}
	}
	newestFirst(hits)
	writeJSON(w, 200, map[string]any{"hits": hits[:min(len(hits), wafHitsAllMax)], "off": off, "oldest": "", "max": wafHitsAllMax, "note": strings.Join(notes, " ")})
}

// wafRulesAll is the rules list of every server for accounts. Each page holds that page of every
// server, so the same rule of two servers stands together.
func (s *Server) wafRulesAll(w http.ResponseWriter, payload map[string]any) {
	servers, notes, ok := s.everyServer(w, "waf.rules", payload)
	if !ok {
		return
	}
	number := func(m map[string]any, key string) int {
		n, _ := m[key].(float64)
		return int(n)
	}
	page, _ := strconv.Atoi(payload["page"].(string))
	page = max(page, 1)
	rules, vendors, total, pages := []map[string]any{}, []string{}, 0, 1
	for _, server := range servers {
		total += number(server.result, "total")
		pages = max(pages, number(server.result, "pages"))
		if number(server.result, "page") == page { // a server with fewer pages answers with its last one
			rules = append(rules, ofServer(server, "rules")...)
		}
		names, _ := server.result["vendors"].([]any)
		for _, v := range names {
			if name, ok := v.(string); ok && !slices.Contains(vendors, name) {
				vendors = append(vendors, name)
			}
		}
		for _, key := range []string{"note", "software"} {
			if note, _ := server.result[key].(string); note != "" {
				notes = append(notes, server.name+": "+note)
			}
		}
	}
	slices.Sort(vendors)
	slices.SortStableFunc(rules, func(a, b map[string]any) int { return cmp.Compare(number(a, "id"), number(b, "id")) })
	own := ""
	for _, server := range servers {
		if name, _ := server.result["ownVendor"].(string); name != "" {
			own = name
		}
	}
	writeJSON(w, 200, map[string]any{"rules": rules, "vendors": vendors, "total": total, "page": min(page, pages), "pages": pages, "ownVendor": own, "nextOwn": 0, "software": "", "note": strings.Join(notes, " ")})
}
