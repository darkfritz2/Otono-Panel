package api

// NGINX page cache: per-account switch and TTL, purge, and the server-wide NGINX settings.

import (
	"fmt"
	"net/http"
	"strings"
)

// getAccountCache returns the cache switch and TTL of one account.
func (s *Server) getAccountCache(w http.ResponseWriter, r *http.Request, accountID int64) {
	var enabled, ttl int
	if err := s.Store.DB.QueryRow("SELECT nginx_cache,nginx_cache_ttl FROM accounts WHERE id=?", accountID).Scan(&enabled, &ttl); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	writeJSON(w, 200, map[string]any{"enabled": enabled != 0, "ttl": ttl})
}

// saveAccountCache stores the switch and TTL, then queues site.apply for every site of
// the account so the new values reach the NGINX configuration.
func (s *Server) saveAccountCache(w http.ResponseWriter, r *http.Request, accountID int64) {
	var body struct {
		Enabled bool
		TTL     int
	}
	if !decode(w, r, &body) {
		return
	}
	if body.TTL <= 0 {
		body.TTL = 600
	}
	if body.TTL < 30 || body.TTL > 86400 {
		writeError(w, 400, "validation_failed", "TTL must be 30..86400 seconds")
		return
	}
	if body.Enabled && s.nodeStack(s.accountNode(accountID)) != "nginx_apache" {
		writeError(w, 409, "not_available", "The page cache needs the NGINX + Apache web stack")
		return
	}
	// The cache answers before Apache does, so it also serves pages that a rule in .htaccess limits to
	// some addresses: only somebody who can read those files turns it on.
	if body.Enabled && lacksFiles(r) {
		var on bool
		if err := s.Store.DB.QueryRow("SELECT nginx_cache FROM accounts WHERE id=?", accountID).Scan(&on); err != nil || !on {
			areaDenied(w, "Your access does not include turning the page cache on: ask the account owner")
			return
		}
	}
	if _, err := s.Store.DB.Exec("UPDATE accounts SET nginx_cache=?,nginx_cache_ttl=? WHERE id=?", body.Enabled, body.TTL, accountID); err != nil {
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
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": body.Enabled, "ttl": body.TTL, "sites": len(ids)})
}

// accountCache is the account entry (feature nginx_cache).
func (s *Server) accountCache(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "nginx_cache")
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		s.getAccountCache(w, r, accountID)
		return
	}
	s.saveAccountCache(w, r, accountID)
}

// adminAccountCache is the admin entry for /api/accounts/{id}/cache.
func (s *Server) adminAccountCache(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	if r.Method == http.MethodGet {
		s.getAccountCache(w, r, accountID)
		return
	}
	s.saveAccountCache(w, r, accountID)
}

// purgeAccountCache clears the NGINX page cache of every site of the account.
func (s *Server) purgeAccountCache(w http.ResponseWriter, r *http.Request, accountID int64) {
	if s.moduleOff(w, accountID, "nginx_cache") {
		return
	}
	rows, err := s.Store.DB.Query("SELECT s.domain,n.endpoint FROM sites s JOIN nodes n ON n.id=s.node_id WHERE s.account_id=?", accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	byNode := map[string][]any{}
	for rows.Next() {
		var domain, endpoint string
		if rows.Scan(&domain, &endpoint) == nil {
			byNode[endpoint] = append(byNode[endpoint], domain)
		}
	}
	rows.Close()
	cleared := 0
	for endpoint, domains := range byNode {
		res, err := s.Agent.Call(endpoint, "nginx.cache.purge", map[string]any{"domains": domains})
		if err != nil {
			writeError(w, 502, "agent_error", err.Error())
			return
		}
		if n, ok := res["cleared"].(float64); ok {
			cleared += int(n)
		}
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "nginx.cache.purge", "account", fmt.Sprint(accountID), nil)
	writeJSON(w, 200, map[string]any{"ok": true, "cleared": cleared})
}

// accountCachePurge purges the caller's own account.
func (s *Server) accountCachePurge(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "nginx_cache")
	if !ok {
		return
	}
	s.purgeAccountCache(w, r, accountID)
}

// adminAccountCachePurge purges any account.
func (s *Server) adminAccountCachePurge(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	s.purgeAccountCache(w, r, accountID)
}

// serverNginx: GET/PUT /api/server/nginx (server-wide NGINX settings); POST .../cache/purge clears every site.
func (s *Server) serverNginx(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	payload := map[string]any{"action": "get"}
	if r.Method == http.MethodPut {
		var body struct {
			Values       map[string]any `json:"values"`
			ServerTokens bool           `json:"serverTokens"`
		}
		if !decode(w, r, &body) {
			return
		}
		payload = map[string]any{"action": "set", "values": body.Values, "serverTokens": body.ServerTokens}
	}
	res, ok := s.setting(w, r, "nginx.settings", "nginx.settings", payload, r.Method == http.MethodPut)
	if !ok {
		return
	}
	if r.Method == http.MethodPut {
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "nginx.settings", "server", "nginx", onNode(r, payload))
	}
	writeJSON(w, 200, res)
}

// serverNginxCachePurge clears the page cache of every site, on every server that runs NGINX, or
// on the one of ?node=.
func (s *Server) serverNginxCachePurge(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var only int64
	if r.URL.Query().Get("node") != "" {
		c, ok := s.chosenServer(w, r)
		if !ok {
			return
		}
		only = c.id
	}
	servers, err := s.webServers()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	cleared, problems := 0, []string{}
	for _, server := range servers {
		if server.Stack != "nginx_apache" || only != 0 && server.ID != only {
			continue
		}
		if _, err := s.Agent.Call(server.endpoint, "nginx.cache.purge", map[string]any{"all": true}); err != nil {
			problems = append(problems, server.Name+": "+err.Error())
		} else {
			cleared++
		}
	}
	if cleared == 0 && len(problems) == 0 {
		writeError(w, 409, "not_available", "No server runs the NGINX + Apache web stack")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "nginx.cache.purge", "server", "all", onNode(r, nil))
	if cleared == 0 {
		writeError(w, 502, "agent_error", strings.Join(problems, "; "))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "otherServers": problems})
}
