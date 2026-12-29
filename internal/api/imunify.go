package api

// Security > Malware scanner > Imunify (docs/IMUNIFY.md): connecting a third-party scanner the
// administrator may install. The panel prepares the server, shows the vendor's own command,
// and opens the product's page: for the administrator as root, for a customer (when allowed)
// as the system user of the own account. Whom a sign-in is for comes from the session and the
// database, never from the request; the agent checks the token once more.

import (
	"net/http"

	"otonopanel/v3/internal/detectsched"
	"otonopanel/v3/internal/security"
)

// imunifyCard is GET /api/security/imunify: the settings and the state of every server.
func (s *Server) imunifyCard(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query("SELECT id,name,endpoint FROM nodes WHERE status<>'joining' AND role<>'dns' AND replaced_by IS NULL ORDER BY is_local DESC,id")
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	type node struct {
		id             int64
		name, endpoint string
	}
	list := []node{}
	for rows.Next() {
		var n node
		if rows.Scan(&n.id, &n.name, &n.endpoint) == nil {
			list = append(list, n)
		}
	}
	rows.Close()
	items := []map[string]any{}
	for _, n := range list {
		item := map[string]any{"id": n.id, "name": n.name, "syncError": detectsched.ImunifySyncError(n.id), "lost": detectsched.ImunifyLost(n.id)}
		if state, err := s.Agent.Call(n.endpoint, "imunify.status", map[string]any{}); err != nil {
			item["error"] = err.Error()
		} else {
			item["state"] = state
		}
		items = append(items, item)
	}
	settings := detectsched.LoadImunifySettings(s.Store.DB)
	own := detectsched.LoadMalwareSettings(s.Store.DB)
	writeJSON(w, 200, map[string]any{"nodes": items, "pause": settings.Pause, "customers": settings.Customers,
		"own": map[string]any{"schedule": own.Enabled, "autoQuarantine": own.AutoTake, "watch": own.Watch}})
}

// imunifySettings is PUT /api/security/imunify/settings {pause, customers}.
func (s *Server) imunifySettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct{ Pause, Customers bool }
	if !decode(w, r, &body) {
		return
	}
	settings := detectsched.LoadImunifySettings(s.Store.DB)
	settings.Pause, settings.Customers = body.Pause, body.Customers
	if err := detectsched.SaveImunifySettings(s.Store.DB, settings); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	u := currentUser(r)
	_ = s.Store.Audit(u.ID, u.Username, "imunify.settings", "security", "imunify", map[string]any{"pause": body.Pause, "customers": body.Customers})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// imunifyAction is POST /api/security/imunify/{action} {nodeId, key}: connect, disconnect,
// refresh, register (a licence key) or open (a sign-in as root).
func (s *Server) imunifyAction(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		NodeID int64
		Key    string
	}
	if !decode(w, r, &body) {
		return
	}
	var endpoint string
	if err := s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=?", body.NodeID).Scan(&endpoint); err != nil {
		writeError(w, 404, "not_found", "Server not found")
		return
	}
	action := r.PathValue("action")
	answer := map[string]any{"ok": true}
	var err error
	switch action {
	case "connect", "disconnect":
		if _, err = s.Agent.Call(endpoint, "imunify.setup", map[string]any{"action": action}); err != nil {
			break
		}
		settings, nodes := detectsched.LoadImunifySettings(s.Store.DB), []int64{}
		for _, id := range settings.Nodes {
			if id != body.NodeID {
				nodes = append(nodes, id)
			}
		}
		if action == "connect" {
			nodes = append(nodes, body.NodeID)
		}
		settings.Nodes = nodes
		if err = detectsched.SaveImunifySettings(s.Store.DB, settings); err == nil && action == "connect" {
			err = detectsched.SyncImunify(s.Store.DB, body.NodeID, endpoint)
		}
	case "refresh":
		err = detectsched.SyncImunify(s.Store.DB, body.NodeID, endpoint)
	case "register":
		_, err = s.Agent.Call(endpoint, "imunify.register", map[string]any{"key": body.Key})
	case "open":
		if sessionFrom(r) == nil { // a sign-in to Imunify360 as root
			writeError(w, 403, "forbidden", "Sign in to the panel for this")
			return
		}
		var result map[string]any
		if result, err = s.Agent.Call(endpoint, "imunify.login", map[string]any{"admin": true}); err == nil {
			answer["url"] = result["url"]
		}
	default:
		writeError(w, 404, "not_found", "Unknown action")
		return
	}
	// The key and the sign-in address are in no log.
	u := currentUser(r)
	_ = s.Store.Audit(u.ID, u.Username, "imunify."+action, "node", security.Itoa(body.NodeID), map[string]any{"ok": err == nil})
	if err != nil {
		writeError(w, 409, "action_failed", err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, answer)
}

// customerImunify is the agent endpoint of the account's server when the customer may open the
// page there, else "".
func (s *Server) customerImunify(accountID int64) string {
	settings := detectsched.LoadImunifySettings(s.Store.DB)
	if !settings.Customers {
		return ""
	}
	var nodeID int64
	var endpoint string
	if s.Store.DB.QueryRow("SELECT n.id,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status='active'", accountID).Scan(&nodeID, &endpoint) != nil || !settings.Active(nodeID) {
		return ""
	}
	return endpoint
}

// accountImunifyOpen is POST /api/account/imunify/open: a sign-in as the own system user.
func (s *Server) accountImunifyOpen(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "malware_scanner")
	if !ok {
		return
	}
	if currentUser(r).Role != "account" { // a reseller would pass with a customer's account
		writeError(w, 403, "forbidden", "Only the customer can open this page")
		return
	}
	if sessionFrom(r) == nil { // a sign-in is not for an API token
		writeError(w, 403, "forbidden", "Sign in to the panel for this")
		return
	}
	endpoint := s.customerImunify(accountID)
	if endpoint == "" {
		writeError(w, 403, "forbidden", "This page is not open to customers")
		return
	}
	var username string
	if err := s.Store.DB.QueryRow("SELECT username FROM accounts WHERE id=?", accountID).Scan(&username); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	result, err := s.Agent.Call(endpoint, "imunify.login", map[string]any{"username": username})
	u := currentUser(r)
	_ = s.Store.Audit(u.ID, u.Username, "imunify.open", "account", security.Itoa(accountID), map[string]any{"ok": err == nil})
	if err != nil {
		writeError(w, 409, "action_failed", err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"url": result["url"]})
}
