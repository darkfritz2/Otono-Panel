package api

import (
	"net/http"

	"otonopanel/v3/internal/security"
)

// Shell access per account (Admin, Accounts, Shell access): normal, jailed or disabled.

// accountShellList: GET /api/accounts/shell. The shell mode of every account.
func (s *Server) accountShellList(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query("SELECT id,domain,username,status,shell_mode FROM accounts WHERE status<>'terminated' ORDER BY domain")
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var domain, username, status, mode string
		if rows.Scan(&id, &domain, &username, &status, &mode) == nil {
			items = append(items, map[string]any{"id": id, "domain": domain, "username": username, "status": status, "mode": mode})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// accountShellSet: PUT /api/accounts/{id}/shell. The agent changes the shell first; the
// database follows only when that worked.
func (s *Server) accountShellSet(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var body struct {
		Mode string `json:"mode"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Mode != "normal" && body.Mode != "jailed" && body.Mode != "disabled" {
		writeError(w, 400, "validation_failed", "Mode must be normal, jailed or disabled")
		return
	}
	var username, home, endpoint, previous string
	if err := s.Store.DB.QueryRow(`SELECT a.username,a.home_dir,n.endpoint,a.shell_mode FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status<>'terminated'`, id).Scan(&username, &home, &endpoint, &previous); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	result, err := s.Agent.Call(endpoint, "account.shell", map[string]any{"username": username, "homeDir": home, "mode": body.Mode})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	if _, err := s.Store.DB.Exec("UPDATE accounts SET shell_mode=? WHERE id=?", body.Mode, id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	u := currentUser(r)
	_ = s.Store.Audit(u.ID, u.Username, "account.shell", "account", security.Itoa(id), map[string]any{"from": previous, "to": body.Mode, "ip": clientIP(r)})
	writeJSON(w, 200, result)
}
