package api

// Which servers take new accounts (docs/REMOTE_NODES.md, "Servers without new accounts").

import (
	"errors"
	"net/http"

	"otonopanel/v3/internal/worker"
)

const importsHere = "Imported accounts can only be made on the panel's own server so far, and it takes no new accounts: allow them on the Servers page while you import"

func nodeClosed(name string) string {
	return "The server " + name + " takes no new accounts (Servers page): choose another one"
}

// defaultAccountNode is the server and address of a new account when the request names none:
// the panel's own server, or, when that takes none, the one online with the fewest accounts.
func (s *Server) defaultAccountNode() (id int64, address string, err error) {
	rows, err := s.Store.DB.Query(`SELECT n.id,n.address,n.is_local FROM nodes n
		WHERE n.new_accounts=1 AND (n.is_local=1 OR n.status='online')
		ORDER BY n.is_local DESC,(SELECT COUNT(*) FROM accounts a WHERE a.node_id=n.id),n.id`)
	if err != nil {
		return 0, "", err
	}
	defer rows.Close()
	for rows.Next() {
		var local bool
		if err := rows.Scan(&id, &address, &local); err != nil {
			return 0, "", err
		}
		if local {
			return id, s.serverIP(), nil
		}
		if address = worker.PublicAddress(address); address != "" {
			return id, address, nil
		}
	}
	if err := rows.Err(); err != nil {
		return 0, "", err
	}
	return 0, "", errors.New("No server takes new accounts now: allow them on the Servers page")
}

// localTakesAccounts: imports work on the panel's own server only.
func (s *Server) localTakesAccounts() bool {
	id, err := s.Store.ControlNodeID()
	var open bool
	return err == nil && s.Store.DB.QueryRow("SELECT new_accounts FROM nodes WHERE id=?", id).Scan(&open) == nil && open
}

// setNodeAccounts: PUT /api/nodes/{id}/new-accounts {enabled}.
func (s *Server) setNodeAccounts(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid node")
		return
	}
	var body struct{ Enabled *bool }
	if !decode(w, r, &body) {
		return
	}
	if body.Enabled == nil {
		writeError(w, 400, "validation_failed", "enabled is required")
		return
	}
	var name string
	if err := s.Store.DB.QueryRow("SELECT name FROM nodes WHERE id=?", id).Scan(&name); err != nil {
		writeError(w, 404, "not_found", "Node not found")
		return
	}
	if _, err := s.Store.DB.Exec("UPDATE nodes SET new_accounts=? WHERE id=?", *body.Enabled, id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "node.new_accounts", "node", name, map[string]any{"enabled": *body.Enabled})
	writeJSON(w, 200, map[string]any{"ok": true})
}
