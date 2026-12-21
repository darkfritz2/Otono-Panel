package api

// System updates and the reboot of the server the panel runs on (administrators).
// shortcut: only the first node; add a node choice when remote nodes carry accounts.

import (
	"fmt"
	"net/http"
)

func (s *Server) osUpdates(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var endpoint, hostname string
	if err := s.Store.DB.QueryRow("SELECT endpoint,name FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint, &hostname); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if r.Method == http.MethodGet {
		result, err := s.Agent.Call(endpoint, "os.updates", map[string]any{})
		if err != nil {
			writeError(w, 502, "agent_error", err.Error())
			return
		}
		result["server"] = hostname
		writeJSON(w, 200, result)
		return
	}
	var body struct{ Action, Confirm string }
	if !decode(w, r, &body) {
		return
	}
	op, payload := "os.update", map[string]any{"action": body.Action}
	switch body.Action {
	case "check", "all", "security":
	case "cancel-reboot":
		op, payload = "os.reboot", map[string]any{"cancel": true}
	case "reboot":
		op, payload = "os.reboot", map[string]any{}
		if body.Confirm != hostname {
			writeError(w, 400, "validation_failed", "Type the server's name ("+hostname+") to confirm the reboot")
			return
		}
	default:
		writeError(w, 400, "validation_failed", "Invalid action")
		return
	}
	// An update restarts services and a reboot stops everything: not in the middle of a copy.
	if body.Action == "all" || body.Action == "security" || body.Action == "reboot" {
		var running int
		if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE status='running'").Scan(&running); err != nil || running > 0 {
			writeError(w, 409, "jobs_running", fmt.Sprintf("%d job(s) are running: wait until they end (see Jobs)", running))
			return
		}
	}
	if _, err := s.Agent.Call(endpoint, op, payload); err != nil {
		writeError(w, 409, "agent_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "server.os."+body.Action, "server", hostname, map[string]any{"ip": clientIP(r)})
	writeJSON(w, 202, map[string]any{"ok": true})
}
