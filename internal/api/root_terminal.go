package api

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/security"
)

// rootTerminalSwitch: GET/POST /api/server/root-terminal. Turns the administrator's root
// terminal on for a while, or off, on one server. GET ?nodeId= gives the state.
// POST {nodeId, action: enable|disable, password, code, minutes}.
//
// Enabling needs a panel cookie session (never an API token), the administrator's own
// password, and a code from the root terminal authenticator, which the agent checks against
// a secret only root on that server can set up. The panel never sees that secret. Disabling
// needs none of that: turning it off must always be easy.
func (s *Server) rootTerminalSwitch(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if sessionFrom(r) == nil {
		writeError(w, http.StatusForbidden, "forbidden", "The root terminal needs a panel session")
		return
	}
	var body struct {
		NodeID   int64  `json:"nodeId"`
		Action   string `json:"action"`
		Password string `json:"password"`
		Code     string `json:"code"`
		Minutes  int    `json:"minutes"`
	}
	op := "root-terminal.status"
	payload := map[string]any{}
	if r.Method == http.MethodPost {
		if !decode(w, r, &body) {
			return
		}
		switch body.Action {
		case "enable":
			if body.Minutes < 1 || body.Minutes > 60 {
				writeError(w, 400, "validation_failed", "Minutes must be 1..60")
				return
			}
			u := currentUser(r)
			var hash string
			if err := s.Store.DB.QueryRow("SELECT password_hash FROM users WHERE id=?", u.ID).Scan(&hash); err != nil || !security.VerifyPassword(body.Password, hash) {
				_ = s.Store.Audit(u.ID, u.Username, "server.root_terminal.enable_denied", "node", security.Itoa(body.NodeID), map[string]any{"ip": clientIP(r), "reason": "password"})
				writeError(w, 400, "invalid_password", "Password is incorrect")
				return
			}
			op, payload = "root-terminal.enable", map[string]any{"code": body.Code, "minutes": body.Minutes}
		case "disable":
			op = "root-terminal.disable"
		default:
			writeError(w, 400, "validation_failed", "Unknown action")
			return
		}
	} else {
		body.NodeID, _ = strconv.ParseInt(r.URL.Query().Get("nodeId"), 10, 64)
	}
	var endpoint, nodeName string
	if err := s.Store.DB.QueryRow("SELECT endpoint,name FROM nodes WHERE id=? OR (?=0 AND is_local=1) ORDER BY is_local DESC, id LIMIT 1", body.NodeID, body.NodeID).Scan(&endpoint, &nodeName); err != nil {
		writeError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}
	result, err := s.Agent.Call(endpoint, op, payload)
	if r.Method == http.MethodPost {
		u := currentUser(r)
		details := map[string]any{"ip": clientIP(r), "server": nodeName}
		event := "server.root_terminal." + body.Action
		if err != nil {
			details["error"] = err.Error()
			if body.Action == "enable" {
				event += "_denied"
			}
		}
		_ = s.Store.Audit(u.ID, u.Username, event, "node", security.Itoa(body.NodeID), details)
		if err == nil && body.Action == "enable" {
			s.mailAdmins("Root terminal turned on",
				fmt.Sprintf("%s turned the root terminal on for %s from %s, for %d minutes (until %s). If you did not expect this, turn it off under Admin, Terminal and change that administrator's password.",
					u.Username, nodeName, clientIP(r), body.Minutes, time.Now().Add(time.Duration(body.Minutes)*time.Minute).UTC().Format("15:04 UTC")))
		}
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "agent_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// mailAdmins e-mails every active administrator, whatever their notification settings:
// used for security events.
func (s *Server) mailAdmins(subject, message string) {
	rows, err := s.Store.DB.Query("SELECT email FROM users WHERE role='admin' AND status='active' AND email<>''")
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var email string
		if rows.Scan(&email) == nil {
			notify.Address(s.Store.DB, email, "Otono Panel: "+subject, message)
		}
	}
}
