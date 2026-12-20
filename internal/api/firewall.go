package api

// Firewall page (admin): firewalld status, port and IP rules, and the optional CSF.

import (
	"net/http"
	"net/netip"
	"sort"
	"strings"
)

// firewallCall runs a firewall operation on the first node.
func (s *Server) firewallCall(op string, payload map[string]any) (map[string]any, error) {
	var endpoint string
	if err := s.Store.DB.QueryRow("SELECT endpoint FROM nodes ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
		return nil, err
	}
	return s.Agent.Call(endpoint, op, payload)
}

// firewallFail2ban: GET/POST /api/firewall/fail2ban. Login-failure blocking under firewalld.
// POST {action: enable|disable|unban, ip}. Enabling never bans the administrator's own address.
func (s *Server) firewallFail2ban(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	payload := map[string]any{"action": "status"}
	if r.Method == http.MethodPost {
		var body struct {
			Action string `json:"action"`
			IP     string `json:"ip"`
		}
		if !decode(w, r, &body) {
			return
		}
		switch body.Action {
		case "enable", "disable":
		case "unban":
			if _, err := netip.ParseAddr(body.IP); err != nil {
				writeError(w, 400, "validation_failed", "Invalid IP address")
				return
			}
			payload["ip"] = body.IP
		default:
			writeError(w, 400, "validation_failed", "Unknown action")
			return
		}
		payload["action"] = body.Action
		if _, err := netip.ParseAddr(clientIP(r)); err == nil && body.Action == "enable" {
			payload["ignoreIp"] = clientIP(r)
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "firewall.fail2ban."+body.Action, "server", "firewall", map[string]any{"ip": clientIP(r), "target": body.IP})
	}
	result, err := s.firewallCall("fail2ban", payload)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// firewallStatus returns the firewall state from the agent.
func (s *Server) firewallStatus(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	result, err := s.firewallCall("firewall.status", nil)
	if err != nil {
		writeError(w, 500, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// firewallAction changes a port rule or an IP rule, or reloads the firewall when
// neither is given. The agent validates the values.
func (s *Server) firewallAction(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct{ Port, IP, Action string }
	if !decode(w, r, &body) {
		return
	}
	op := "firewall.reload"
	payload := map[string]any{}
	if body.Port != "" {
		op = "firewall.port"
		payload = map[string]any{"port": body.Port, "action": body.Action}
	}
	if body.IP != "" {
		// Blocking the address this request comes from would end the administrator's own access.
		if own, err := netip.ParseAddr(clientIP(r)); body.Action == "deny" && err == nil {
			if ip, err := netip.ParseAddr(strings.TrimSpace(body.IP)); err == nil && ip.Unmap() == own.Unmap() {
				writeError(w, 409, "conflict", "This is the address you are connected from: blocking it would lock you out")
				return
			}
		}
		op = "firewall.ip"
		payload = map[string]any{"ip": body.IP, "action": body.Action}
	}
	result, err := s.firewallCall(op, payload)
	if err != nil {
		writeError(w, 500, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// firewallCSF: GET /api/firewall/csf (status) and POST
// {"action": check|install|update|enable|confirm|disable}.
// enable switches from firewalld to CSF with a 5-minute automatic rollback unless confirmed.
func (s *Server) firewallCSF(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	payload := map[string]any{"action": "status"}
	if r.Method == http.MethodPost {
		var body struct {
			Action string `json:"action"`
		}
		if !decode(w, r, &body) {
			return
		}
		switch body.Action {
		case "check", "install", "update", "enable", "confirm", "disable":
		default:
			writeError(w, 400, "validation_failed", "Unknown action")
			return
		}
		payload["action"] = body.Action
		// lfd alerts go to the server alert address, else to this admin's own address.
		var alerts, own string
		_ = s.Store.DB.QueryRow("SELECT COALESCE(alert_email,'') FROM monitor_settings WHERE id=1").Scan(&alerts)
		_ = s.Store.DB.QueryRow("SELECT COALESCE(email,'') FROM users WHERE id=?", currentUser(r).ID).Scan(&own)
		alertTo := strings.TrimSpace(strings.Split(alerts, ",")[0])
		if alertTo == "" {
			alertTo = strings.TrimSpace(own)
		}
		payload["alertTo"] = alertTo
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "firewall.csf."+body.Action, "server", "firewall", map[string]any{"ip": clientIP(r)})
	}
	result, err := s.firewallCall("csf", payload)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// firewallCSFManage: the CSF page. GET /api/firewall/csf/manage?view=overview|settings|file|log|
// blocked|search reads; POST {"action": ...} blocks or allows an address, saves a list or
// settings, or loads the rules again. The agent checks every value.
func (s *Server) firewallCSFManage(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	payload := map[string]any{}
	if r.Method == http.MethodPost {
		// csf.conf decides what runs as root and who gets in: more than an API token's scope.
		if sessionFrom(r) == nil {
			writeError(w, 403, "forbidden", "Sign in to the panel to change the firewall")
			return
		}
		if !decode(w, r, &payload) {
			return
		}
		action, _ := payload["action"].(string)
		switch action {
		case "allow", "deny", "temp-allow", "temp-deny", "unblock", "unallow", "ignore", "settings", "file", "restart":
		default:
			writeError(w, 400, "validation_failed", "Unknown action")
			return
		}
		// The agent refuses a block that would shut out the address this request comes from.
		payload["adminIp"] = clientIP(r)
		detail := map[string]any{"ip": clientIP(r), "target": payload["ip"], "file": payload["file"]}
		if values, ok := payload["values"].(map[string]any); ok {
			keys := []string{}
			for key := range values {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			detail["settings"] = keys // names only: a value can be a key or an address
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "firewall.csf."+action, "server", "firewall", detail)
	} else {
		for _, key := range []string{"view", "file", "q"} {
			payload[key] = r.URL.Query().Get(key)
		}
	}
	result, err := s.firewallCall("csf.manage", payload)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}
