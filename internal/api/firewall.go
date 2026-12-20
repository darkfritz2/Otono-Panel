package api

// Firewall page (admin): firewalld status, port and IP rules, and the optional CSF.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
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
	// The CSF page frames CSF's own interface with this key (firewallCSFUI).
	if sess := sessionFrom(r); sess != nil && result != nil {
		result["uiKey"] = csfFrameKey(sess)
	}
	writeJSON(w, 200, result)
}

// csfFrameKey is the key in the URL of the CSF frame for this session. CSF's forms post without
// the panel's CSRF header, so the key stands in for it: another site cannot know it, and it is
// not the CSRF token itself, which would then show up in addresses.
func csfFrameKey(sess *session) string {
	mac := hmac.New(sha256.New, []byte(sess.CSRF))
	mac.Write([]byte("csf-ui"))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

// csfFramePath reports whether r goes to the CSF frame of sess (the middleware's CSRF check).
func csfFramePath(r *http.Request, sess *session) bool {
	return strings.HasPrefix(r.URL.Path, "/api/firewall/csf/ui/"+csfFrameKey(sess)+"/")
}

// firewallCSFUI: CSF's own web interface in the frame of the CSF page.
// GET|POST /api/firewall/csf/ui/{key}/index runs ConfigServer::DisplayUI on the server with the
// form; GET .../{key}/images/<file> and .../{key}/<chart> are its files. The page is CSF's,
// unchanged: it edits csf.conf and runs csf as root, as in WHM or Webmin.
func (s *Server) firewallCSFUI(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	sess := sessionFrom(r)
	// A root-level page: more than an API token's scope.
	if sess == nil || subtle.ConstantTimeCompare([]byte(r.PathValue("key")), []byte(csfFrameKey(sess))) != 1 {
		writeError(w, 403, "forbidden", "Open CSF from the panel's CSF page")
		return
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		writeError(w, 403, "forbidden", "Open CSF from the panel's CSF page")
		return
	}
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Referrer-Policy", "no-referrer") // the key is in the address
	path := r.PathValue("path")
	if path != "index" {
		if r.Method != http.MethodGet {
			writeError(w, 405, "method_not_allowed", "Files are read only")
			return
		}
		result, err := s.firewallCall("csf.ui.asset", map[string]any{"path": path})
		if err != nil {
			writeError(w, 404, "not_found", "No such file")
			return
		}
		data, err := base64.StdEncoding.DecodeString(fmt.Sprint(result["data"]))
		if err != nil {
			writeError(w, 502, "agent_error", "Bad answer from the agent")
			return
		}
		kind := mime.TypeByExtension(filepath.Ext(path))
		if kind == "" {
			kind = "application/octet-stream"
		}
		w.Header().Set("Content-Type", kind)
		w.Header().Set("Cache-Control", "private, max-age=3600")
		_, _ = w.Write(data)
		return
	}
	var body []byte
	if r.Method == http.MethodPost {
		kind, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
		if kind != "application/x-www-form-urlencoded" {
			writeError(w, 415, "unsupported_media_type", "CSF's forms send URL-encoded data")
			return
		}
		var err error
		if body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20)); err != nil {
			writeError(w, 413, "too_large", "The form is larger than 4 MB")
			return
		}
	}
	form, _ := url.ParseQuery(r.URL.RawQuery + "&" + string(body))
	// What CSF was asked to do; the page's own refreshes of a log are left out.
	if action := form.Get("action"); action != "" && action != "tailcmd" && action != "logtailcmd" && action != "loggrepcmd" {
		detail := map[string]any{"ip": clientIP(r), "csfAction": action}
		for _, key := range []string{"ip", "ports", "option", "file", "template"} {
			if v := form.Get(key); v != "" {
				detail[key] = v[:min(len(v), 200)]
			}
		}
		_ = s.Store.Audit(sess.User.ID, sess.User.Username, "firewall.csf.ui", "server", "firewall", detail)
	}
	result, err := s.firewallCall("csf.ui", map[string]any{"query": r.URL.RawQuery, "body": string(body), "remoteAddr": clientIP(r)})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	// The script prints a CGI header, then the page.
	out := fmt.Sprint(result["output"])
	head, page, ok := strings.Cut(out, "\r\n\r\n")
	if !ok {
		head, page, _ = strings.Cut(out, "\n\n")
	}
	kind := "text/html; charset=utf-8"
	for _, line := range strings.Split(head, "\n") {
		if name, value, _ := strings.Cut(strings.TrimSpace(line), ":"); strings.EqualFold(name, "Content-type") {
			if v := strings.TrimSpace(value); strings.HasPrefix(v, "text/plain") || strings.HasPrefix(v, "application/json") {
				kind = v
			}
		}
	}
	// CSF's page is built on inline scripts and handlers; the rest stays on this server.
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; form-action 'self'; frame-ancestors 'self'; base-uri 'none'")
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, page)
}
