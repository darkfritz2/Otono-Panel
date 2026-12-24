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
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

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
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "firewall.fail2ban."+body.Action, "server", "firewall", onNode(r, map[string]any{"ip": clientIP(r), "target": body.IP}))
	}
	if result, ok := s.chosenCall(w, r, "fail2ban", payload); ok {
		writeJSON(w, 200, result)
	}
}

// firewallStatus returns the firewall state from the agent.
func (s *Server) firewallStatus(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if result, ok := s.chosenCall(w, r, "firewall.status", nil); ok {
		writeJSON(w, 200, result)
	}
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
	server, ok := s.chosenServer(w, r)
	if !ok {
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
		if body.Action == "deny" && !server.local && s.panelAddress(body.IP) {
			writeError(w, 409, "conflict", "This is the panel's own address: blocking it there would cut that server off from the panel")
			return
		}
		op = "firewall.ip"
		payload = map[string]any{"ip": body.IP, "action": body.Action}
	}
	result, err := s.Agent.Call(server.endpoint, op, payload)
	if err != nil {
		writeError(w, 500, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// panelAddress reports whether ip is an address other servers may see the panel at: one of
// this machine's, or the one stored for it (behind NAT).
func (s *Server) panelAddress(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	var stored string
	_ = s.Store.DB.QueryRow("SELECT address FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&stored)
	if own, err := netip.ParseAddr(stored); err == nil && own.Unmap() == addr.Unmap() {
		return true
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if own, err := netip.ParsePrefix(a.String()); err == nil && own.Addr().Unmap() == addr.Unmap() {
			return true
		}
	}
	return false
}

// firewallCSF: GET /api/firewall/csf (status) and POST
// {"action": check|install|update|enable|confirm|disable}.
// enable switches from firewalld to CSF with a 5-minute automatic rollback unless confirmed.
func (s *Server) firewallCSF(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	server, ok := s.chosenServer(w, r)
	if !ok {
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
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "firewall.csf."+body.Action, "server", "firewall", onNode(r, map[string]any{"ip": clientIP(r)}))
	}
	result, err := s.Agent.Call(server.endpoint, "csf", payload)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	// The CSF page frames CSF's own interface with this key (firewallCSFUI).
	if sess := sessionFrom(r); sess != nil && result != nil {
		result["uiKey"] = csfFrameKey(sess, server.id)
	}
	writeJSON(w, 200, result)
}

// csfFramePrefix is where CSF's own interface is served (firewallCSFUI).
const csfFramePrefix = "/api/firewall/csf/ui/"

var csfFrameKeyRE = regexp.MustCompile(`^([0-9a-f]{64})\.([0-9a-f]{32})\.(\d{1,18})$`)

// csfFrameKey is the sign-in of the CSF frame for this session and one server: the session's token
// hash, an HMAC keyed with its CSRF token, and the server's id. The frame is sandboxed and gets no cookie, so this key alone
// lets it in; another site cannot know it, and it ends with the session.
func csfFrameKey(sess *session, node int64) string {
	mac := hmac.New(sha256.New, []byte(sess.CSRF))
	fmt.Fprintf(mac, "csf-ui:%d", node)
	return fmt.Sprintf("%s.%s.%d", sess.TokenHash, hex.EncodeToString(mac.Sum(nil))[:32], node)
}

// csfFrameNode is the server a frame key is for, "" when it is not a key.
func csfFrameNode(key string) string {
	if m := csfFrameKeyRE.FindStringSubmatch(key); m != nil {
		return m[3]
	}
	return ""
}

// csfFrameSession returns the session whose key is in the address of r, or nil.
func (s *Server) csfFrameSession(r *http.Request) *session {
	key, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, csfFramePrefix), "/")
	m := csfFrameKeyRE.FindStringSubmatch(key)
	if m == nil {
		return nil
	}
	sess, err := s.sessionByHash(r, m[1])
	if err != nil {
		return nil
	}
	node, _ := strconv.ParseInt(m[3], 10, 64)
	if subtle.ConstantTimeCompare([]byte(key), []byte(csfFrameKey(sess, node))) != 1 {
		return nil
	}
	return sess
}

// firewallCSFUI: CSF's own web interface in the frame of the CSF page.
// GET|POST /api/firewall/csf/ui/{key}/index runs ConfigServer::DisplayUI on the server with the
// form; GET .../{key}/images/<file> and .../{key}/<chart> are its files. The page is CSF's,
// unchanged: it edits csf.conf and runs csf as root, as in WHM or Webmin.
func (s *Server) firewallCSFUI(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	// The middleware signed the request in by the key in its address (csfFrameSession).
	sess := sessionFrom(r)
	if sess == nil {
		writeError(w, 403, "forbidden", "Open CSF from the panel's CSF page")
		return
	}
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Referrer-Policy", "no-referrer") // the key is in the address
	// The sandboxed frame has the opaque origin "null", so its fonts and CSF's log tail (an XHR GET)
	// count as cross-origin. The key in the address is the credential, so letting "null" read a GET
	// gives nothing to someone without it; cookies are not involved (no Allow-Credentials).
	if r.Method == http.MethodGet && r.Header.Get("Origin") == "null" {
		w.Header().Set("Access-Control-Allow-Origin", "null")
	}
	w.Header().Add("Vary", "Origin")
	// The server is in the key; CSF's own form fields are the query, so it is not looked for there.
	chosen := r.Clone(r.Context())
	chosen.URL.RawQuery = "node=" + csfFrameNode(r.PathValue("key"))
	server, ok := s.chosenServer(w, chosen)
	if !ok {
		return
	}
	path := r.PathValue("path")
	if path != "index" {
		if r.Method != http.MethodGet {
			writeError(w, 405, "method_not_allowed", "Files are read only")
			return
		}
		result, err := s.Agent.Call(server.endpoint, "csf.ui.asset", map[string]any{"path": path})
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
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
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
	// The audit below must see what csf_ui.pl will see: a form Go cannot read (a ";" separator, a
	// broken escape) is refused rather than run unaudited.
	form, err := url.ParseQuery(r.URL.RawQuery + "&" + string(body))
	if err != nil {
		writeError(w, 400, "validation_failed", "The form cannot be read")
		return
	}
	// What CSF was asked to do; the page's own refreshes of a log are left out.
	if action := form.Get("action"); action != "" && action != "tailcmd" && action != "logtailcmd" && action != "loggrepcmd" {
		detail := map[string]any{"ip": clientIP(r), "csfAction": action}
		for _, key := range []string{"ip", "ports", "option", "file", "template"} {
			if v := form.Get(key); v != "" {
				detail[key] = v[:min(len(v), 200)]
			}
		}
		_ = s.Store.Audit(sess.User.ID, sess.User.Username, "firewall.csf.ui", "server", "firewall", onNode(chosen, detail))
	}
	result, err := s.Agent.Call(server.endpoint, "csf.ui", map[string]any{"query": r.URL.RawQuery, "body": string(body), "remoteAddr": clientIP(r)})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	// The script prints a CGI header, then the page.
	out := fmt.Sprint(result["output"])
	head, page, ok := strings.Cut(out, "\r\n\r\n")
	if !ok {
		head, page = "", out
	}
	kind := "text/html; charset=utf-8"
	for _, line := range strings.Split(head, "\n") {
		if name, value, _ := strings.Cut(strings.TrimSpace(line), ":"); strings.EqualFold(name, "Content-type") {
			if v := strings.TrimSpace(value); strings.HasPrefix(v, "text/plain") || strings.HasPrefix(v, "application/json") {
				kind = v
			}
		}
	}
	// CSF's page is built on inline scripts and handlers. It shows log lines and lists that outsiders
	// can put text into, so it runs sandboxed in an origin of its own: a script that slips through
	// CSF's escaping cannot reach the panel's pages or API. CSF's links to its project may open.
	w.Header().Set("Content-Security-Policy", "sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-modals allow-downloads; default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; form-action 'self'; frame-ancestors 'self'; base-uri 'none'")
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, page)
}
