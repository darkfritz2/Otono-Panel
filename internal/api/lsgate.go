package api

// LiteSpeed WebAdmin gate. The WebAdmin console (OpenLiteSpeed or LiteSpeed Enterprise)
// listens on 127.0.0.1:7080 only. otonod serves it on its own port (OTONO_LSADMIN_ADDR,
// default 2089) over TLS, and only to a browser that came from the administrator panel
// with a one-time link. The console is a separate origin from the panel (another port),
// so a fault in its pages cannot read panel responses. WebAdmin keeps its own login.

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/security"
)

const (
	lsGateCookie   = "otono_lsgate"
	lsGateUpstream = "https://127.0.0.1:7080"
	lsGateRecheck  = 30 * time.Second
)

// lsGateSession is one browser's access to the gate.
type lsGateSession struct {
	mu        sync.Mutex
	userID    int64
	adminHash string // the administrator panel session it came from
	expires   time.Time
	checkedAt time.Time
}

var (
	lsGateGrants   sync.Map // link token hash -> *lsGateSession (unspent)
	lsGateSessions sync.Map // cookie token hash -> *lsGateSession
)

// lsGateTLSDir is where the gate keeps its certificate and key.
func lsGateTLSDir() string {
	if d := strings.TrimSpace(os.Getenv("OTONO_LSADMIN_TLS_DIR")); d != "" {
		return d
	}
	return "/opt/otono-v3/lsadmin-gate"
}

// LSGateTLS loads the gate's self-signed certificate, creating it on first use.
func LSGateTLS() (*tls.Config, error) {
	certPath, keyPath, err := selfSignedPair(lsGateTLSDir(), "Otono Panel LiteSpeed WebAdmin")
	if err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}, nil
}

// lsadminStatus: GET /api/server/lsadmin.
func (s *Server) lsadminStatus(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	endpoint, err := s.localEndpoint()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	res, err := s.Agent.Call(endpoint, "lsadmin", map[string]any{"action": "status"})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	res["gate"] = s.Cfg.LSAdminAddr != ""
	_, port, _ := net.SplitHostPort(s.Cfg.LSAdminAddr)
	res["gatePort"] = port
	writeJSON(w, 200, res)
}

// lsadminToggle: PUT /api/server/lsadmin {"enabled"}. WebAdmin is off unless turned on here.
func (s *Server) lsadminToggle(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if !decode(w, r, &body) {
		return
	}
	endpoint, err := s.localEndpoint()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	action := "disable"
	if body.Enabled {
		action = "enable"
	}
	res, err := s.Agent.Call(endpoint, "lsadmin", map[string]any{"action": action})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	if !body.Enabled {
		lsGateSessions.Range(func(k, _ any) bool { lsGateSessions.Delete(k); return true })
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "lsadmin."+action, "server", "lsadmin", nil)
	writeJSON(w, 200, res)
}

// lsadminPassword: PUT /api/server/lsadmin/password {"password"}. Sets the WebAdmin
// "admin" password; the agent stores a bcrypt hash only.
func (s *Server) lsadminPassword(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct{ Password string }
	if !decode(w, r, &body) {
		return
	}
	if len(body.Password) < 12 || len(body.Password) > 72 || strings.ContainsAny(body.Password, "\r\n\x00") {
		writeError(w, 400, "validation_failed", "The password needs 12 to 72 characters")
		return
	}
	endpoint, err := s.localEndpoint()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if _, err := s.Agent.Call(endpoint, "lsadmin", map[string]any{"action": "password", "password": body.Password}); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "lsadmin.password", "server", "lsadmin", map[string]any{"ip": clientIP(r)})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// lsadminOpen: POST /api/server/lsadmin/open. A one-time link (60 s) to the gate port,
// bound to the administrator's panel session: signing out of the panel closes the gate.
func (s *Server) lsadminOpen(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if s.Cfg.LSAdminAddr == "" {
		writeError(w, 409, "not_available", "The WebAdmin gate is turned off (OTONO_LSADMIN_ADDR=off)")
		return
	}
	if s.onUserPort(r) {
		writeError(w, 404, "not_found", "Not found")
		return
	}
	cookie, err := r.Cookie(adminSessionCookie)
	if err != nil || cookie.Value == "" {
		writeError(w, 409, "browser_only", "Open WebAdmin from the panel in a browser")
		return
	}
	endpoint, err := s.localEndpoint()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	res, err := s.Agent.Call(endpoint, "lsadmin", map[string]any{"action": "status"})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	if running, _ := res["running"].(bool); !running {
		writeError(w, 409, "not_available", "LiteSpeed is not running on this server")
		return
	}
	if enabled, _ := res["enabled"].(bool); !enabled {
		writeError(w, 409, "not_available", "Turn WebAdmin on first")
		return
	}
	pruneLSGate()
	token := security.RandomToken(32)
	lsGateGrants.Store(security.HashToken(token), &lsGateSession{userID: currentUser(r).ID, adminHash: security.HashToken(cookie.Value), expires: time.Now().Add(ssoGrantTTL)})
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "lsadmin.open", "server", "lsadmin", map[string]any{"ip": clientIP(r)})
	host := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		host = h
	}
	_, port, _ := net.SplitHostPort(s.Cfg.LSAdminAddr)
	writeJSON(w, 200, map[string]any{"url": "https://" + net.JoinHostPort(host, port) + "/__otono_gate?token=" + token})
}

// lsGateValid reports whether the administrator session behind a gate session is still live.
func (s *Server) lsGateValid(g *lsGateSession) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if time.Now().After(g.expires) {
		return false
	}
	if time.Since(g.checkedAt) < lsGateRecheck {
		return true
	}
	var n int
	if err := s.Store.DB.QueryRow(`SELECT COUNT(*) FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.user_id=? AND s.expires_at > UTC_TIMESTAMP(3) AND u.status='active' AND u.role='admin'`, g.adminHash, g.userID).Scan(&n); err != nil || n == 0 {
		return false
	}
	g.checkedAt = time.Now()
	return true
}

// lsGateDeny writes a small HTML page. msg must be constant text: it is not escaped.
func lsGateDeny(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>LiteSpeed WebAdmin</title></head><body style="font:15px/1.6 sans-serif;padding:40px"><h1>LiteSpeed WebAdmin</h1><p>` + msg + `</p></body></html>`))
}

// LSGateHandler serves the gate port.
func (s *Server) LSGateHandler() http.Handler {
	target, _ := url.Parse(lsGateUpstream)
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host // WebAdmin compares the Referer host with Host
			// Panel and gate cookies never reach WebAdmin.
			kept := []string{}
			for _, c := range pr.In.Cookies() {
				if strings.HasPrefix(c.Name, "otono_") {
					continue
				}
				kept = append(kept, c.Name+"="+c.Value)
			}
			pr.Out.Header.Del("Cookie")
			if len(kept) > 0 {
				pr.Out.Header.Set("Cookie", strings.Join(kept, "; "))
			}
		},
		Transport: &http.Transport{
			// Loopback only: WebAdmin's certificate is self-signed.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", "127.0.0.1:7080")
			},
			ResponseHeaderTimeout: 120 * time.Second,
		},
		ModifyResponse: func(resp *http.Response) error {
			// An absolute redirect to :7080 goes back through the gate.
			if loc, err := url.Parse(resp.Header.Get("Location")); err == nil && loc.Port() == "7080" {
				loc.Host = resp.Request.Host
				loc.Scheme = "https"
				resp.Header.Set("Location", loc.String())
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			lsGateDeny(w, http.StatusBadGateway, "LiteSpeed WebAdmin does not answer. Check that LiteSpeed is running.")
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/__otono_gate" {
			w.Header().Set("Referrer-Policy", "no-referrer")
			raw, ok := lsGateGrants.LoadAndDelete(security.HashToken(r.URL.Query().Get("token")))
			g, _ := raw.(*lsGateSession)
			if !ok || time.Now().After(g.expires) {
				lsGateDeny(w, http.StatusUnauthorized, "This link has expired or was already used. Open WebAdmin again from the administrator panel.")
				return
			}
			g.expires = time.Now().Add(s.Cfg.SessionDuration)
			g.checkedAt = time.Time{} // checked on the first request
			token := security.RandomToken(32)
			lsGateSessions.Store(security.HashToken(token), g)
			// Lax: the panel (http, 2087) and the gate (https) are different sites, and the
			// first request after this redirect must carry the cookie.
			http.SetCookie(w, &http.Cookie{Name: lsGateCookie, Value: token, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		var g *lsGateSession
		c, err := r.Cookie(lsGateCookie)
		if err == nil {
			if raw, ok := lsGateSessions.Load(security.HashToken(c.Value)); ok {
				g = raw.(*lsGateSession)
			}
		}
		if g == nil || !s.lsGateValid(g) || !s.adminAddressOK(clientIP(r)) {
			if g != nil {
				lsGateSessions.Delete(security.HashToken(c.Value))
			}
			lsGateDeny(w, http.StatusForbidden, "Open LiteSpeed WebAdmin from the administrator panel: Server configuration, LiteSpeed WebAdmin, Open.")
			return
		}
		proxy.ServeHTTP(w, r)
	})
}

// pruneLSGate drops expired grants and gate sessions.
func pruneLSGate() {
	now := time.Now()
	for _, m := range []*sync.Map{&lsGateGrants, &lsGateSessions} {
		m.Range(func(k, v any) bool {
			g := v.(*lsGateSession)
			g.mu.Lock()
			expired := now.After(g.expires)
			g.mu.Unlock()
			if expired {
				m.Delete(k)
			}
			return true
		})
	}
}
