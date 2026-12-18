package api

// Account panel single sign-on. The administrator panel (OTONO_ADDR, 2087) and the
// account panel (OTONO_USER_ADDR, 2083) are the same server on two ports. Browsers share
// cookies across ports of a host, so each port has its own session cookie: an account
// panel opened in another tab never replaces the administrator's session.

import (
	"net"
	"net/http"
	"sync"
	"time"

	"otonopanel/v3/internal/security"
)

const (
	adminSessionCookie = "otono_v3_session"
	userSessionCookie  = "otono_v3_user"
	ssoGrantTTL        = 60 * time.Second
)

type ssoGrant struct {
	userID         int64
	adminSession   string    // token hash of the administrator's session
	expires        time.Time // the link
	sessionExpires time.Time // never outlives the administrator's own session
}

var ssoGrants sync.Map // token hash -> ssoGrant

// onUserPort reports whether the request came in on the account panel port.
func (s *Server) onUserPort(r *http.Request) bool { return onUserPortOf(s.Cfg, r) }

// sessionCookie is the session cookie name for the port of this request.
func (s *Server) sessionCookie(r *http.Request) string {
	if s.onUserPort(r) {
		return userSessionCookie
	}
	return adminSessionCookie
}

// ssoURL is the account panel address for this request's host.
func (s *Server) ssoURL(r *http.Request, token string) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		host = h
	}
	_, port, _ := net.SplitHostPort(s.Cfg.UserAddr)
	scheme := "http"
	if r.TLS != nil || s.Cfg.CookieSecure {
		scheme = "https"
	}
	return scheme + "://" + net.JoinHostPort(host, port) + "/api/auth/sso?token=" + token
}

// ssoLogin: GET /api/auth/sso?token= on the account panel port. Spends a one-time grant
// from loginAsAccount, starts the account session and opens the dashboard.
func (s *Server) ssoLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !s.onUserPort(r) {
		writeError(w, http.StatusNotFound, "not_found", "Open this link on the account panel port")
		return
	}
	raw, ok := ssoGrants.LoadAndDelete(security.HashToken(r.URL.Query().Get("token")))
	grant, _ := raw.(ssoGrant)
	if !ok || time.Now().After(grant.expires) || time.Now().After(grant.sessionExpires) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "This sign-in link has expired or was already used; open the account again from the administrator panel")
		return
	}
	// The account may have changed, or the administrator signed out, in the meantime.
	var active int
	_ = s.Store.DB.QueryRow(`SELECT COUNT(*) FROM users u JOIN accounts a ON a.user_id=u.id WHERE u.id=? AND u.status='active' AND u.role='account' AND a.status='active' AND u.must_change_password=0
		AND EXISTS (SELECT 1 FROM sessions WHERE token_hash=?)`, grant.userID, grant.adminSession).Scan(&active)
	if active == 0 {
		writeError(w, http.StatusConflict, "account_inactive", "The account is no longer active, or the administrator signed out")
		return
	}
	token := security.RandomToken(32)
	if _, err := s.Store.DB.Exec(`INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at,client_ip,parent_hash) VALUES (?,?,?,?,?,?)`, security.HashToken(token), grant.userID, security.RandomToken(24), grant.sessionExpires, clientIP(r), grant.adminSession); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "Could not create session")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: userSessionCookie, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.Cfg.CookieSecure, Expires: grant.sessionExpires})
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

// pruneSSOGrants drops grants that expired unused.
func pruneSSOGrants() {
	ssoGrants.Range(func(k, v any) bool {
		if g, _ := v.(ssoGrant); time.Now().After(g.expires) {
			ssoGrants.Delete(k)
		}
		return true
	})
}
