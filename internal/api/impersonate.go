package api

// Administrator tools that act with other rights: open an account's panel (a one-time SSO
// grant, sso.go) and run one root command on a server.

import (
	"database/sql"
	"net/http"
	"time"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// adminParkCookie holds the administrator's own session token while the administrator is
// signed in to an account panel, so "Return to admin" can restore it without a new login.
const adminParkCookie = "otono_v3_admin"

// loginAsAccount: POST /api/accounts/{id}/login — an administrator opens the account panel
// of a hosting account in a new tab on the account panel port (sso.go). Cookie sessions
// only: an API token must not mint panel sessions. Returns a one-time link valid 60 s.
func (s *Server) loginAsAccount(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	admin := sessionFrom(r)
	if admin == nil {
		writeError(w, http.StatusForbidden, "forbidden", "Sign in to the panel to open an account panel")
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "Invalid account id")
		return
	}
	var user store.User
	var status string
	var mustChange bool
	var lastLogin sql.NullTime
	err := s.Store.DB.QueryRow(`SELECT u.id,u.username,u.email,u.role,u.status,u.created_at,u.last_login_at,u.must_change_password,a.status
		FROM accounts a JOIN users u ON u.id=a.user_id WHERE a.id=?`, id).Scan(
		&user.ID, &user.Username, &user.Email, &user.Role, &user.Status, &user.CreatedAt, &lastLogin, &mustChange, &status)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "Account not found")
		return
	}
	if lastLogin.Valid {
		user.LastLoginAt = &lastLogin.Time
	}
	if status != "active" || user.Status != "active" || user.Role != "account" {
		writeError(w, http.StatusConflict, "account_inactive", "Only active accounts can be opened")
		return
	}
	// The account panel would refuse every call until the password changes.
	if mustChange {
		writeError(w, http.StatusConflict, "password_change_required", "The account must change its password first; clear the forced change to open its panel")
		return
	}
	if s.Cfg.UserAddr == "" {
		writeError(w, http.StatusConflict, "not_available", "The account panel port is turned off (OTONO_USER_ADDR)")
		return
	}
	pruneSSOGrants()
	token := security.RandomToken(32)
	ssoGrants.Store(security.HashToken(token), ssoGrant{userID: user.ID, expires: time.Now().Add(ssoGrantTTL), sessionExpires: admin.ExpiresAt})
	_ = s.Store.Audit(admin.User.ID, admin.User.Username, "account.login_as", "account", security.Itoa(id), map[string]any{"user": user.Username, "ip": clientIP(r)})
	writeJSON(w, http.StatusOK, map[string]any{"url": s.ssoURL(r, token)})
}

// parkedAdmin returns the parked administrator session, if the request carries a valid one.
func (s *Server) parkedAdmin(r *http.Request) (*session, string) {
	c, err := r.Cookie(adminParkCookie)
	if err != nil || c.Value == "" {
		return nil, ""
	}
	var sess session
	err = s.Store.DB.QueryRow(`SELECT s.token_hash,s.csrf_token,s.expires_at,u.id,u.username,u.email,u.role,u.status,u.created_at
		FROM sessions s JOIN users u ON u.id=s.user_id
		WHERE s.token_hash=? AND s.expires_at > UTC_TIMESTAMP(3) AND u.status='active' AND u.role='admin'`, security.HashToken(c.Value)).Scan(
		&sess.TokenHash, &sess.CSRF, &sess.ExpiresAt, &sess.User.ID, &sess.User.Username, &sess.User.Email, &sess.User.Role, &sess.User.Status, &sess.User.CreatedAt)
	if err != nil {
		return nil, ""
	}
	return &sess, c.Value
}

// returnToAdmin: POST /api/auth/return — ends the account panel session and restores the
// parked administrator session.
func (s *Server) returnToAdmin(w http.ResponseWriter, r *http.Request) {
	current := sessionFrom(r)
	admin, token := s.parkedAdmin(r)
	if current == nil || admin == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "No administrator session to return to")
		return
	}
	_, _ = s.Store.DB.Exec("DELETE FROM sessions WHERE token_hash=?", current.TokenHash)
	http.SetCookie(w, &http.Cookie{Name: adminParkCookie, Value: "", Path: "/api/", MaxAge: -1, HttpOnly: true})
	http.SetCookie(w, &http.Cookie{Name: adminSessionCookie, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.Cfg.CookieSecure, Expires: admin.ExpiresAt})
	_ = s.Store.Audit(admin.User.ID, admin.User.Username, "account.login_as_end", "user", security.Itoa(current.User.ID), nil)
	writeJSON(w, http.StatusOK, map[string]any{"user": admin.User, "csrf": admin.CSRF})
}

// serverTerminal: POST /api/server/terminal — the administrator's Terminal. Runs one
// non-interactive command as root on the chosen server. Root by design; every command is
// audited, and only a panel cookie session may use it (never an API token).
func (s *Server) serverTerminal(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if sessionFrom(r) == nil {
		writeError(w, http.StatusForbidden, "forbidden", "The terminal needs a panel session")
		return
	}
	var body struct {
		NodeID  int64  `json:"nodeId"`
		Command string `json:"command"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Command == "" || len(body.Command) > 2000 {
		writeError(w, http.StatusBadRequest, "validation_failed", "Command must be 1..2000 characters")
		return
	}
	var endpoint string
	if err := s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=? OR (?=0 AND is_local=1) ORDER BY is_local DESC, id LIMIT 1", body.NodeID, body.NodeID).Scan(&endpoint); err != nil {
		writeError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}
	u := currentUser(r)
	_ = s.Store.Audit(u.ID, u.Username, "server.terminal", "node", security.Itoa(body.NodeID), map[string]any{"command": body.Command, "ip": clientIP(r)})
	result, err := s.Agent.Call(endpoint, "terminal.root", map[string]any{"command": body.Command, "timeoutSeconds": 60})
	if err != nil {
		writeError(w, http.StatusBadGateway, "agent_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}
