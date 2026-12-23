package api

// Password reset by e-mail (Tweak setting security.password_reset_email): an account user or
// sub-user asks for a one-time link, valid for one hour, sent to the user's e-mail address.
// Administrators and resellers are never reset this way. The request answers the same whether
// or not the user exists, and only a hash of the link's token is stored.

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/security"
)

// resetMu makes count-then-insert of the hourly limits one step.
var resetMu sync.Mutex

const resetSent = "If that user can reset a password by e-mail, a link is on its way. It is valid for one hour."

// POST /api/auth/password-reset {username}
func (s *Server) passwordResetRequest(w http.ResponseWriter, r *http.Request) {
	if !s.Store.TweakBool("security.password_reset_email") {
		writeError(w, 404, "not_found", "Password reset by e-mail is off")
		return
	}
	var body struct {
		Username string `json:"username"`
	}
	if !decode(w, r, &body) {
		return
	}
	username := strings.ToLower(strings.TrimSpace(body.Username))
	ip := clientIP(r)
	// Same answer and similar time in every case: nothing tells whether the user exists.
	defer time.Sleep(250 * time.Millisecond)
	sent := func() { writeJSON(w, 200, map[string]any{"ok": true, "message": resetSent}) }
	// Every request counts toward this IP's sign-in block (never a user name's), whether the user
	// exists or not: when the block starts tells nothing about the name.
	s.recordFailure(ip, "", "panel")
	if username == "" || len(username) > 64 {
		sent()
		return
	}
	resetMu.Lock()
	defer resetMu.Unlock()
	var recent int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM password_resets WHERE requested_ip=? AND invite=0 AND created_at > UTC_TIMESTAMP(3) - INTERVAL 1 HOUR", ip).Scan(&recent)
	// IP-only check ("#reset" is never a user name): a user locked out by failed sign-ins may still reset.
	if recent >= 5 || s.loginBlocked(ip, "#reset") != "" {
		sent()
		return
	}
	var id int64
	var email, role, status string
	err := s.Store.DB.QueryRow("SELECT id,email,role,status FROM users WHERE username=?", username).Scan(&id, &email, &role, &status)
	// mailboxExposed: a link to a mailbox that another user of the account can open would hand over the login.
	if err != nil || !s.resettable(id, role, status) || s.mailboxExposed(id, email) || !notify.AddrRE.MatchString(email) {
		sent()
		return
	}
	var userRecent int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM password_resets WHERE user_id=? AND created_at > UTC_TIMESTAMP(3) - INTERVAL 1 HOUR", id).Scan(&userRecent)
	if userRecent >= 3 {
		sent()
		return
	}
	token := security.RandomToken(32)
	if _, err := s.Store.DB.Exec("INSERT INTO password_resets(token_hash,user_id,requested_ip,expires_at) VALUES (?,?,?,UTC_TIMESTAMP(3) + INTERVAL 1 HOUR)", security.HashToken(token), id, ip); err != nil {
		sent()
		return // same answer; the user asks again
	}
	link := s.resetLink(token)
	go func() { // mail and audit after the answer: the eligible path takes no longer than the others
		notify.Address(s.Store.DB, email, "Reset your panel password",
			"A password reset was asked for panel user "+username+" from "+ip+".\n\nTo choose a new password, open this link within one hour:\n"+link+"\n\nIf you did not ask for this, ignore this message: your password stays as it is.")
		_ = s.Store.Audit(id, username, "auth.password_reset.requested", "user", security.Itoa(id), map[string]any{"ip": ip})
	}()
	sent()
}

// resettable: an active account user or sub-user with an active hosting account, as sign-in requires.
func (s *Server) resettable(id int64, role, status string) bool {
	if status != "active" {
		return false
	}
	var active int
	switch role {
	case "account":
		_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM accounts WHERE user_id=? AND status='active'", id).Scan(&active)
	case "subuser":
		if _, err := s.subuserGrant(id); err == nil {
			active = 1
		}
	}
	return active > 0
}

// resetLink opens the account panel with the token in the fragment: browsers never send it to a
// server or in a Referer.
func (s *Server) resetLink(token string) string { return s.userBase() + "/#/reset/" + token }

// userBase is the address of the account panel (the user port) at the configured public host.
func (s *Server) userBase() string {
	base := strings.TrimRight(s.Cfg.PublicURL, "/")
	if u, err := url.Parse(base); err == nil && u.Hostname() != "" && s.Cfg.UserAddr != "" {
		if _, port, err := net.SplitHostPort(s.Cfg.UserAddr); err == nil && port != "" {
			u.Host, u.Path = net.JoinHostPort(s.panelHost(), port), ""
			base = strings.TrimRight(u.String(), "/")
		}
	}
	return base
}

// spendResets ends the user's open reset links (password or e-mail address changed).
func (s *Server) spendResets(userID int64) {
	_, _ = s.Store.DB.Exec("UPDATE password_resets SET used_at=UTC_TIMESTAMP(3) WHERE user_id=? AND used_at IS NULL", userID)
}

// POST /api/auth/password-reset/confirm {token, password}
func (s *Server) passwordResetConfirm(w http.ResponseWriter, r *http.Request) {
	var body struct{ Token, Password string }
	if !decode(w, r, &body) {
		return
	}
	ip := clientIP(r)
	invalid := func() {
		s.recordFailure(ip, "", "panel")
		time.Sleep(250 * time.Millisecond)
		writeError(w, 400, "invalid_token", "This reset link is invalid, used or expired. Ask for a new one.")
	}
	// "#reset" is never a user name: only the IP and country checks apply.
	if s.loginBlocked(ip, "#reset") != "" || len(body.Token) < 20 || len(body.Token) > 128 {
		invalid()
		return
	}
	hash := security.HashToken(body.Token)
	var id int64
	var username, role, status string
	var invite bool
	err := s.Store.DB.QueryRow(`SELECT u.id,u.username,u.role,u.status,p.invite FROM password_resets p JOIN users u ON u.id=p.user_id
		WHERE p.token_hash=? AND p.used_at IS NULL AND p.expires_at > UTC_TIMESTAMP(3)`, hash).Scan(&id, &username, &role, &status, &invite)
	// A link the account owner made for an extra user works while reset by e-mail is off.
	if err != nil || !s.resettable(id, role, status) || (!invite && !s.Store.TweakBool("security.password_reset_email")) {
		invalid()
		return
	}
	// Checked before the token is spent, so a weak password can be retried with the same link.
	if !security.StrongPassword(body.Password, username, "") {
		writeError(w, 400, "weak_password", passwordPolicyMessage())
		return
	}
	newHash, err := security.HashPassword(body.Password)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	// Spend the token first: of two concurrent uses only one changes the password.
	res, err := s.Store.DB.Exec("UPDATE password_resets SET used_at=UTC_TIMESTAMP(3) WHERE token_hash=? AND used_at IS NULL", hash)
	if err != nil {
		invalid()
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		invalid()
		return
	}
	s.spendResets(id)
	if _, err := s.Store.DB.Exec("UPDATE users SET password_hash=?, must_change_password=0 WHERE id=?", newHash, id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	s.endSessions(id)
	s.dropIdentities(id)
	_ = s.Store.Audit(id, username, "auth.password_reset.completed", "user", security.Itoa(id), map[string]any{"ip": ip})
	notify.User(s.Store.DB, "password_changed", id, "Your panel password was reset", "The password for panel user "+username+" was reset with a one-time link from "+ip+". If this was not you, contact your provider now."+s.accessLeft(id))
	writeJSON(w, 200, map[string]any{"ok": true})
}

// endSessions signs a user out everywhere, with the account panels their sessions opened and phpMyAdmin.
// False: phpMyAdmin may still be open (endPMA).
func (s *Server) endSessions(userID int64) bool {
	_, _ = s.Store.DB.Exec("DELETE FROM sessions WHERE parent_hash IN (SELECT token_hash FROM (SELECT token_hash FROM sessions WHERE user_id=?) p)", userID)
	_, _ = s.Store.DB.Exec("DELETE FROM sessions WHERE user_id=?", userID)
	return s.endPMA(userID)
}
