package api

// The two last steps of every sign-in, with a password (login, server.go) or through an external
// provider (oidc.go): the second factor, and the session.

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// secondFactor checks the authenticator or recovery code of a user with two-factor sign-in on.
// When it returns false it has written the answer.
func (s *Server) secondFactor(w http.ResponseWriter, user store.User, code, ip string) bool {
	if !s.hasSecondFactor(user.ID) {
		return true
	}
	code = strings.TrimSpace(code)
	if code == "" {
		writeError(w, http.StatusUnauthorized, "two_factor_required", "Authenticator code required")
		return false
	}
	var sealed string
	var raw []byte
	_ = s.Store.DB.QueryRow("SELECT secret,recovery_codes FROM user_totp WHERE user_id=?", user.ID).Scan(&sealed, &raw)
	// A secret that does not open (key file lost) fails like a wrong code: recovery codes still work.
	if plain, err := security.OpenTOTP(user.ID, sealed); err == nil && usedTOTP.accept(user.ID, plain, code, time.Now()) {
		return true
	}
	var hashes []string
	_ = json.Unmarshal(raw, &hashes)
	// Recovery codes are stored as SHA-256 hashes. A used code is removed from the list.
	sum := sha256.Sum256([]byte(strings.ToUpper(code)))
	hash := hex.EncodeToString(sum[:])
	remaining := []string{}
	for _, candidate := range hashes {
		if candidate != hash {
			remaining = append(remaining, candidate)
		}
	}
	if len(remaining) == len(hashes) {
		// Counted like a wrong password, so the 6-digit code cannot be brute-forced.
		s.recordFailure(ip, user.Username, "panel")
		time.Sleep(250 * time.Millisecond)
		writeError(w, http.StatusUnauthorized, "invalid_code", "Invalid authenticator or recovery code")
		return false
	}
	encoded, _ := json.Marshal(remaining)
	// Only if the list is still the one read above: two sign-ins at once cannot both use the code.
	res, err := s.Store.DB.Exec("UPDATE user_totp SET recovery_codes=? WHERE user_id=? AND recovery_codes=?", encoded, user.ID, raw)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return false
	}
	if n, _ := res.RowsAffected(); n != 1 {
		writeError(w, http.StatusUnauthorized, "invalid_code", "Invalid authenticator or recovery code")
		return false
	}
	return true
}

// hasSecondFactor fails closed: when the database does not answer, the code is asked for.
func (s *Server) hasSecondFactor(userID int64) bool {
	var on int
	err := s.Store.DB.QueryRow("SELECT enabled FROM user_totp WHERE user_id=?", userID).Scan(&on)
	return on != 0 || (err != nil && err != sql.ErrNoRows)
}

// startSession makes a session of this port for the user and sets its cookie. detail is added to
// the audit entry. It returns the CSRF token; false when it has written an error.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, user store.User, action string, detail map[string]any) (string, bool) {
	token := security.RandomToken(32)
	csrf := security.RandomToken(24)
	expires := time.Now().UTC().Add(s.Cfg.SessionDuration)
	if _, err := s.Store.DB.Exec(`INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at,client_ip) VALUES (?,?,?,?,?)`,
		security.HashToken(token), user.ID, csrf, expires, clientIP(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "Could not create session")
		return "", false
	}
	http.SetCookie(w, &http.Cookie{
		Name: s.sessionCookie(r), Value: token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: s.Cfg.CookieSecure, Expires: expires,
	})
	_, _ = s.Store.DB.Exec("UPDATE users SET last_login_at=UTC_TIMESTAMP(3) WHERE id=?", user.ID)
	metadata := map[string]any{"ip": clientIP(r)}
	for key, value := range detail {
		metadata[key] = value
	}
	_ = s.Store.Audit(user.ID, user.Username, action, "user", security.Itoa(user.ID), metadata)
	return csrf, true
}

// signedIn is the answer of a sign-in, the same shape as GET /api/me.
func (s *Server) signedIn(user store.User, csrf string) map[string]any {
	out := map[string]any{"user": user, "csrf": csrf, "access": nil, "setup": s.setupOpen(user.Role)}
	if user.Role == "subuser" {
		user.Role = "account"
		grant, err := s.subuserGrant(user.ID)
		if err != nil {
			grant = &accountGrant{} // the account changed this instant: an empty menu, not the owner's
		}
		out["user"], out["access"] = user, accessView(grant)
	}
	return out
}
