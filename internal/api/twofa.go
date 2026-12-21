package api

// Two-factor sign-in (TOTP) for the signed-in user: status, setup, enable with recovery
// codes, and disable. login (server.go) checks the code.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/security"
)

// totpOnce remembers the authenticator codes used at sign-in, so a code seen on the way
// cannot be used a second time while it is still valid. It is kept in memory only.
type totpOnce struct {
	mu   sync.Mutex
	used map[string]time.Time // "<user id>:<code>" -> when
}

var usedTOTP = totpOnce{used: map[string]time.Time{}}

// accept validates a code and marks it used, in one step: two requests cannot both use it.
func (o *totpOnce) accept(userID int64, secret, code string, now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for key, at := range o.used {
		if now.Sub(at) > 3*time.Minute {
			delete(o.used, key)
		}
	}
	key := security.Itoa(userID) + ":" + strings.TrimSpace(code)
	if _, again := o.used[key]; again || !security.ValidateTOTP(secret, code, now) {
		return false
	}
	o.used[key] = now
	return true
}

// twoFactorStatus: GET /api/2fa.
func (s *Server) twoFactorStatus(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		writeError(w, 401, "unauthorized", "Sign in required")
		return
	}
	var enabled int
	var secret string
	var codes []byte
	_ = s.Store.DB.QueryRow("SELECT enabled,secret,recovery_codes FROM user_totp WHERE user_id=?", user.ID).Scan(&enabled, &secret, &codes)
	var list []string
	_ = json.Unmarshal(codes, &list)
	writeJSON(w, 200, map[string]any{"enabled": enabled != 0, "setup": secret != "", "recoveryCodes": len(list)})
}

// twoFactorSetup: POST /api/2fa/setup. Stores a new secret, not yet enabled, and returns
// it for the authenticator app. A second call replaces the secret. It asks for the password: whoever
// finds an open session could otherwise turn 2FA on with an own phone and lock the user out.
func (s *Server) twoFactorSetup(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		writeError(w, 401, "unauthorized", "Sign in required")
		return
	}
	// The second factor of a sign-in is more than a token's scope: a panel session only.
	if sessionFrom(r) == nil {
		writeError(w, http.StatusForbidden, "session_required", "Sign in to the panel to change two-factor sign-in")
		return
	}
	// Setup resets 2FA, so it is refused while 2FA is on: turning it off needs the password.
	var enabled int
	_ = s.Store.DB.QueryRow("SELECT enabled FROM user_totp WHERE user_id=?", user.ID).Scan(&enabled)
	if enabled != 0 {
		writeError(w, 409, "already_enabled", "Two-factor authentication is on; turn it off first")
		return
	}
	var body struct{ Password string }
	if !decode(w, r, &body) || !s.confirmPassword(w, r, user, body.Password) {
		return
	}
	secret := security.GenerateTOTPSecret()
	if secret == "" {
		writeError(w, 500, "internal_error", "Secret generation failed")
		return
	}
	sealed, err := security.SealTOTP(user.ID, secret)
	if err != nil {
		writeError(w, 500, "internal_error", "Secret encryption failed")
		return
	}
	_, err = s.Store.DB.Exec(`INSERT INTO user_totp(user_id,secret,enabled) VALUES (?,?,0)
		ON DUPLICATE KEY UPDATE secret=VALUES(secret),enabled=0,recovery_codes='[]'`, user.ID, sealed)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"secret": secret, "uri": security.TOTPURI("Otono", user.Username, secret), "algorithm": "SHA1", "digits": 6, "period": 30})
}

// twoFactorEnable: POST /api/2fa/enable {code}. A valid code proves the app has the secret.
// The answer shows the recovery codes once; only their SHA-256 hashes are stored.
func (s *Server) twoFactorEnable(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		writeError(w, 401, "unauthorized", "Sign in required")
		return
	}
	// The second factor of a sign-in is more than a token's scope: a panel session only.
	if sessionFrom(r) == nil {
		writeError(w, http.StatusForbidden, "session_required", "Sign in to the panel to change two-factor sign-in")
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if !decode(w, r, &body) {
		return
	}
	var secret string
	if err := s.Store.DB.QueryRow("SELECT secret FROM user_totp WHERE user_id=?", user.ID).Scan(&secret); err != nil {
		writeError(w, 400, "setup_required", "Run setup first")
		return
	}
	secret, err := security.OpenTOTP(user.ID, secret)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if !security.ValidateTOTP(secret, body.Code, time.Now()) {
		writeError(w, 400, "invalid_code", "Invalid authenticator code")
		return
	}
	codes := security.RecoveryCodes()
	hashed := make([]string, 0, len(codes))
	for _, code := range codes {
		sum := sha256.Sum256([]byte(strings.ToUpper(code)))
		hashed = append(hashed, hex.EncodeToString(sum[:]))
	}
	raw, _ := json.Marshal(hashed)
	if _, err := s.Store.DB.Exec("UPDATE user_totp SET enabled=1,recovery_codes=?,enabled_at=UTC_TIMESTAMP(3) WHERE user_id=?", raw, user.ID); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(user.ID, user.Username, "auth.2fa.enable", "user", security.Itoa(user.ID), nil)
	writeJSON(w, 200, map[string]any{"enabled": true, "recoveryCodes": codes})
}

// twoFactorDisable: POST /api/2fa/disable {password}. Needs the password again.
func (s *Server) twoFactorDisable(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		writeError(w, 401, "unauthorized", "Sign in required")
		return
	}
	// The second factor of a sign-in is more than a token's scope: a panel session only.
	if sessionFrom(r) == nil {
		writeError(w, http.StatusForbidden, "session_required", "Sign in to the panel to change two-factor sign-in")
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !s.confirmPassword(w, r, user, body.Password) { // counted: a stolen session cannot guess it
		return
	}
	_, _ = s.Store.DB.Exec("DELETE FROM user_totp WHERE user_id=?", user.ID)
	_ = s.Store.Audit(user.ID, user.Username, "auth.2fa.disable", "user", security.Itoa(user.ID), nil)
	writeJSON(w, 200, map[string]any{"enabled": false})
}
