package api

// Sign-in through an OpenID Connect provider (internal/oidc), off until an administrator sets it up.
// The external login replaces the password and nothing else: the same checks as login (server.go)
// follow, two-factor sign-in included. A panel user links the external login while signed in, with
// the password. An unknown external login is refused: it never makes a user, and an e-mail address
// never matches one.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/oidc"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

const (
	oidcPath       = "/api/auth/oidc/"
	oidcFlowTime   = 10 * time.Minute
	oidcCodeTime   = 5 * time.Minute
	oidcFlowCookie = "otono_oidc"
	oidcCodeCookie = "otono_oidc_code"
)

// oidcClient keeps the provider's document and keys between requests. Tests put their own here.
var oidcClient = oidc.New(nil)

// oidcConfig is the row of oidc_settings, the secret opened.
type oidcConfig struct {
	oidc.Config
	Enabled bool
	Label   string
}

func (s *Server) oidcConfig() (oidcConfig, error) {
	var c oidcConfig
	var sealed string
	err := s.Store.DB.QueryRow("SELECT enabled,issuer,client_id,client_secret,label FROM oidc_settings WHERE id=1").Scan(&c.Enabled, &c.Issuer, &c.ClientID, &sealed, &c.Label)
	if errors.Is(err, sql.ErrNoRows) {
		return oidcConfig{}, nil
	}
	if err != nil {
		return oidcConfig{}, err
	}
	// Sealed with the same key file as authenticator secrets; 0 is no user's id.
	if c.ClientSecret, err = security.OpenTOTP(0, sealed); err != nil {
		return oidcConfig{}, err
	}
	return c, nil
}

// oidcPublic is what the sign-in page may know.
func (s *Server) oidcPublic() map[string]any {
	var enabled bool
	var label string
	_ = s.Store.DB.QueryRow("SELECT enabled,label FROM oidc_settings WHERE id=1").Scan(&enabled, &label)
	if !enabled {
		return map[string]any{"enabled": false}
	}
	return map[string]any{"enabled": true, "label": label}
}

// oidcBase is the configured address of the panel port a request came in on. The Host header is
// never used: the provider would send the code wherever a visitor points it.
func (s *Server) oidcBase(r *http.Request) string {
	if s.onUserPort(r) {
		return s.userBase()
	}
	return strings.TrimRight(s.Cfg.PublicURL, "/")
}

func (s *Server) oidcRedirect(r *http.Request) string { return s.oidcBase(r) + oidcPath + "callback" }

// oidcAtBase: the browser uses the configured address, where the provider sends it back to. On
// another name of this server the cookies of the attempt would not arrive there.
func (s *Server) oidcAtBase(r *http.Request) bool {
	u, err := url.Parse(s.oidcBase(r))
	return err == nil && strings.EqualFold(u.Host, r.Host)
}

// oidcFlow travels in a sealed cookie from the start of an attempt to its callback.
type oidcFlow struct {
	State, Nonce, Verifier string
	LinkUser               int64  // a signed-in user links a login; 0: sign-in
	LinkSession            string // the session that asked
	Expires                int64
}

// oidcPending is a person the provider knows who still owes the authenticator code.
type oidcPending struct {
	ID       string // one use
	Identity int64
	Expires  int64
}

// oidcKey seals the cookies. It lives as long as the process: a restart ends open attempts.
var oidcKey = sync.OnceValue(func() cipher.AEAD {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	return gcm
})

// oidcUsed holds the states and pending sign-ins that were used, until they expire.
var oidcUsed sync.Map // string -> int64 (unix time)

// oidcOnce is true the first time it sees id.
func oidcOnce(id string, expires int64) bool {
	now := time.Now().Unix()
	oidcUsed.Range(func(k, v any) bool {
		if v.(int64) < now {
			oidcUsed.Delete(k)
		}
		return true
	})
	_, used := oidcUsed.LoadOrStore(id, expires)
	return !used
}

// oidcCookieName: cookies do not know ports, so each panel port has its own name.
func (s *Server) oidcCookieName(r *http.Request, name string) string {
	if s.onUserPort(r) {
		return name + "_user"
	}
	return name
}

func (s *Server) setOIDCCookie(w http.ResponseWriter, r *http.Request, name string, value any, life time.Duration, sameSite http.SameSite) {
	raw, _ := json.Marshal(value)
	gcm := oidcKey()
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	name = s.oidcCookieName(r, name)
	// The cookie's name is sealed in: one kind cannot be used as the other, nor on the other port.
	sealed := base64.RawURLEncoding.EncodeToString(gcm.Seal(nonce, nonce, raw, []byte(name)))
	http.SetCookie(w, &http.Cookie{Name: name, Value: sealed, Path: oidcPath, MaxAge: int(life.Seconds()), HttpOnly: true, Secure: s.Cfg.CookieSecure, SameSite: sameSite})
}

func (s *Server) readOIDCCookie(r *http.Request, name string, out any) bool {
	name = s.oidcCookieName(r, name)
	cookie, err := r.Cookie(name)
	if err != nil {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	gcm := oidcKey()
	if err != nil || len(raw) < gcm.NonceSize() {
		return false
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(name))
	return err == nil && json.Unmarshal(plain, out) == nil
}

func (s *Server) clearOIDCCookie(w http.ResponseWriter, r *http.Request, name string) {
	http.SetCookie(w, &http.Cookie{Name: s.oidcCookieName(r, name), Path: oidcPath, MaxAge: -1, HttpOnly: true, Secure: s.Cfg.CookieSecure})
}

// oidcBegin makes the attempt, sets its cookie and returns the provider's address. The cookie is
// SameSite=Lax: the provider's redirect back is a navigation from another site.
func (s *Server) oidcBegin(w http.ResponseWriter, r *http.Request, c oidcConfig, linkUser int64, linkSession string) (string, error) {
	flow := oidcFlow{State: security.RandomToken(32), Nonce: security.RandomToken(32), Verifier: security.RandomToken(48), LinkUser: linkUser, LinkSession: linkSession, Expires: time.Now().Add(oidcFlowTime).Unix()}
	address, err := oidcClient.AuthURL(r.Context(), c.Config, s.oidcRedirect(r), flow.State, flow.Nonce, flow.Verifier)
	if err != nil {
		return "", err
	}
	s.setOIDCCookie(w, r, oidcFlowCookie, flow, oidcFlowTime, http.SameSiteLaxMode)
	return address, nil
}

// oidcBack opens the panel with a result the page explains: web/account-access.js signInMessages.
func oidcBack(w http.ResponseWriter, r *http.Request, result string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer") // the address of a callback holds the code
	target := "/"
	if result != "" {
		target = "/#/signin/" + result
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// oidcStart: GET /api/auth/oidc/start. Public: it sends the browser to the provider.
func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	c, err := s.oidcConfig()
	if err != nil || !c.Enabled {
		oidcBack(w, r, "off")
		return
	}
	if !s.oidcAtBase(r) {
		if r.URL.Query().Get("moved") != "" { // never twice: a proxy may change the Host header
			oidcBack(w, r, "address")
			return
		}
		http.Redirect(w, r, s.oidcBase(r)+oidcPath+"start?moved=1", http.StatusSeeOther)
		return
	}
	address, err := s.oidcBegin(w, r, c, 0, "")
	if err != nil {
		log.Printf("external sign-in: %v", err)
		oidcBack(w, r, "provider")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, address, http.StatusSeeOther)
}

// oidcCallback: GET /api/auth/oidc/callback. Public: the provider sends the browser here.
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	var flow oidcFlow
	ok := s.readOIDCCookie(r, oidcFlowCookie, &flow)
	s.clearOIDCCookie(w, r, oidcFlowCookie)
	q := r.URL.Query()
	if !ok || time.Now().Unix() > flow.Expires || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(flow.State)) != 1 || !oidcOnce(flow.State, flow.Expires) {
		oidcBack(w, r, "expired")
		return
	}
	c, err := s.oidcConfig()
	if err != nil || !c.Enabled {
		oidcBack(w, r, "off")
		return
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		oidcBack(w, r, "cancelled")
		return
	}
	claims, err := oidcClient.Exchange(r.Context(), c.Config, s.oidcRedirect(r), q.Get("iss"), q.Get("code"), flow.Verifier, flow.Nonce)
	if err != nil {
		log.Printf("external sign-in: %v", err)
		_ = s.Store.Audit(0, "", "auth.external.refused", "user", "", map[string]any{"ip": clientIP(r), "reason": err.Error()})
		oidcBack(w, r, "provider")
		return
	}
	if flow.LinkUser != 0 {
		oidcBack(w, r, s.saveIdentity(r, flow, claims))
		return
	}
	var identity int64
	if err := s.Store.DB.QueryRow("SELECT id FROM user_identities WHERE issuer=? AND subject=?", claims.Issuer, claims.Subject).Scan(&identity); err != nil {
		_ = s.Store.Audit(0, "", "auth.external.refused", "user", "", map[string]any{"ip": clientIP(r), "reason": "not linked"})
		oidcBack(w, r, "unlinked")
		return
	}
	user, ok := s.identityUser(r, identity, c.Issuer)
	if !ok {
		oidcBack(w, r, "refused")
		return
	}
	// The external login stands for the password only. The panel's own second factor stays: the
	// panel cannot know whether the provider asked for one.
	if s.hasSecondFactor(user.ID) {
		s.setOIDCCookie(w, r, oidcCodeCookie, oidcPending{ID: security.RandomToken(16), Identity: identity, Expires: time.Now().Add(oidcCodeTime).Unix()}, oidcCodeTime, http.SameSiteStrictMode)
		oidcBack(w, r, "code")
		return
	}
	if _, ok := s.identitySession(w, r, user, identity); ok {
		oidcBack(w, r, "")
	}
}

// identityUser loads the user of a linked login and applies the checks of a password sign-in.
func (s *Server) identityUser(r *http.Request, identity int64, issuer string) (store.User, bool) {
	var user store.User
	var lastLogin sql.NullTime
	if err := s.Store.DB.QueryRow(`SELECT u.id,u.username,u.email,u.role,u.status,u.created_at,u.last_login_at FROM user_identities i JOIN users u ON u.id=i.user_id WHERE i.id=? AND i.issuer=?`, identity, issuer).Scan(
		&user.ID, &user.Username, &user.Email, &user.Role, &user.Status, &user.CreatedAt, &lastLogin); err != nil {
		return store.User{}, false
	}
	if lastLogin.Valid {
		user.LastLoginAt = &lastLogin.Time
	}
	ip, reason := clientIP(r), ""
	switch {
	case user.Status != "active":
		reason = "disabled"
	case user.Role == "admin" && s.onUserPort(r):
		reason = "admin on the account port"
	case (user.Role == "account" || user.Role == "subuser") && !s.resettable(user.ID, user.Role, user.Status):
		reason = "account not active"
	default:
		reason = s.loginBlocked(ip, user.Username)
	}
	if reason != "" {
		_ = s.Store.Audit(0, user.Username, "auth.blocked", "user", reason, map[string]any{"ip": ip, "external": true})
		return store.User{}, false
	}
	return user, true
}

func (s *Server) identitySession(w http.ResponseWriter, r *http.Request, user store.User, identity int64) (string, bool) {
	csrf, ok := s.startSession(w, r, user, "auth.login", map[string]any{"external": true})
	if ok {
		_, _ = s.Store.DB.Exec("UPDATE user_identities SET last_login_at=UTC_TIMESTAMP(3) WHERE id=?", identity)
	}
	return csrf, ok
}

// oidcFinish: POST /api/auth/oidc/finish {code}. The authenticator or recovery code after an external
// login. Public: the Strict cookie of the callback says who this is.
func (s *Server) oidcFinish(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if !decode(w, r, &body) {
		return
	}
	expired := func() {
		s.clearOIDCCookie(w, r, oidcCodeCookie)
		writeError(w, http.StatusUnauthorized, "sign_in_expired", "This sign-in has expired. Start again.")
	}
	var pending oidcPending
	c, err := s.oidcConfig()
	if !s.readOIDCCookie(r, oidcCodeCookie, &pending) || time.Now().Unix() > pending.Expires || err != nil || !c.Enabled {
		expired()
		return
	}
	if _, used := oidcUsed.Load(pending.ID); used {
		expired()
		return
	}
	user, ok := s.identityUser(r, pending.Identity, c.Issuer)
	if !ok {
		time.Sleep(250 * time.Millisecond)
		expired()
		return
	}
	if !s.secondFactor(w, user, body.Code, clientIP(r)) {
		return
	}
	if !oidcOnce(pending.ID, pending.Expires) {
		expired()
		return
	}
	s.clearOIDCCookie(w, r, oidcCodeCookie)
	csrf, ok := s.identitySession(w, r, user, pending.Identity)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.signedIn(user, csrf))
}

// listIdentities: GET /api/me/identities.
func (s *Server) listIdentities(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil || sessionFrom(r) == nil {
		writeError(w, 403, "forbidden", "Sign in to the panel")
		return
	}
	rows, err := s.Store.DB.Query("SELECT id,issuer,name,created_at,last_login_at FROM user_identities WHERE user_id=? ORDER BY id", user.ID)
	if err != nil {
		writeError(w, 500, "internal_error", "The linked logins could not be read")
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var issuer, name string
		var created time.Time
		var last sql.NullTime
		if rows.Scan(&id, &issuer, &name, &created, &last) == nil {
			items = append(items, map[string]any{"id": id, "issuer": issuer, "name": name, "createdAt": created, "lastLoginAt": timeOrNil(last)})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items, "provider": s.oidcPublic()})
}

// linkIdentity: POST /api/me/identities {password}. Answers the provider's address to open. The
// password is asked because a linked login opens the panel from then on.
func (s *Server) linkIdentity(w http.ResponseWriter, r *http.Request) {
	user, sess := currentUser(r), sessionFrom(r)
	if user == nil || sess == nil {
		writeError(w, 403, "forbidden", "Sign in to the panel")
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	c, err := s.oidcConfig()
	if err != nil || !c.Enabled {
		writeError(w, 409, "not_available", "External sign-in is off on this server")
		return
	}
	if !s.oidcAtBase(r) {
		writeError(w, 409, "wrong_address", "Open the panel at "+s.oidcBase(r)+" to link a login")
		return
	}
	// Wrong passwords count like failed sign-ins: a stolen session cannot try them all.
	ip := clientIP(r)
	if s.loginBlocked(ip, user.Username) != "" {
		writeError(w, 429, "rate_limited", "Too many wrong passwords; try again later")
		return
	}
	var hash string
	if err := s.Store.DB.QueryRow("SELECT password_hash FROM users WHERE id=?", user.ID).Scan(&hash); err != nil || !security.VerifyPassword(body.Password, hash) {
		s.recordFailure(ip, user.Username, "panel")
		writeError(w, 400, "invalid_password", "Password is incorrect")
		return
	}
	address, err := s.oidcBegin(w, r, c, user.ID, sess.TokenHash)
	if err != nil {
		log.Printf("external sign-in: %v", err)
		writeError(w, 502, "provider_error", "The sign-in provider does not answer. Try again later.")
		return
	}
	writeJSON(w, 200, map[string]any{"url": address})
}

// saveIdentity links the login of a callback to the user who started it. It returns the result
// code for the page.
func (s *Server) saveIdentity(r *http.Request, flow oidcFlow, claims oidc.Claims) string {
	// The user may have signed out, or been disabled, while at the provider.
	if !s.sessionLive(flow.LinkSession, flow.LinkUser, "1=1") {
		return "expired"
	}
	var username string
	if s.Store.DB.QueryRow("SELECT username FROM users WHERE id=?", flow.LinkUser).Scan(&username) != nil {
		return "expired"
	}
	name := strings.Map(func(c rune) rune {
		if c < 32 || c == 127 {
			return -1
		}
		return c
	}, claims.Name)
	if runes := []rune(name); len(runes) > 255 {
		name = string(runes[:255])
	}
	if _, err := s.Store.DB.Exec("INSERT INTO user_identities(user_id,issuer,subject,name) VALUES (?,?,?,?)", flow.LinkUser, claims.Issuer, claims.Subject, name); err != nil {
		if isUnique(err) {
			return "taken"
		}
		log.Printf("external sign-in: %v", err)
		return "provider"
	}
	_ = s.Store.Audit(flow.LinkUser, username, "auth.external.link", "user", security.Itoa(flow.LinkUser), map[string]any{"issuer": claims.Issuer, "name": name, "ip": clientIP(r)})
	notify.User(s.Store.DB, "external_login", flow.LinkUser, "An external login was linked to your panel user", "The login "+name+" at "+claims.Issuer+" can now sign in as panel user "+username+". It was linked from "+clientIP(r)+". If this was not you, remove it under External login and change your password.")
	return "linked"
}

// unlinkIdentity: DELETE /api/me/identities/{id}. The password keeps working, so nobody is locked out.
func (s *Server) unlinkIdentity(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	id, ok := parseID(r)
	if user == nil || sessionFrom(r) == nil || !ok {
		writeError(w, 404, "not_found", "Not found")
		return
	}
	res, err := s.Store.DB.Exec("DELETE FROM user_identities WHERE id=? AND user_id=?", id, user.ID)
	if err != nil {
		writeError(w, 500, "internal_error", "The login could not be removed")
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		writeError(w, 404, "not_found", "Not found")
		return
	}
	_ = s.Store.Audit(user.ID, user.Username, "auth.external.unlink", "user", security.Itoa(user.ID), map[string]any{"ip": clientIP(r)})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// dropIdentities removes a user's linked logins: somebody else set the password, or it was reset
// because the login may be in wrong hands. A link made meanwhile must not stay open.
func (s *Server) dropIdentities(userID int64) {
	_, _ = s.Store.DB.Exec("DELETE FROM user_identities WHERE user_id=?", userID)
}

var oidcLabelRE = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._&()-]{0,39}$`)

// oidcSettings: GET /api/settings/oidc. Never the client secret, only whether there is one.
func (s *Server) oidcSettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var enabled bool
	var issuer, clientID, sealed, label string
	if err := s.Store.DB.QueryRow("SELECT enabled,issuer,client_id,client_secret,label FROM oidc_settings WHERE id=1").Scan(&enabled, &issuer, &clientID, &sealed, &label); err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeError(w, 500, "internal_error", "The settings could not be read")
		return
	}
	redirects := []string{strings.TrimRight(s.Cfg.PublicURL, "/") + oidcPath + "callback"}
	if s.Cfg.UserAddr != "" {
		redirects = append(redirects, s.userBase()+oidcPath+"callback")
	}
	var links int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM user_identities WHERE issuer=?", issuer).Scan(&links)
	writeJSON(w, 200, map[string]any{"enabled": enabled, "issuer": issuer, "clientId": clientID, "hasSecret": sealed != "", "label": label,
		"redirectUris": redirects, "addressOk": s.publicHostOK(), "links": links})
}

// publicHostOK: the panel has an address a provider can send a browser back to.
func (s *Server) publicHostOK() bool {
	u, err := url.Parse(s.Cfg.PublicURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || strings.EqualFold(u.Hostname(), "localhost") {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return ip == nil || !ip.IsLoopback() && !ip.IsUnspecified()
}

// saveOIDCSettings: PUT /api/settings/oidc {enabled, issuer, clientId, clientSecret, label}. A panel
// session only: an API token must not open another way to sign in. An empty clientSecret keeps the
// stored one, for the same issuer. Turning it on asks the provider first.
func (s *Server) saveOIDCSettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if sessionFrom(r) == nil {
		writeError(w, 403, "forbidden", "Sign in to the panel to change this")
		return
	}
	var body struct {
		Enabled      bool   `json:"enabled"`
		Issuer       string `json:"issuer"`
		ClientID     string `json:"clientId"`
		ClientSecret string `json:"clientSecret"`
		Label        string `json:"label"`
	}
	if !decode(w, r, &body) {
		return
	}
	body.Issuer, body.ClientID, body.ClientSecret, body.Label = strings.TrimSpace(body.Issuer), strings.TrimSpace(body.ClientID), strings.TrimSpace(body.ClientSecret), strings.TrimSpace(body.Label)
	if body.Issuer != "" && !oidc.ValidIssuer(body.Issuer) {
		writeError(w, 400, "validation_failed", "Issuer must be an https address, as the provider shows it")
		return
	}
	if len(body.ClientID) > 255 || len(body.ClientSecret) > 1000 || strings.ContainsFunc(body.ClientID+body.ClientSecret, func(c rune) bool { return c < 33 || c > 126 }) {
		writeError(w, 400, "validation_failed", "Client ID or secret has characters that are not allowed, or is too long")
		return
	}
	if body.Label != "" && !oidcLabelRE.MatchString(body.Label) {
		writeError(w, 400, "validation_failed", "Button name: up to 40 letters, digits, spaces, dots or dashes")
		return
	}
	var oldIssuer, sealed string
	if err := s.Store.DB.QueryRow("SELECT issuer,client_secret FROM oidc_settings WHERE id=1").Scan(&oldIssuer, &sealed); err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeError(w, 500, "internal_error", "The settings could not be read")
		return
	}
	if body.ClientSecret != "" {
		var err error
		if sealed, err = security.SealTOTP(0, body.ClientSecret); err != nil {
			writeError(w, 500, "internal_error", "The client secret could not be encrypted")
			return
		}
	} else if body.Issuer != oldIssuer {
		// A stored secret is never sent to another provider.
		sealed = ""
	}
	if body.Enabled {
		if body.Issuer == "" || body.ClientID == "" || sealed == "" {
			writeError(w, 400, "validation_failed", "Issuer, client ID and client secret are needed")
			return
		}
		if !s.publicHostOK() {
			writeError(w, 409, "no_public_address", "Set the panel's own https address first (OTONO_PUBLIC_URL): the provider sends people back to it")
			return
		}
		if err := oidcClient.Check(r.Context(), body.Issuer); err != nil {
			writeError(w, 502, "provider_error", "The provider could not be used: "+err.Error())
			return
		}
	}
	if _, err := s.Store.DB.Exec(`INSERT INTO oidc_settings(id,enabled,issuer,client_id,client_secret,label) VALUES (1,?,?,?,?,?)
		ON DUPLICATE KEY UPDATE enabled=VALUES(enabled),issuer=VALUES(issuer),client_id=VALUES(client_id),client_secret=VALUES(client_secret),label=VALUES(label)`,
		body.Enabled, body.Issuer, body.ClientID, sealed, body.Label); err != nil {
		writeError(w, 500, "internal_error", "The settings could not be saved")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "settings.external_sign_in", "settings", "oidc",
		map[string]any{"enabled": body.Enabled, "issuer": body.Issuer, "clientId": body.ClientID, "newSecret": body.ClientSecret != "", "ip": clientIP(r)})
	writeJSON(w, 200, map[string]any{"ok": true})
}
