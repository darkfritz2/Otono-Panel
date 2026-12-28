package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/oidc"
	"otonopanel/v3/internal/oidc/oidctest"
	"otonopanel/v3/internal/security"
)

// external plays the browser through the provider and back; it returns where the panel sends it.
func (p *person) external(provider *oidctest.Provider, start string) string {
	if start == "" {
		start = p.begin()
	}
	return p.back(provider.Approve(start))
}

func (p *person) begin() string {
	return p.send("GET", "/api/auth/oidc/start", nil).Header().Get("Location")
}

func (p *person) back(address string) string {
	u, _ := url.Parse(address)
	return p.send("GET", u.RequestURI(), nil).Header().Get("Location")
}

// TestLiveExternalSignIn needs a scratch database, see access_live_test.go.
func TestLiveExternalSignIn(t *testing.T) {
	l := newLive(t)
	l.account("zzone")
	l.account("zztwo")
	provider := oidctest.New("client-secret-1")
	defer provider.Close()
	before := oidcClient
	oidcClient = oidc.New(provider.Client().Transport)
	defer func() { oidcClient = before }()
	provider.Set(func(p *oidctest.Provider) { p.Email = "zzone@outside.example" }) // the owner's address

	visitor := l.browser()
	if at := visitor.begin(); at != "/#/signin/off" {
		t.Errorf("off by default: %q", at)
	}
	admin := l.browser()
	admin.userPort = false
	if admin.login("admin", testPassword) != 200 {
		t.Fatal("administrator sign-in")
	}
	settings := map[string]any{"enabled": true, "issuer": provider.URL, "clientId": "panel", "clientSecret": "client-secret-1", "label": "Company login"}
	l.signedIn("zzone", testPassword).want(403, "PUT", "/api/settings/oidc", settings)
	admin.want(200, "PUT", "/api/settings/oidc", settings)
	saved := admin.want(200, "GET", "/api/settings/oidc", nil)
	if strings.Contains(toText(saved), "client-secret-1") || saved["hasSecret"] != true {
		t.Errorf("settings: %v", saved)
	}
	settings["clientSecret"] = ""
	admin.want(200, "PUT", "/api/settings/oidc", settings) // keeps the secret
	settings["issuer"] = "https://127.0.0.1:1"
	admin.want(400, "PUT", "/api/settings/oidc", settings) // a new provider never gets the old secret
	if public := visitor.want(200, "GET", "/api/branding", nil); toText(public["oidc"]) != `{"enabled":true,"label":"Company login"}` {
		t.Errorf("branding: %v", public["oidc"])
	}
	// The public answer: the name, a public setting and its default, and 304 for a browser that has it.
	admin.want(200, "PATCH", "/api/branding", map[string]any{"name": "Zz Panel"})
	if _, err := l.s.Store.SetTweak("ui.design", "aurora"); err != nil {
		t.Fatal(err)
	}
	first := visitor.send("GET", "/api/branding", nil)
	public := map[string]any{}
	_ = json.Unmarshal(first.Body.Bytes(), &public)
	tweaks, _ := public["tweaks"].(map[string]any)
	if public["name"] != "Zz Panel" || tweaks["ui.design"] != "aurora" || len(tweaks) != len(l.s.Store.PublicTweaks()) || len(tweaks) < 2 {
		t.Errorf("branding: %v", public)
	}
	repeat := httptest.NewRequest("GET", "/api/branding", nil)
	repeat.Header.Set("If-None-Match", first.Header().Get("ETag"))
	unchanged := httptest.NewRecorder()
	l.s.branding(unchanged, repeat)
	if first.Header().Get("ETag") == "" || unchanged.Code != 304 || unchanged.Body.Len() != 0 {
		t.Errorf("branding asked again: %d, tag %q", unchanged.Code, first.Header().Get("ETag"))
	}

	// Nobody linked it: refused, also with the owner's e-mail address, and no user appears.
	users := l.count("SELECT COUNT(*) FROM users")
	if at := visitor.external(provider, ""); at != "/#/signin/unlinked" {
		t.Errorf("not linked: %q", at)
	}
	if l.count("SELECT COUNT(*) FROM users") != users {
		t.Error("an external login made a user")
	}

	// Linking needs the password.
	owner := l.signedIn("zzone", testPassword)
	owner.want(400, "POST", "/api/me/identities", map[string]any{"password": "wrong"})
	start := func(p *person) string {
		t.Helper()
		return p.want(200, "POST", "/api/me/identities", map[string]any{"password": testPassword})["url"].(string)
	}
	if at := owner.external(provider, start(owner)); at != "/#/signin/linked" {
		t.Fatalf("link: %q", at)
	}
	if items := owner.want(200, "GET", "/api/me/identities", nil)["items"].([]any); len(items) != 1 {
		t.Fatal("the link is not listed")
	}
	// The same external login on a second user.
	second := l.signedIn("zztwo", testPassword)
	if at := second.external(provider, start(second)); at != "/#/signin/taken" {
		t.Errorf("a login linked twice: %q", at)
	}

	// Sign-in, and the session is the linked user's.
	browser := l.browser()
	if at := browser.external(provider, ""); at != "/" {
		t.Fatalf("sign-in: %q", at)
	}
	me := browser.want(200, "GET", "/api/me", nil)
	if me["user"].(map[string]any)["username"] != "zzone" {
		t.Errorf("signed in as %v", me)
	}

	// A callback works once, only in the browser that started it, and only with its state.
	again := l.browser()
	address := provider.Approve(again.begin())
	kept := *again.cookies[oidcFlowCookie+"_user"]
	if kept.SameSite != http.SameSiteLaxMode || !kept.HttpOnly || !kept.Secure {
		t.Errorf("flow cookie: %+v", kept)
	}
	if at := l.browser().back(address); at != "/#/signin/expired" {
		t.Errorf("another browser: %q", at)
	}
	if at := again.back(address); at != "/" {
		t.Errorf("the first use: %q", at)
	}
	again.cookies[kept.Name] = &kept
	if at := again.back(address); at != "/#/signin/expired" {
		t.Errorf("the second use: %q", at)
	}
	forged := l.browser()
	if at := forged.back(provider.Approve(forged.begin()) + "x"); at != "/#/signin/expired" {
		t.Errorf("another state: %q", at)
	}
	// The account port's cookie does not count on the administrator port.
	moved := l.browser()
	address = provider.Approve(moved.begin())
	flow := moved.cookies[oidcFlowCookie+"_user"]
	moved.userPort = false
	moved.cookies[oidcFlowCookie] = &http.Cookie{Name: oidcFlowCookie, Value: flow.Value, Path: flow.Path}
	if at := moved.back(address); at != "/#/signin/expired" {
		t.Errorf("the cookie of the other port: %q", at)
	}
	if at := l.browser().back("/api/auth/oidc/callback?code=x&state="); at != "/#/signin/expired" {
		t.Errorf("no attempt: %q", at)
	}

	// A bad token, and another person at the provider.
	provider.Set(func(p *oidctest.Provider) { p.Break = true })
	if at := l.browser().external(provider, ""); at != "/#/signin/provider" {
		t.Errorf("a broken signature: %q", at)
	}
	provider.Set(func(p *oidctest.Provider) { p.Break, p.Subject = false, "Subject-1" })
	if at := l.browser().external(provider, ""); at != "/#/signin/unlinked" {
		t.Errorf("a subject in other letters: %q", at)
	}
	provider.Set(func(p *oidctest.Provider) { p.Subject = "subject-1" })

	// The panel's second factor is still asked, and the sign-in works once.
	secret := security.GenerateTOTPSecret()
	sealed, _ := security.SealTOTP(int64(me["user"].(map[string]any)["id"].(float64)), secret)
	l.exec("INSERT INTO user_totp(user_id,secret,enabled,recovery_codes) SELECT id,?,1,'[]' FROM users WHERE username='zzone'", sealed)
	browser = l.browser()
	if at := browser.external(provider, ""); at != "/#/signin/code" {
		t.Fatalf("two-factor: %q", at)
	}
	browser.want(401, "GET", "/api/me", nil)
	pending := *browser.cookies[oidcCodeCookie+"_user"]
	if pending.SameSite != http.SameSiteStrictMode || !pending.HttpOnly {
		t.Errorf("code cookie: %+v", pending)
	}
	if _, out := browser.call("POST", "/api/auth/oidc/finish", map[string]any{"code": ""}); errorCode(out) != "two_factor_required" {
		t.Errorf("no code: %v", out)
	}
	if _, out := browser.call("POST", "/api/auth/oidc/finish", map[string]any{"code": "000000"}); errorCode(out) != "invalid_code" {
		t.Errorf("a wrong code: %v", out)
	}
	browser.csrf, _ = browser.want(200, "POST", "/api/auth/oidc/finish", map[string]any{"code": security.TOTPCode(secret, time.Now())})["csrf"].(string)
	browser.want(200, "GET", "/api/me", nil)
	reuse := l.browser()
	reuse.cookies[pending.Name] = &pending
	if _, out := reuse.call("POST", "/api/auth/oidc/finish", map[string]any{"code": security.TOTPCode(secret, time.Now().Add(30*time.Second))}); errorCode(out) != "sign_in_expired" {
		t.Errorf("the same sign-in twice: %v", out)
	}
	if _, out := l.browser().call("POST", "/api/auth/oidc/finish", map[string]any{"code": "000000"}); errorCode(out) != "sign_in_expired" {
		t.Errorf("a code without a sign-in: %v", out)
	}
	l.exec("DELETE FROM user_totp")

	// The checks of a password sign-in hold too.
	for what, change := range map[string][2]string{
		"suspended account": {"UPDATE accounts SET status='suspended' WHERE username='zzone'", "UPDATE accounts SET status='active' WHERE username='zzone'"},
		"disabled user":     {"UPDATE users SET status='disabled' WHERE username='zzone'", "UPDATE users SET status='active' WHERE username='zzone'"},
		"admin, user port":  {"UPDATE users SET role='admin' WHERE username='zzone'", "UPDATE users SET role='account' WHERE username='zzone'"},
	} {
		l.exec(change[0])
		if at := l.browser().external(provider, ""); at != "/#/signin/refused" {
			t.Errorf("%s: %q", what, at)
		}
		l.exec(change[1])
	}

	// Signed out while at the provider: nothing is linked.
	second = l.signedIn("zztwo", testPassword)
	address = start(second)
	provider.Set(func(p *oidctest.Provider) { p.Subject = "subject-2" })
	second.want(200, "POST", "/api/auth/logout", nil)
	if at := second.external(provider, address); at != "/#/signin/expired" {
		t.Errorf("linked after signing out: %q", at)
	}
	if l.count("SELECT COUNT(*) FROM user_identities") != 1 {
		t.Error("a login was linked after signing out")
	}
	provider.Set(func(p *oidctest.Provider) { p.Subject = "subject-1" })

	// Another user cannot remove the link; its owner can, and it stops working.
	owner = l.signedIn("zzone", testPassword)
	link := security.Itoa(int64(l.count("SELECT id FROM user_identities")))
	l.signedIn("zztwo", testPassword).want(404, "DELETE", "/api/me/identities/"+link, nil)
	owner.want(200, "DELETE", "/api/me/identities/"+link, nil)
	if at := l.browser().external(provider, ""); at != "/#/signin/unlinked" {
		t.Errorf("after removing the link: %q", at)
	}

	// Another name of the server: sent to the configured address, never back to the given name.
	r := httptest.NewRequest("GET", "/api/auth/oidc/start", nil)
	r.Host = "evil.example"
	w := httptest.NewRecorder()
	l.handler.ServeHTTP(w, r)
	if at := w.Header().Get("Location"); at != "https://panel.test:2087/api/auth/oidc/start?moved=1" {
		t.Errorf("another host name: %q", at)
	}
}
