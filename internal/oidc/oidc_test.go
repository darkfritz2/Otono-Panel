package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/url"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/oidc/oidctest"
)

// signIn plays one whole sign-in against the provider.
func signIn(c *Client, p *oidctest.Provider, cfg Config, iss string, change func(code, verifier, nonce *string)) (Claims, error) {
	const redirect = "https://panel.test:2087/api/auth/oidc/callback"
	verifier, nonce := rand.Text()+rand.Text(), rand.Text()
	address, err := c.AuthURL(context.Background(), cfg, redirect, "state", nonce, verifier)
	if err != nil {
		return Claims{}, err
	}
	back, _ := url.Parse(p.Approve(address))
	code := back.Query().Get("code")
	if change != nil {
		change(&code, &verifier, &nonce)
	}
	return c.Exchange(context.Background(), cfg, redirect, iss, code, verifier, nonce)
}

func TestSignIn(t *testing.T) {
	p := oidctest.New("s3cret:/+ &")
	defer p.Close()
	cfg := Config{Issuer: p.URL, ClientID: "panel", ClientSecret: "s3cret:/+ &"}
	c := New(p.Client().Transport)
	for _, alg := range []string{"RS256", "ES256"} {
		p.Set(func(p *oidctest.Provider) { p.Alg, p.Kid = alg, map[string]string{"RS256": "rsa", "ES256": "ec"}[alg] })
		claims, err := signIn(c, p, cfg, p.URL, nil)
		if err != nil || claims.Subject != "subject-1" || claims.Issuer != p.URL || claims.Name != "person@example.com" {
			t.Fatalf("%s: %+v %v", alg, claims, err)
		}
	}
	if p.KeyReads != 1 {
		t.Errorf("the keys were read %d times", p.KeyReads)
	}
	p.Set(func(p *oidctest.Provider) { p.Methods = []string{"client_secret_post"} })
	if _, err := signIn(New(p.Client().Transport), p, cfg, "", nil); err != nil || p.LastAuth != "post" {
		t.Errorf("client_secret_post: %v (%s)", err, p.LastAuth)
	}
}

func TestRefusedTokens(t *testing.T) {
	claim := func(key string, value any) func(*oidctest.Provider) {
		return func(p *oidctest.Provider) {
			p.Tamper = func(claims map[string]any) {
				if value == nil {
					delete(claims, key)
				} else {
					claims[key] = value
				}
			}
		}
	}
	now := time.Now().Unix()
	for name, c := range map[string]struct {
		change func(*oidctest.Provider)
		want   string
	}{
		"no signature":             {func(p *oidctest.Provider) { p.Alg = "none" }, "RS256 or ES256"},
		"public key as secret":     {func(p *oidctest.Provider) { p.Alg = "HS256" }, "RS256 or ES256"},
		"broken signature":         {func(p *oidctest.Provider) { p.Break = true }, "signature"},
		"unknown key":              {func(p *oidctest.Provider) { p.Kid = "other" }, "unknown key"},
		"encryption key":           {func(p *oidctest.Provider) { p.Kid = "enc" }, "unknown key"},
		"key of the other kind":    {func(p *oidctest.Provider) { p.Alg = "ES256" }, "unknown key"},
		"another issuer":           {claim("iss", "https://evil.example"), "another issuer"},
		"another application":      {claim("aud", "shop"), "another application"},
		"two audiences, no azp":    {claim("aud", []string{"panel", "shop"}), "another application"},
		"meant for another client": {claim("azp", "shop"), "another application"},
		"expired":                  {claim("exp", now-3600), "expired"},
		"no expiry":                {claim("exp", nil), "expired"},
		"issued in the future":     {claim("iat", now+3600), "not valid yet"},
		"not before later":         {claim("nbf", now+3600), "not valid yet"},
		"nonce of another sign-in": {claim("nonce", "x"), "another sign-in"},
		"no nonce":                 {claim("nonce", nil), "another sign-in"},
		"no subject":               {claim("sub", nil), "names nobody"},
		"long subject":             {claim("sub", strings.Repeat("x", 256)), "names nobody"},
	} {
		t.Run(name, func(t *testing.T) {
			p := oidctest.New("s")
			defer p.Close()
			p.Set(c.change)
			claims, err := signIn(New(p.Client().Transport), p, Config{Issuer: p.URL, ClientID: "panel", ClientSecret: "s"}, "", nil)
			if err == nil || !strings.Contains(err.Error(), c.want) || claims != (Claims{}) {
				t.Fatalf("got %+v, %v", claims, err)
			}
		})
	}
}

func TestRefusedAttempts(t *testing.T) {
	p := oidctest.New("s")
	defer p.Close()
	cfg := Config{Issuer: p.URL, ClientID: "panel", ClientSecret: "s"}
	c := New(p.Client().Transport)
	if _, err := signIn(c, p, cfg, "", func(_, verifier, _ *string) { *verifier = rand.Text() }); err == nil {
		t.Error("a wrong PKCE verifier is accepted")
	}
	if _, err := signIn(c, p, cfg, "", func(code, _, _ *string) { *code = "x" }); err == nil {
		t.Error("an unknown code is accepted")
	}
	if _, err := signIn(c, p, cfg, "", func(_, _, nonce *string) { *nonce = "" }); err == nil {
		t.Error("an empty nonce is accepted")
	}
	if _, err := signIn(c, p, cfg, "https://evil.example", nil); err == nil || !strings.Contains(err.Error(), "another issuer") {
		t.Error("the iss parameter of another provider is accepted:", err)
	}
	if _, err := signIn(c, p, Config{Issuer: p.URL, ClientID: "panel", ClientSecret: "wrong"}, "", nil); err == nil || strings.Contains(err.Error(), "wrong") {
		t.Error("a wrong client secret:", err)
	}
}

func TestProviderTrouble(t *testing.T) {
	p := oidctest.New("s")
	defer p.Close()
	cfg := Config{Issuer: p.URL, ClientID: "panel", ClientSecret: "s"}
	clock := time.Now()
	c := New(p.Client().Transport)
	c.Now = func() time.Time { return clock }
	p.Set(func(p *oidctest.Provider) { p.Issuer = "https://evil.example" })
	if err := c.Check(context.Background(), p.URL); err == nil || !strings.Contains(err.Error(), "calls itself") {
		t.Fatal("a provider with another issuer name is accepted:", err)
	}
	p.Set(func(p *oidctest.Provider) { p.Issuer = p.URL })
	if _, err := signIn(c, p, cfg, "", nil); err == nil {
		t.Error("the failure is not remembered: every visitor would ask the provider again")
	}
	clock = clock.Add(time.Minute)
	if _, err := signIn(c, p, cfg, "", nil); err != nil {
		t.Fatal("the provider is not asked again:", err)
	}
	// New keys at the provider: found, but at most one look a minute.
	fresh, _ := rsa.GenerateKey(rand.Reader, 2048)
	clock = clock.Add(2 * time.Minute)
	reads := p.KeyReads
	p.Set(func(p *oidctest.Provider) { p.Kid = "gone" })
	for range 3 {
		if _, err := signIn(c, p, cfg, "", nil); err == nil {
			t.Error("an unknown key id is accepted")
		}
	}
	if p.KeyReads != reads+1 {
		t.Errorf("unknown key ids made %d key requests, not 1", p.KeyReads-reads)
	}
	p.Set(func(p *oidctest.Provider) {
		p.Kid, p.RSA = "rsa", fresh
		p.Tamper = func(claims map[string]any) { claims["exp"] = time.Now().Add(3 * time.Hour).Unix() }
	})
	clock = clock.Add(2 * time.Hour)
	if _, err := signIn(c, p, cfg, "", nil); err != nil {
		t.Error("changed keys are not read again after an hour:", err)
	}
	// A visitor who goes away does not turn the provider off for the others.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New(p.Client().Transport).AuthURL(ctx, cfg, "https://panel.test/cb", "s", "n", "v"); err != nil {
		t.Error("a closed connection counts as a provider failure:", err)
	}
	for _, bad := range []string{"", "http://idp.example", "https://", "https://idp.example?x=1", "https://idp.example#x", "https://user@idp.example", "idp.example", "https://idp.example/a b", "javascript:alert(1)"} {
		if ValidIssuer(bad) {
			t.Errorf("issuer %q is accepted", bad)
		}
	}
	if !ValidIssuer("https://idp.example/realms/x") || !ValidIssuer("https://tenant.auth.example/") {
		t.Error("a good issuer is refused")
	}
}
