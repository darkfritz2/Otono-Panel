// Package oidctest is a small OpenID Connect provider for tests.
package oidctest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"time"
)

// Provider answers discovery, keys and token requests. Change its fields between requests to play
// a broken or hostile provider.
type Provider struct {
	*httptest.Server
	mu      sync.Mutex
	RSA     *rsa.PrivateKey
	EC      *ecdsa.PrivateKey
	Subject string
	Email   string
	// Tamper changes the claims before signing; Alg is RS256, ES256, HS256 or none; Kid is the key id
	// in the token; HideKeys serves an empty key list; Issuer is what discovery says.
	Tamper   func(claims map[string]any)
	Alg, Kid string
	HideKeys bool
	Issuer   string
	Methods  []string
	Break    bool // break the signature

	codes    map[string]url.Values // code -> the authorization request
	KeyReads int
	LastAuth string // how the client proved itself: basic or post
}

// New starts a provider for the client "panel" with the given secret.
func New(secret string) *Provider {
	p := &Provider{Subject: "subject-1", Email: "person@example.com", Alg: "RS256", Kid: "rsa", codes: map[string]url.Values{}}
	p.RSA, _ = rsa.GenerateKey(rand.Reader, 2048)
	p.EC, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		answer(w, map[string]any{"issuer": p.Issuer, "authorization_endpoint": p.URL + "/auth?tenant=1", "token_endpoint": p.URL + "/token", "jwks_uri": p.URL + "/keys", "token_endpoint_auth_methods_supported": p.Methods})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.KeyReads++
		keys := []map[string]string{}
		if !p.HideKeys {
			point, _ := p.EC.PublicKey.Bytes()
			keys = append(keys,
				map[string]string{"kty": "RSA", "kid": "rsa", "use": "sig", "alg": "RS256", "n": b64(p.RSA.N.Bytes()), "e": b64(big.NewInt(int64(p.RSA.E)).Bytes())},
				map[string]string{"kty": "EC", "kid": "ec", "crv": "P-256", "x": b64(point[1:33]), "y": b64(point[33:])},
				map[string]string{"kty": "RSA", "kid": "enc", "use": "enc", "n": b64(p.RSA.N.Bytes()), "e": "AQAB"})
		}
		answer(w, map[string]any{"keys": keys})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		id, given, basic := r.BasicAuth()
		id, _ = url.QueryUnescape(id) // RFC 6749 2.3.1: both are form-encoded first
		given, _ = url.QueryUnescape(given)
		p.LastAuth = "basic"
		if !basic {
			id, given, p.LastAuth = r.PostFormValue("client_id"), r.PostFormValue("client_secret"), "post"
		}
		asked, known := p.codes[r.PostFormValue("code")]
		delete(p.codes, r.PostFormValue("code")) // a code works once
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if id != "panel" || given != secret || !known || asked.Get("redirect_uri") != r.PostFormValue("redirect_uri") || asked.Get("code_challenge") != b64(sum[:]) {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		answer(w, map[string]any{"access_token": "x", "token_type": "Bearer", "id_token": p.token(asked.Get("nonce"))})
	})
	p.Server = httptest.NewTLSServer(mux)
	p.Issuer = p.URL
	return p
}

// Set changes the provider safely while requests run.
func (p *Provider) Set(change func(p *Provider)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change(p)
}

// Approve plays the person at the provider: it takes the address the panel sent the browser to and
// returns the address the browser comes back to.
func (p *Provider) Approve(address string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != "panel" || q.Get("code_challenge_method") != "S256" || q.Get("tenant") != "1" {
		return ""
	}
	code := rand.Text()
	p.codes[code] = q
	back, _ := url.Parse(q.Get("redirect_uri"))
	back.RawQuery = url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
	return back.String()
}

func (p *Provider) token(nonce string) string {
	now := time.Now().Unix()
	claims := map[string]any{"iss": p.URL, "sub": p.Subject, "aud": "panel", "exp": now + 300, "iat": now, "nonce": nonce, "email": p.Email}
	if p.Tamper != nil {
		p.Tamper(claims)
	}
	header, _ := json.Marshal(map[string]string{"alg": p.Alg, "kid": p.Kid, "typ": "JWT"})
	body, _ := json.Marshal(claims)
	signed := b64(header) + "." + b64(body)
	sum := sha256.Sum256([]byte(signed))
	var signature []byte
	switch p.Alg {
	case "RS256":
		signature, _ = rsa.SignPKCS1v15(rand.Reader, p.RSA, crypto.SHA256, sum[:])
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, p.EC, sum[:])
		signature = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "HS256": // signed with the public key, which everybody knows
		mac := hmac.New(sha256.New, p.RSA.N.Bytes())
		mac.Write([]byte(signed))
		signature = mac.Sum(nil)
	}
	if p.Break {
		signature[0] ^= 1
	}
	return signed + "." + b64(signature)
}

func answer(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func b64(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }
