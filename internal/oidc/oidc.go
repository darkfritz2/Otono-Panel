// Package oidc signs a person in through an OpenID Connect provider: authorization code with PKCE,
// and a full check of the ID token (signature, issuer, audience, expiry, nonce). It only answers
// "which subject of which issuer is this"; who may use the panel is decided in internal/api.
package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxAnswer  = 1 << 20
	keepFor    = time.Hour        // discovery document and keys
	retryAfter = 30 * time.Second // after a provider that did not answer
	keyRefetch = time.Minute      // at most one fetch a minute for an unknown key id
	clockSkew  = time.Minute
)

// Config is the registration of the panel at the provider.
type Config struct{ Issuer, ClientID, ClientSecret string }

// Claims is what the panel uses of a checked ID token. Name is for display only: it is not
// verified and must never decide who somebody is.
type Claims struct{ Issuer, Subject, Name string }

type metadata struct {
	Issuer      string   `json:"issuer"`
	AuthURL     string   `json:"authorization_endpoint"`
	TokenURL    string   `json:"token_endpoint"`
	KeysURL     string   `json:"jwks_uri"`
	AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	IssParam    bool     `json:"authorization_response_iss_parameter_supported"`
}

type jwk struct{ Kty, Kid, Use, Alg, Crv, N, E, X, Y string }

// Client keeps the discovery document and the keys of one issuer.
type Client struct {
	HTTP *http.Client
	Now  func() time.Time

	mu     sync.Mutex
	issuer string
	meta   metadata
	metaAt time.Time
	keys   []jwk
	keysAt time.Time
	failed error
	failAt time.Time
}

// New returns a client. transport nil: the default one.
func New(transport http.RoundTripper) *Client {
	return &Client{Now: time.Now, HTTP: &http.Client{Timeout: 10 * time.Second, Transport: transport,
		// A redirect could carry the client secret or the code to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// ValidIssuer: an https address without query or fragment, as the provider writes it.
func ValidIssuer(issuer string) bool {
	u, err := url.Parse(issuer)
	return err == nil && len(issuer) <= 255 && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && !u.ForceQuery && !strings.ContainsAny(issuer, " \t\r\n#")
}

// Check reads the provider's discovery document and keys now, for the settings page.
func (c *Client) Check(ctx context.Context, issuer string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.issuer, c.failed = "", nil
	_, err := c.discover(ctx, issuer)
	if err == nil {
		err = c.fetchKeys(ctx)
	}
	return err
}

// AuthURL is where the browser goes to sign in. verifier is the PKCE secret of this attempt.
func (c *Client) AuthURL(ctx context.Context, cfg Config, redirect, state, nonce, verifier string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	meta, err := c.discover(ctx, cfg.Issuer)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(meta.AuthURL)
	if err != nil {
		return "", err
	}
	challenge := sha256.Sum256([]byte(verifier))
	q := u.Query()
	for key, value := range map[string]string{"response_type": "code", "scope": "openid profile email", "client_id": cfg.ClientID, "redirect_uri": redirect,
		"state": state, "nonce": nonce, "code_challenge": base64.RawURLEncoding.EncodeToString(challenge[:]), "code_challenge_method": "S256"} {
		q.Set(key, value)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// Exchange turns the code of a callback into checked claims. iss is the "iss" parameter of the
// callback (RFC 9207), empty when there was none.
func (c *Client) Exchange(ctx context.Context, cfg Config, redirect, iss, code, verifier, nonce string) (Claims, error) {
	c.mu.Lock()
	meta, err := c.discover(ctx, cfg.Issuer)
	c.mu.Unlock()
	if err != nil {
		return Claims{}, err
	}
	// The answer of another provider must not be used here (mix-up attack).
	if (iss != "" || meta.IssParam) && iss != cfg.Issuer {
		return Claims{}, errors.New("the answer names another issuer")
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}, "code_verifier": {verifier}}
	post := len(meta.AuthMethods) > 0 && !contains(meta.AuthMethods, "client_secret_basic") && contains(meta.AuthMethods, "client_secret_post")
	if post {
		form.Set("client_id", cfg.ClientID)
		form.Set("client_secret", cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, meta.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return Claims{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if !post {
		req.SetBasicAuth(url.QueryEscape(cfg.ClientID), url.QueryEscape(cfg.ClientSecret))
	}
	var answer struct {
		IDToken string `json:"id_token"`
	}
	if err := c.fetch(req, &answer); err != nil {
		return Claims{}, fmt.Errorf("token request: %w", err)
	}
	return c.verify(ctx, cfg, answer.IDToken, nonce)
}

// discover returns the provider's metadata, from memory when it is fresh. c.mu is held.
func (c *Client) discover(ctx context.Context, issuer string) (metadata, error) {
	now := c.Now()
	if c.issuer == issuer && c.failed == nil && now.Sub(c.metaAt) < keepFor {
		return c.meta, nil
	}
	if c.issuer == issuer && c.failed != nil && now.Sub(c.failAt) < retryAfter {
		return metadata{}, c.failed
	}
	c.issuer, c.keys, c.keysAt = issuer, nil, time.Time{}
	var meta metadata
	err := c.get(ctx, strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration", &meta)
	if err == nil && meta.Issuer != issuer {
		err = fmt.Errorf("the provider calls itself %q, not %q", meta.Issuer, issuer)
	}
	for _, endpoint := range []string{meta.AuthURL, meta.TokenURL, meta.KeysURL} {
		if u, parseErr := url.Parse(endpoint); err == nil && (parseErr != nil || u.Scheme != "https" || u.Host == "") {
			err = errors.New("the provider lists an address that is not https")
		}
	}
	c.failed, c.failAt = err, now
	if err != nil {
		return metadata{}, err
	}
	c.meta, c.metaAt = meta, now
	return meta, nil
}

func (c *Client) fetchKeys(ctx context.Context) error {
	var set struct {
		Keys []jwk `json:"keys"`
	}
	c.keysAt = c.Now() // also after a failure: the limit of one fetch a minute holds
	if err := c.get(ctx, c.meta.KeysURL, &set); err != nil {
		return err
	}
	if len(set.Keys) == 0 {
		return errors.New("the provider has no keys")
	}
	c.keys = set.Keys
	return nil
}

func (c *Client) get(ctx context.Context, address string, out any) error {
	// The result is kept for everybody: a visitor who closes the connection must not turn it into
	// a failure. The client's own timeout ends it.
	req, err := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	return c.fetch(req, out)
}

func (c *Client) fetch(req *http.Request, out any) error {
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// The body of an error is not repeated: it can quote what was sent.
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered with status %d", req.URL.Host, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAnswer)).Decode(out); err != nil {
		return fmt.Errorf("%s did not answer with JSON", req.URL.Host)
	}
	return nil
}

// verify checks an ID token as OpenID Connect Core 3.1.3.7 asks.
func (c *Client) verify(ctx context.Context, cfg Config, token, nonce string) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, errors.New("no ID token in the answer")
	}
	var header struct {
		Alg  string          `json:"alg"`
		Kid  string          `json:"kid"`
		Crit json.RawMessage `json:"crit"`
	}
	if err := decodePart(parts[0], &header); err != nil {
		return Claims{}, err
	}
	// Only these two. "none", and HS256 with the public key as its secret, stop here.
	if (header.Alg != "RS256" && header.Alg != "ES256") || header.Crit != nil {
		return Claims{}, fmt.Errorf("the ID token is signed with %q: RS256 or ES256 is needed", header.Alg)
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, errors.New("the ID token is damaged")
	}
	key, err := c.key(ctx, header.Alg, header.Kid)
	if err != nil {
		return Claims{}, err
	}
	if !key.verify(header.Alg, []byte(parts[0]+"."+parts[1]), signature) {
		return Claims{}, errors.New("the signature of the ID token is wrong")
	}
	var claims struct {
		Iss      string   `json:"iss"`
		Sub      string   `json:"sub"`
		Aud      audience `json:"aud"`
		Azp      string   `json:"azp"`
		Exp      float64  `json:"exp"`
		Iat      float64  `json:"iat"`
		Nbf      float64  `json:"nbf"`
		Nonce    string   `json:"nonce"`
		Email    string   `json:"email"`
		Username string   `json:"preferred_username"`
		Name     string   `json:"name"`
	}
	if err := decodePart(parts[1], &claims); err != nil {
		return Claims{}, err
	}
	now, skew := float64(c.Now().Unix()), clockSkew.Seconds()
	switch {
	case claims.Iss != cfg.Issuer:
		return Claims{}, errors.New("the ID token is from another issuer")
	case !contains(claims.Aud, cfg.ClientID) || (len(claims.Aud) > 1 && claims.Azp == "") || (claims.Azp != "" && claims.Azp != cfg.ClientID):
		return Claims{}, errors.New("the ID token is for another application")
	case claims.Exp == 0 || now > claims.Exp+skew:
		return Claims{}, errors.New("the ID token has expired")
	case claims.Iat == 0 || claims.Iat > now+skew || claims.Nbf > now+skew:
		return Claims{}, errors.New("the ID token is not valid yet: check the server clock")
	case nonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1:
		return Claims{}, errors.New("the ID token belongs to another sign-in")
	case claims.Sub == "" || len(claims.Sub) > 255:
		return Claims{}, errors.New("the ID token names nobody")
	}
	name := claims.Email
	if name == "" {
		name = claims.Username
	}
	if name == "" {
		name = claims.Name
	}
	return Claims{Issuer: claims.Iss, Subject: claims.Sub, Name: name}, nil
}

func decodePart(part string, out any) error {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil || json.Unmarshal(raw, out) != nil {
		return errors.New("the ID token is damaged")
	}
	return nil
}

// audience is one string or a list.
type audience []string

func (a *audience) UnmarshalJSON(raw []byte) error {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		*a = audience{one}
		return nil
	}
	return json.Unmarshal(raw, (*[]string)(a))
}

// key finds the signing key. A provider that changed its keys is asked again for an unknown id.
func (c *Client) key(ctx context.Context, alg, kid string) (jwk, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	find := func() (jwk, bool) {
		var found []jwk
		for _, k := range c.keys {
			if (k.Use == "" || k.Use == "sig") && (k.Alg == "" || k.Alg == alg) && k.Kty == map[string]string{"RS256": "RSA", "ES256": "EC"}[alg] && (kid == "" || k.Kid == kid) {
				found = append(found, k)
			}
		}
		if len(found) != 1 { // none, or a token without an id that could mean several
			return jwk{}, false
		}
		return found[0], true
	}
	age := c.Now().Sub(c.keysAt)
	if k, ok := find(); ok && age < keepFor {
		return k, nil
	}
	if age >= keyRefetch {
		if err := c.fetchKeys(ctx); err != nil {
			return jwk{}, err
		}
	}
	if k, ok := find(); ok {
		return k, nil
	}
	return jwk{}, errors.New("the ID token is signed with an unknown key")
}

func (k jwk) verify(alg string, signed, signature []byte) bool {
	sum := sha256.Sum256(signed)
	number := func(s string) []byte {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
		if err != nil {
			return nil
		}
		return raw
	}
	if alg == "RS256" {
		n, e := new(big.Int).SetBytes(number(k.N)), new(big.Int).SetBytes(number(k.E))
		if n.BitLen() < 2048 || n.BitLen() > 8192 || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
			return false
		}
		return rsa.VerifyPKCS1v15(&rsa.PublicKey{N: n, E: int(e.Int64())}, crypto.SHA256, sum[:], signature) == nil
	}
	x, y := number(k.X), number(k.Y)
	if k.Crv != "P-256" || len(x) != 32 || len(y) != 32 || len(signature) != 64 {
		return false
	}
	// ParseUncompressedPublicKey refuses a point that is not on the curve.
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	return err == nil && ecdsa.Verify(key, sum[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}
