// Package selfupdate holds what the panel, the agent and the release tool share for
// signed panel updates: the running version, the release public key, the manifest
// format and its signature check.
package selfupdate

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Version is the panel version; release builds set it with
// -ldflags "-X otonopanel/v3/internal/selfupdate.Version=3.0.1".
var Version = "3.0.0"

// PublicKey verifies release manifests. The private half stays with the release
// manager (otono-release keygen); a new key needs a release signed by the old one.
const PublicKey = "puOOLzRGPVrGYEh/+MOpiO2XdlCBLcUWfmZfLT/Xbas="

const (
	ManifestName  = "latest.json"
	SignatureName = "latest.json.sig"
	MaxBinary     = 200 << 20
	MaxTarball    = 300 << 20
)

// Files are the binaries a bundle may carry; otonod and otono-agent are required.
var Files = map[string]bool{"otonod": true, "otono-agent": true, "otono-mailfilter": true}

type File struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type Manifest struct {
	Version       string `json:"version"`
	Published     string `json:"published"`
	Expires       string `json:"expires"` // signed; an old manifest replayed later is refused
	Notes         string `json:"notes"`
	Tarball       string `json:"tarball"`
	TarballSHA256 string `json:"tarballSha256"`
	Files         []File `json:"files"`
}

var (
	versionRE = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`)
	tarballRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}\.tar\.gz$`)
	hexRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Validate checks the manifest fields a signature alone does not make safe to use.
func (m Manifest) Validate() error {
	if !versionRE.MatchString(m.Version) {
		return fmt.Errorf("bad version %q", m.Version)
	}
	if !tarballRE.MatchString(m.Tarball) || strings.Contains(m.Tarball, "..") {
		return fmt.Errorf("bad tarball name %q", m.Tarball)
	}
	if !hexRE.MatchString(m.TarballSHA256) {
		return errors.New("bad tarball checksum")
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if !Files[f.Name] {
			return fmt.Errorf("unexpected file %q", f.Name)
		}
		if seen[f.Name] {
			return fmt.Errorf("duplicate file %q", f.Name)
		}
		if !hexRE.MatchString(f.SHA256) {
			return fmt.Errorf("bad checksum for %s", f.Name)
		}
		if f.Size <= 0 || f.Size > MaxBinary {
			return fmt.Errorf("bad size for %s", f.Name)
		}
		seen[f.Name] = true
	}
	if !seen["otonod"] || !seen["otono-agent"] {
		return errors.New("bundle must contain otonod and otono-agent")
	}
	if len(m.Notes) > 4000 {
		return errors.New("notes too long")
	}
	if _, err := time.Parse(time.RFC3339, m.Expires); err != nil {
		return errors.New("bad expiry time")
	}
	return nil
}

// Verify checks raw manifest bytes against a base64 signature with key (base64).
func Verify(key string, raw []byte, signature string) error {
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("release public key is not set in this build")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("signature is malformed")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), raw, sig) {
		return errors.New("signature does not match the release key")
	}
	return nil
}

// Newer reports whether version a is higher than b (both x.y.z).
func Newer(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 3; i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// BaseURL checks an admin-entered update location. Plain HTTP is allowed: the
// manifest is signed and every file is checked against it.
func BaseURL(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(raw) > 300 {
		return "", errors.New("update URL must be an http(s) address without credentials or query")
	}
	return raw, nil
}

// Client fetches release files; redirects stay on http(s).
func Client(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
			return errors.New("redirect leaves http(s)")
		}
		return nil
	}}
}

// Get reads at most limit bytes of base/name.
func Get(ctx context.Context, client *http.Client, base, name string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", name, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is too large", name)
	}
	return data, nil
}

// Fetch downloads, verifies and validates the latest manifest at base.
func Fetch(ctx context.Context, base string) (Manifest, error) {
	var m Manifest
	base, err := BaseURL(base)
	if err != nil {
		return m, err
	}
	client := Client(30 * time.Second)
	raw, err := Get(ctx, client, base, ManifestName, 64<<10)
	if err != nil {
		return m, err
	}
	sig, err := Get(ctx, client, base, SignatureName, 1<<10)
	if err != nil {
		return m, err
	}
	// Check the signature over the exact bytes received, before anything parses them.
	if err := Verify(PublicKey, raw, string(sig)); err != nil {
		return m, err
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, fmt.Errorf("manifest: %w", err)
	}
	if err := m.Validate(); err != nil {
		return m, err
	}
	if expires, _ := time.Parse(time.RFC3339, m.Expires); time.Now().After(expires) {
		return m, fmt.Errorf("the signed manifest expired on %s; the release server must publish a fresh one", m.Expires)
	}
	return m, nil
}

// SHA256Hex formats a crypto/sha256 sum.
func SHA256Hex(sum [32]byte) string { return hex.EncodeToString(sum[:]) }
