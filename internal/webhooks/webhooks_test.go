package webhooks

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"otonopanel/v3/internal/security"
)

func TestSendSignsBody(t *testing.T) {
	var gotSig, gotTS string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig, gotTS = r.Header.Get("X-Otono-Signature"), r.Header.Get("X-Otono-Timestamp")
		gotBody, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	body := []byte(`{"event":"webhook.test"}`)
	if code, err := Send(srv.URL, "s3cret", "webhook.test", 7, body); err != nil || code != 200 {
		t.Fatalf("send: %d %v", code, err)
	}
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write([]byte(gotTS + "." + string(gotBody)))
	if want := "sha256=" + hex.EncodeToString(mac.Sum(nil)); gotSig != want {
		t.Fatalf("signature %q, want %q", gotSig, want)
	}
}

func TestSendRefusesRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("redirect was followed") }))
	defer target.Close()
	srv := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
	defer srv.Close()
	if code, err := Send(srv.URL, "k", "e", 1, []byte("{}")); err == nil || code != http.StatusFound {
		t.Fatalf("got %d %v, want 302 error", code, err)
	}
}

// A stored secret is sealed; the event is signed with what it opens to.
func TestSendOpensSealedSecret(t *testing.T) {
	file := filepath.Join(t.TempDir(), "totp.key")
	if err := os.WriteFile(file, []byte(strings.Repeat("ab", 32)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := security.LoadTOTPKey(file); err != nil {
		t.Fatal(err)
	}
	sealed := security.SealNodeKey("s3cret")
	if sealed == "s3cret" || len(security.SealNodeKey(security.RandomToken(32))) > 128 {
		t.Fatalf("not sealed, or too long for the column: %q", sealed)
	}
	var gotSig, gotTS string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig, gotTS = r.Header.Get("X-Otono-Signature"), r.Header.Get("X-Otono-Timestamp")
		gotBody, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	if code, err := Send(srv.URL, sealed, "webhook.test", 7, []byte("{}")); err != nil || code != 200 {
		t.Fatalf("send: %d %v", code, err)
	}
	if want := Sign("s3cret", gotTS, gotBody); gotSig != want {
		t.Errorf("signature %q, want %q", gotSig, want)
	}
	// One that cannot be opened is not sent with a wrong signature.
	if code, err := Send(srv.URL, sealed[:len(sealed)-6]+"AAAAAA", "webhook.test", 8, []byte("{}")); err == nil || code != 0 {
		t.Errorf("a secret that cannot be opened was used: %d %v", code, err)
	}
}

// The test servers listen on 127.0.0.1, which a real delivery must not reach.
func TestMain(m *testing.M) {
	AllowLocal = func() bool { return true }
	os.Exit(m.Run())
}

func TestLocalTargetsRefused(t *testing.T) {
	AllowLocal = func() bool { return false }
	defer func() { AllowLocal = func() bool { return true } }()
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer srv.Close()
	client.CloseIdleConnections() // an earlier test's open connection would skip the dial
	if _, err := Send(srv.URL, "s", "webhook.test", 1, []byte("{}")); !errors.Is(err, ErrLocalTarget) || hit {
		t.Errorf("a webhook to %s: error %v, reached %v", srv.URL, err, hit)
	}
	// A name is checked by the address it resolves to.
	if _, err := Send("http://localhost:"+srv.URL[strings.LastIndex(srv.URL, ":")+1:]+"/", "s", "webhook.test", 1, []byte("{}")); !errors.Is(err, ErrLocalTarget) || hit {
		t.Errorf("a webhook to localhost by name: error %v, reached %v", err, hit)
	}
	for _, host := range []string{"127.0.0.1", "localhost", "LOCALHOST.", "x.localhost", "10.1.2.3", "192.168.0.9", "172.16.5.5", "169.254.169.254", "100.64.0.1",
		"0.0.0.0", "::1", "::ffff:127.0.0.1", "fe80::1", "fd00::1", "64:ff9b::7f00:1", "224.0.0.1"} {
		if !LocalTarget(host) {
			t.Errorf("%s is taken for a public address", host)
		}
	}
	// The machine's own addresses, the public ones too.
	own, _ := net.InterfaceAddrs()
	for _, a := range own {
		if n, ok := a.(*net.IPNet); ok && !LocalTarget(n.IP.String()) {
			t.Errorf("%s, an address of this machine, is taken for a public address", n.IP)
		}
	}
	for _, host := range []string{"example.com", "93.184.216.34", "2606:2800:220:1::1", "localhost.example.com"} {
		if LocalTarget(host) {
			t.Errorf("%s is refused", host)
		}
	}
}
