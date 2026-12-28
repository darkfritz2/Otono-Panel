package webhooks

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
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
