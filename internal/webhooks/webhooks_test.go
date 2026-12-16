package webhooks

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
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
