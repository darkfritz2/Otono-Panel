package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestTransferChecksTheCertificate(t *testing.T) {
	logins := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logins++
		fmt.Fprint(w, `{"status":1,"data":{}}`)
	}))
	defer srv.Close()
	host, port, _ := strings.Cut(strings.TrimPrefix(srv.URL, "https://"), ":")
	fingerprint := fmt.Sprintf("%X", sha256.Sum256(srv.Certificate().Raw))
	call := func(fp string) error {
		c, _, err := newUAPIClient(map[string]any{"host": host, "port": port, "cpanelUser": "client", "password": "x", "certSha256": fp})
		if err != nil {
			return err
		}
		return c.call("Variables", "get_user_information", url.Values{}, nil)
	}
	// Self-signed, no fingerprint: refused before the login is sent, and the error names it.
	if err := call(""); err == nil || !strings.Contains(err.Error(), fingerprint) || logins != 0 {
		t.Fatalf("self-signed: err %v, logins %d", err, logins)
	}
	if err := call(strings.Repeat("ab", 32)); err == nil || logins != 0 {
		t.Fatalf("wrong fingerprint: err %v, logins %d", err, logins)
	}
	if err := call("abcd"); err == nil {
		t.Fatal("a short fingerprint was accepted")
	}
	if err := call(strings.ToLower(fingerprint)); err != nil || logins != 1 {
		t.Fatalf("right fingerprint: err %v, logins %d", err, logins)
	}
}
