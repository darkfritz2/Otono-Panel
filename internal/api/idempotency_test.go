package api

import (
	"strings"
	"testing"
)

func TestIdempotencyScrub(t *testing.T) {
	out, ok := idempotencyScrub([]byte(`{"id":7,"username":"u@x.test","password":"s3cret","items":[{"token":"abc","name":"n"}]}`))
	if !ok || strings.Contains(string(out), "s3cret") || strings.Contains(string(out), "abc") || !strings.Contains(string(out), `"id":7`) || !strings.Contains(string(out), `"name":"n"`) {
		t.Fatalf("%s", out)
	}
	if _, ok := idempotencyScrub([]byte("<html>")); ok {
		t.Fatal("non-JSON kept")
	}
}

// A one-time sign-in link and the authenticator address are secrets too, whatever their field is called.
func TestIdempotencyScrubLinks(t *testing.T) {
	out, ok := idempotencyScrub([]byte(`{"uri":"otpauth://totp/x?secret=BASE32SECRET","url":"https://h.test:2090/?_otono_sso=ONETIME","home":"https://h.test/docs","n":1}`))
	text := string(out)
	if !ok || strings.Contains(text, "BASE32SECRET") || strings.Contains(text, "ONETIME") || !strings.Contains(text, "https://h.test/docs") {
		t.Fatalf("%s", out)
	}
}
