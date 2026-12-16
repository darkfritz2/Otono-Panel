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
