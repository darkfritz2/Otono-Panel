package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// /api/v1/... reaches the same route as /api/..., and the inner handler only ever sees the
// unversioned path, so path-based auth rules cannot be bypassed through the prefix.
func TestAPIV1Rewrite(t *testing.T) {
	var seen string
	h := apiV1(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = r.URL.Path }))
	for in, want := range map[string]string{
		"/api/v1/health":     "/api/health",
		"/api/v1/accounts/7": "/api/accounts/7",
		"/api/health":        "/api/health",
		"/api/v1":            "/api/v1",
		"/assets/app.js":     "/assets/app.js",
	} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://x"+in, nil))
		if seen != want {
			t.Errorf("%s: inner path %q, want %q", in, seen, want)
		}
	}
}
