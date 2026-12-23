package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/security"
)

// TestLSGateLive proxies through the gate to the console on 127.0.0.1:7080 of the machine it
// runs on (LSGATE_LIVE=1 and a scratch database; WebAdmin must be turned on).
func TestLSGateLive(t *testing.T) {
	if os.Getenv("LSGATE_LIVE") == "" {
		t.Skip("LSGATE_LIVE not set")
	}
	token := security.RandomToken(32)
	lsGateSessions.Store(security.HashToken(token), &lsGateSession{expires: time.Now().Add(time.Minute), checkedAt: time.Now()})
	defer lsGateSessions.Delete(security.HashToken(token))
	h := newLive(t).s.LSGateHandler() // the gate reads the administrators' addresses

	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "https://gate.test:2089"+path, nil)
		req.AddCookie(&http.Cookie{Name: lsGateCookie, Value: token})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	// WebAdmin's redirects never send the browser to :7080 directly.
	if rec := get("/"); rec.Code != http.StatusFound || strings.Contains(rec.Header().Get("Location"), ":7080") {
		t.Fatalf("redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	rec := get("/login.php")
	body, _ := io.ReadAll(rec.Body)
	if rec.Code != 200 || !strings.Contains(string(body), "WebAdmin Console") {
		t.Fatalf("status %d: %.300s", rec.Code, body)
	}

	// Without the gate cookie: refused before WebAdmin.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "https://gate.test:2089/login.php", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("no cookie: status %d", rec.Code)
	}
}
