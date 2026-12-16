package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/security"
)

func TestRecoveryConsole(t *testing.T) {
	hash, err := security.HashPassword("right-pass")
	if err != nil {
		t.Fatal(err)
	}
	RecoveryAdminsFile = filepath.Join(t.TempDir(), "admins.json")
	raw, _ := json.Marshal([]recoveryAdmin{{ID: 1, Username: "root", Hash: hash}})
	if err := os.WriteFile(RecoveryAdminsFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	rc := NewRecovery(config.Config{})
	do := func(method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://panel.test"+path, strings.NewReader(body))
		req.Host = "panel.test"
		if method != http.MethodGet {
			req.Header.Set("Origin", "http://panel.test")
			req.Header.Set("X-Otono-Recovery", "1")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		rc.ServeHTTP(w, req)
		return w
	}
	if w := do("GET", "/", "", nil); w.Code != 503 || !strings.Contains(w.Body.String(), "Recovery mode") {
		t.Fatalf("page %d", w.Code)
	}
	if w := do("GET", "/api/accounts", "", nil); w.Code != 503 || !strings.Contains(w.Body.String(), `"maintenance"`) {
		t.Fatalf("other API %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/api/recovery/status", "", nil); w.Code != 401 {
		t.Fatalf("status without session %d", w.Code)
	}
	// No header or another origin: refused before the password is looked at.
	req := httptest.NewRequest("POST", "http://panel.test/api/recovery/login", strings.NewReader(`{"username":"root","password":"right-pass"}`))
	req.Header.Set("Origin", "http://evil.test")
	req.Header.Set("X-Otono-Recovery", "1")
	w := httptest.NewRecorder()
	rc.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("cross-origin %d", w.Code)
	}
	w = do("POST", "/api/recovery/login", `{"username":"root","password":"right-pass"}`, nil)
	if w.Code != 200 {
		t.Fatalf("login %d %s", w.Code, w.Body)
	}
	var session *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == recoveryCookie {
			session = c
		}
	}
	if session == nil || !session.HttpOnly || session.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie %+v", session)
	}
	if rc.sessionUser(func() *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(session)
		return r
	}()) != "root" {
		t.Fatal("session not kept")
	}
	// Five wrong passwords lock the name, the right one included.
	for i := 0; i < recoveryMaxFails; i++ {
		do("POST", "/api/recovery/login", `{"username":"root","password":"wrong"}`, nil)
	}
	if w := do("POST", "/api/recovery/login", `{"username":"root","password":"right-pass"}`, nil); w.Code != 401 {
		t.Fatalf("limit %d", w.Code)
	}
	// The database back: recovery sessions end.
	rc.SetDown(nil)
	if w := do("GET", "/api/recovery/status", "", session); w.Code != 401 {
		t.Fatalf("session after recovery %d", w.Code)
	}
}
