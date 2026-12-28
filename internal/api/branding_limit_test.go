package api

import (
	"net/http/httptest"
	"testing"
)

func TestBrandingLimit(t *testing.T) {
	for i := 0; i < brandingPerMinute; i++ {
		if !brandingAllowed("192.0.2.1") {
			t.Fatalf("request %d refused", i+1)
		}
	}
	if brandingAllowed("192.0.2.1") {
		t.Error("one address asked more often than the limit")
	}
	if !brandingAllowed("192.0.2.2") {
		t.Error("another address pays for the first")
	}
	if !publicAllowed("health", "192.0.2.1", 1) {
		t.Error("one public answer pays for another")
	}
}

func TestPublicLimit(t *testing.T) {
	ask := func(from string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/api/health", nil)
		r.RemoteAddr = from
		if !publicLimit(w, r, "zz-test", 2) {
			return w.Code
		}
		return 200
	}
	if ask("198.51.100.7:1") != 200 || ask("198.51.100.7:2") != 200 || ask("198.51.100.7:3") != 429 {
		t.Error("the third request of one address within the minute is not refused")
	}
	for i := 0; i < 5; i++ {
		if ask("127.0.0.1:9") != 200 || ask("[::1]:9") != 200 {
			t.Fatal("the machine itself is counted: its updater and deploy check would be refused")
		}
	}
}
