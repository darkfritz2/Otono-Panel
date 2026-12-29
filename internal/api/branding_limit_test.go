package api

import (
	"fmt"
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
		if !publicLimit(w, r, "zz-test", 2, 5) {
			return w.Code
		}
		return 200
	}
	if ask("198.51.100.7:1") != 200 || ask("198.51.100.7:2") != 200 || ask("198.51.100.7:3") != 429 {
		t.Error("the third request of one address within the minute is not refused")
	}
	// All addresses together: five, and the refused third request above was not counted.
	if ask("198.51.100.8:1") != 200 || ask("198.51.100.9:1") != 200 || ask("198.51.100.10:1") != 200 || ask("198.51.100.11:1") != 429 {
		t.Error("the limit for all addresses together does not hold at five")
	}
	// A flood from many addresses empties the count per address, not the one for all together.
	for i := 0; i < 20002; i++ {
		publicAllowed("zz-flood", fmt.Sprint(i), 1)
	}
	if ask("198.51.100.12:1") != 429 {
		t.Error("after a flood from many addresses the limit for all together started again")
	}
	// The machine itself: no limit of its own (updater, deploy check), but a web server in front
	// asks from there for everyone, so the limit for all together holds.
	local := func(what string, all int) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/api/health", nil)
		r.RemoteAddr = "127.0.0.1:9"
		if !publicLimit(w, r, what, 2, all) {
			return w.Code
		}
		return 200
	}
	for i := 0; i < 10; i++ {
		if local("zz-local", 0) != 200 {
			t.Fatal("the machine itself is limited where there is no limit for all together")
		}
	}
	for i := 0; i < 5; i++ {
		if local("zz-proxied", 5) != 200 {
			t.Fatalf("request %d from the machine itself refused below the limit for all together", i+1)
		}
	}
	if local("zz-proxied", 5) != 429 {
		t.Error("requests passed on from the machine itself are not held to the limit for all together")
	}
}
