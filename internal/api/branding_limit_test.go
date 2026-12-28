package api

import "testing"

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
}
