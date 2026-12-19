package api

import "testing"

// Each user's design is their own, and stays after a new sign-in.
func TestLiveDesign(t *testing.T) {
	l := newLive(t)
	l.account("zzone")
	l.account("zztwo")
	l.signedIn("zzone", testPassword).want(200, "PUT", "/api/me/design", map[string]any{"design": "aurora"})
	for name, want := range map[string]string{"zzone": "aurora", "zztwo": ""} {
		if _, got := l.signedIn(name, testPassword).call("GET", "/api/me/design", nil); got["design"] != want {
			t.Errorf("%s: %v, want %q", name, got, want)
		}
	}
	l.signedIn("zzone", testPassword).want(200, "PUT", "/api/me/design", map[string]any{"design": ""})
}
