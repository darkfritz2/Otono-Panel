package main

import (
	"fmt"
	"os"
	"testing"
)

func TestMailArchiveTargets(t *testing.T) {
	conf := map[string]mailArchiveConf{"a.test": {Incoming: true, Outgoing: true, Internal: true}, "b.test": {Incoming: true}}
	for _, c := range []struct{ from, to, want string }{
		{"", "a.test", "[[a.test Incoming]]"},
		{"a.test", "a.test", "[[a.test Internal]]"},
		{"a.test", "example.com", "[[a.test Outgoing]]"},
		{"a.test", "b.test", "[[a.test Outgoing] [b.test Incoming]]"},
		{"b.test", "b.test", "[]"},
		{"b.test", "example.com", "[]"},
		{"", "example.com", "[]"},
		{"", "", "[]"},
	} {
		if got := fmt.Sprint(mailArchiveTargets(conf, c.from, c.to)); got != c.want {
			t.Errorf("%s to %s: got %s want %s", c.from, c.to, got, c.want)
		}
	}
	// The sender of mail from outside is only a claim; the login is not.
	outside := map[string]any{"client": map[string]any{"address": "203.0.113.5"}}
	if got := mailArchiveOrigin(outside, "boss@a.test", "From: boss@a.test\n\n"); got != "" {
		t.Errorf("forged sender taken as %q", got)
	}
	login := map[string]any{"client": map[string]any{"address": "203.0.113.5", "sasl": "Info@A.test"}}
	if got := mailArchiveOrigin(login, "x@example.com", ""); got != "a.test" {
		t.Errorf("login: %q", got)
	}
}

// The kernel's answer must be readable: a wrong struct would stop every archive.
func TestHomeHasRoom(t *testing.T) {
	if !homeHasRoom(os.TempDir(), 1, 1) {
		t.Skip("less than 1 GB free here")
	}
	if homeHasRoom(os.TempDir(), 1, 1<<50) {
		t.Fatal("a petabyte fits")
	}
}
