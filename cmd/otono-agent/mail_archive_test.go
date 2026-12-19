package main

import (
	"fmt"
	"os"
	"strings"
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

// Only root's own sendmail makes list copies: a claimed bounce address must not hide mail.
func TestMailArchiveListCopy(t *testing.T) {
	byRoot := "Received: by h.test (Postfix, from userid 0)\n\tid 1; now\nX-Otono-List: l@a.test\n\n"
	outside := map[string]any{"client": map[string]any{"address": "203.0.113.5"}}
	old := mailListDir
	mailListDir = t.TempDir()
	defer func() { mailListDir = old }()
	for _, list := range []string{"l@a.test", "l@b.test"} {
		if err := os.WriteFile(mailListPath(list), []byte(`{"address":"`+list+`"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if !mailArchiveListCopy(nil, "l-bounces@a.test", "a.test", byRoot) {
		t.Error("a list copy is not seen")
	}
	for name, got := range map[string]bool{
		"from outside":    mailArchiveListCopy(outside, "l-bounces@a.test", "a.test", byRoot),
		"another program": mailArchiveListCopy(nil, "l-bounces@a.test", "a.test", strings.Replace(byRoot, "userid 0", "userid 1001", 1)),
		"another domain":  mailArchiveListCopy(nil, "l-bounces@b.test", "a.test", byRoot),
		"no such list":    mailArchiveListCopy(nil, "zz-no-list-bounces@a.test", "a.test", byRoot),
		"kept mail":       mailArchiveListCopy(nil, "l-bounces@a.test", "a.test", strings.Replace(byRoot, "X-Otono-List", resubmitHeader+" yes\nX-Otono-List", 1)),
	} {
		if got {
			t.Errorf("%s taken as a list copy", name)
		}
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
