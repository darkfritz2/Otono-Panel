package main

import (
	"strings"
	"testing"
	"time"
)

func TestSRSRoundTrip(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	host := "panel.example.net"

	fwd := srsForward(key, host, "Alice.Smith@Sender.example", now)
	if !strings.HasPrefix(fwd, "SRS0=") || !strings.HasSuffix(fwd, "@"+host) {
		t.Fatalf("forward: %q", fwd)
	}
	// The filter lowercases recipients: the address must still verify.
	orig, ok, err := srsReverse(key, strings.ToLower(fwd), now.Add(48*time.Hour))
	if !ok || err != nil || orig != "alice.smith@sender.example" {
		t.Fatalf("reverse: %q %v %v", orig, ok, err)
	}
	if _, ok, err := srsReverse(key, strings.ToLower(fwd), now.Add(30*24*time.Hour)); !ok || err == nil {
		t.Fatal("an address older than 21 days must be refused")
	}
	// A changed hash, domain or local part is refused.
	for _, bad := range []string{
		strings.Replace(strings.ToLower(fwd), "sender.example", "evil.example", 1),
		strings.Replace(strings.ToLower(fwd), "alice.smith", "bob", 1),
		"srs0=aaaaaa" + strings.ToLower(fwd)[11:],
		"srs0=x@" + host,
	} {
		if _, ok, err := srsReverse(key, bad, now); !ok || err == nil {
			t.Errorf("forged %q accepted", bad)
		}
	}
	if _, ok, _ := srsReverse(key, "postmaster@"+host, now); ok {
		t.Error("a plain address is not SRS")
	}
	// Another key does not verify.
	if _, _, err := srsReverse([]byte("another key, 32 bytes long......"), strings.ToLower(fwd), now); err == nil {
		t.Error("foreign key accepted")
	}

	// Another forwarder's SRS0 sender is wrapped in our own SRS0 (stamped, so it expires).
	first := "SRS0=abcdef=xy=sender.example=alice@fwd1.example"
	wrapped := srsForward(key, host, first, now)
	back, ok, err := srsReverse(key, strings.ToLower(wrapped), now)
	if !ok || err != nil || back != strings.ToLower(first) {
		t.Fatalf("wrapped: %q %q %v %v", wrapped, back, ok, err)
	}
	if _, ok, _ := srsReverse(key, "srs1=abcdef=fwd1.example==x=y=z=w@"+host, now); ok {
		t.Error("SRS1 is never handed out, so never accepted")
	}
	// Past 64 characters in the local part: the sender stays as it is.
	long := "bounces+1234567-abcd-someone=gmail.com@sg.mailer-example.com"
	if got := srsForward(key, host, long, now); got != long {
		t.Errorf("long sender rewritten: %q", got)
	}
	// No key (SRS never set up): nothing is rewritten.
	if got := srsForward(nil, host, "a@b.example", now); got != "a@b.example" {
		t.Errorf("no key: %q", got)
	}
}

func TestSRSMapText(t *testing.T) {
	got := srsMapText("panel.example.net")
	if got != "/^srs0=[^@]*@panel\\.example\\.net$/ OK\n" {
		t.Fatalf("%q", got)
	}
}
