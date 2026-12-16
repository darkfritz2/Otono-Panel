package main

import "testing"

func TestSuspendPassdbText(t *testing.T) {
	if got := suspendPassdbText(map[string]string{}); got != "" {
		t.Fatalf("empty = %q", got)
	}
	got := suspendPassdbText(map[string]string{"b.example": "u1", "a.example": "u2"})
	if got != "a.example:\nb.example:\n" {
		t.Fatalf("passdb = %q", got)
	}
	for _, v := range []string{"", "1", "20480"} {
		if !shadowExpireRE.MatchString(v) {
			t.Fatalf("expiry %q refused", v)
		}
	}
	for _, v := range []string{"-1", "1 2", "1\n", "abc"} {
		if shadowExpireRE.MatchString(v) {
			t.Fatalf("expiry %q accepted", v)
		}
	}
}

func TestSuspendAliasText(t *testing.T) {
	domains := map[string]string{"s.example": "u1"}
	aliases := "fwd@s.example out@gmail.com\nfwd@a.example out@gmail.com\n#x@s.example y@z.example\n"
	catchall := "box@s.example box@s.example\n@s.example out@gmail.com\n@a.example out@gmail.com\n#@p.example x@y.example\n"
	got := suspendAliasText(domains, aliases, catchall)
	if got != "@s.example @s.example\nfwd@s.example fwd@s.example\n" {
		t.Fatalf("map = %q", got)
	}
	if got := suspendAliasText(map[string]string{}, aliases, catchall); got != "" {
		t.Fatalf("nothing suspended, map = %q", got)
	}
}
