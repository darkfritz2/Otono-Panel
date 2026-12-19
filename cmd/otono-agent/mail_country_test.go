package main

import (
	"net/netip"
	"strings"
	"testing"
)

func TestMailCountryAction(t *testing.T) {
	lookup := func(a netip.Addr) (string, bool) {
		switch a.String() {
		case "203.0.113.5", "203.0.113.200", "10.0.0.5":
			return "CN", true
		case "198.51.100.7":
			return "RO", true
		}
		return "", false
	}
	conf := mailCountryConf{Refuse: []string{"CN"}, Allow: []string{"203.0.113.192/26"}}
	ask := func(ip, login, rcpt string) string {
		return mailCountryAction(map[string]string{"protocol_state": "RCPT", "client_address": ip, "sasl_username": login, "recipient": rcpt}, conf, lookup)
	}
	for _, refused := range []string{ask("203.0.113.5", "", "info@a.test"), ask("::ffff:203.0.113.5", "", "info@a.test")} {
		if !strings.HasPrefix(refused, "REJECT 5.7.1 ") || strings.ContainsAny(refused, "\r\n") {
			t.Errorf("not refused: %q", refused)
		}
	}
	for name, got := range map[string]string{
		"other country":   ask("198.51.100.7", "", "info@a.test"),
		"signed in":       ask("203.0.113.5", "info@a.test", "x@example.com"),
		"allow list":      ask("203.0.113.200", "", "info@a.test"),
		"postmaster":      ask("203.0.113.5", "", "Postmaster@a.test"),
		"private address": ask("10.0.0.5", "", "info@a.test"),
		"loopback":        ask("127.0.0.1", "", "info@a.test"),
		"not found":       ask("192.0.2.9", "", "info@a.test"),
		"no address":      ask("unknown", "", "info@a.test"),
	} {
		if got != "DUNNO" {
			t.Errorf("%s: %q", name, got)
		}
	}
	if validMailCountry(mailCountryConf{Refuse: []string{"CN"}, Junk: []string{"CN"}}) == nil || validMailCountry(mailCountryConf{Junk: []string{"C}"}}) == nil {
		t.Error("invalid lists accepted")
	}
}
