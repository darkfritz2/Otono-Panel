package api

import (
	"net/netip"
	"testing"
)

func TestReverseZone(t *testing.T) {
	cases := map[string]string{
		"203.0.113.0/24":   "113.0.203.in-addr.arpa",
		"203.0.113.77/24":  "113.0.203.in-addr.arpa",
		"10.20.0.0/16":     "20.10.in-addr.arpa",
		"10.0.0.0/8":       "10.in-addr.arpa",
		"2001:db8::/32":    "8.b.d.0.1.0.0.2.ip6.arpa",
		"2001:db8:12::/48": "2.1.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
	}
	for network, want := range cases {
		_, zone, err := reverseZone(network)
		if err != nil || zone != want {
			t.Errorf("%s: got %q %v, want %q", network, zone, err, want)
		}
	}
	for _, bad := range []string{"203.0.113.0/25", "203.0.113.0/23", "2001:db8::/33", "2001:db8::/8", "::ffff:1.2.3.0/120", "nope"} {
		if _, _, err := reverseZone(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if got := reverseName(netip.MustParseAddr("203.0.113.5")); got != "5.113.0.203.in-addr.arpa" {
		t.Errorf("v4 name %q", got)
	}
	if got := reverseName(netip.MustParseAddr("2001:db8::1")); got != "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa" {
		t.Errorf("v6 name %q", got)
	}
}

func TestHostAccessDenies(t *testing.T) {
	rules := []hostAccessRule{
		{Service: "ssh", Address: "198.51.100.7/32", Action: "allow"},
		{Service: "all", Address: "198.51.100.0/24", Action: "deny"},
	}
	if hostAccessDenies(rules, "ssh", netip.MustParseAddr("198.51.100.7")) {
		t.Error("allowed address denied for ssh")
	}
	if !hostAccessDenies(rules, "panel", netip.MustParseAddr("198.51.100.7")) {
		t.Error("panel should be denied")
	}
	if hostAccessDenies(rules, "panel", netip.MustParseAddr("192.0.2.1")) {
		t.Error("unmatched address denied")
	}
}

func TestParseHostPrefix(t *testing.T) {
	good := map[string]string{"192.0.2.1": "192.0.2.1/32", "192.0.2.9/24": "192.0.2.0/24", "::ffff:192.0.2.0/120": "192.0.2.0/24", "2001:db8::/32": "2001:db8::/32"}
	for in, want := range good {
		if p, ok := parseHostPrefix(in); !ok || p.String() != want {
			t.Errorf("%s: %v %v, want %s", in, p, ok, want)
		}
	}
	for _, bad := range []string{"::ffff:0:0/90", "::ffff:0:0/95", "fe80::1%eth0", "nope"} {
		if p, ok := parseHostPrefix(bad); ok {
			t.Errorf("%s accepted as %v", bad, p)
		}
	}
}
