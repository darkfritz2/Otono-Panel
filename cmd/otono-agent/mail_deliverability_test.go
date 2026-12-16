package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestPublicAddr(t *testing.T) {
	for s, want := range map[string]bool{"8.8.8.8": true, "2a00:1450:4001::1b": true, "127.0.0.1": false, "10.0.0.1": false, "192.168.1.1": false, "169.254.169.254": false,
		"100.64.1.1": false, "0.1.2.3": false, "::1": false, "fe80::1": false, "fc00::1": false, "::ffff:127.0.0.1": false, "203.0.113.5": false, "224.0.0.1": false} {
		if publicAddr(netip.MustParseAddr(s)) != want {
			t.Errorf("%s: want %v", s, want)
		}
	}
	// The guard runs at dial time: a name resolving to loopback is refused too.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := guardedDialer(time.Second, "25").DialContext(ctx, "tcp", "localhost:25"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("localhost dialled: %v", err)
	}
	if _, err := guardedDialer(time.Second, "25").DialContext(ctx, "tcp", "8.8.8.8:22"); err == nil || !strings.Contains(err.Error(), "port") {
		t.Errorf("port 22 dialled: %v", err)
	}
}

func TestSPFCIDR(t *testing.T) {
	a4, a6 := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::1")
	cases := []struct {
		a        netip.Addr
		ip, cidr string
		want     bool
	}{
		{a4, "192.0.2.10", "", true}, {a4, "192.0.2.11", "", false}, {a4, "192.0.2.200", "/24", true},
		{a4, "192.0.3.1", "/24", false}, {a4, "192.0.2.99", "/24//64", true}, {a6, "2001:db8::ffff", "//64", true},
		{a6, "2001:db8:1::1", "/24//64", false}, {a4, "2001:db8::1", "", false},
	}
	for _, c := range cases {
		if spfCIDR(c.a, netip.MustParseAddr(c.ip), c.cidr) != c.want {
			t.Errorf("%v %s %s: want %v", c.a, c.ip, c.cidr, c.want)
		}
	}
}

func TestDKIMKey(t *testing.T) {
	k2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	k1024, _ := rsa.GenerateKey(rand.Reader, 1024)
	der := func(k *rsa.PrivateKey) string {
		b, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		return base64.StdEncoding.EncodeToString(b)
	}
	ed, _, _ := ed25519.GenerateKey(rand.Reader)
	for rec, want := range map[string]string{
		"v=DKIM1; k=rsa; p=" + der(k2048):                                "pass",
		"v=DKIM1; k=rsa; p=" + der(k1024):                                "warn",
		"v=DKIM1; t=y; p=" + der(k2048):                                  "warn",
		"v=DKIM1; p=":                                                    "warn",
		"v=DKIM1; p=!!notbase64":                                         "fail",
		"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(ed): "pass",
		"v=DKIM1; h=sha1; p=" + der(k2048):                               "warn",
	} {
		if st, ev, _ := dkimKey(rec); st != want {
			t.Errorf("%.40s: %s (%s), want %s", rec, st, ev, want)
		}
	}
	if dkimTag("v=DKIM1; p=AB CD ;k=rsa", "p") != "ABCD" {
		t.Error("dkimTag")
	}
}

func TestReverseName(t *testing.T) {
	if reverseName(netip.MustParseAddr("192.0.2.10")) != "10.2.0.192" {
		t.Error("v4")
	}
	if got := reverseName(netip.MustParseAddr("2001:db8::1")); !strings.HasPrefix(got, "1.0.0.0.") || !strings.HasSuffix(got, ".8.b.d.0.1.0.0.2") {
		t.Errorf("v6 %s", got)
	}
	if clean("a\x1b[31mb\nc", 100) != "a [31mb\nc" {
		t.Error("clean")
	}
}

func TestMailDeliveryInput(t *testing.T) {
	acct := map[string]bool{"mine.test": true}
	for _, p := range []map[string]any{
		{"target": "x@other.test"},                 // not the account's
		{"target": "mine.test", "ip": "192.0.2.1"}, // an account cannot pick the IP
		{"target": "bad domain"},
		{"target": "mine.test", "selector": "a;b"},
	} {
		if _, err := mailDelivery(p, acct); err == nil {
			t.Errorf("accepted %v", p)
		}
	}
}
