package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// The signed message and keys of RFC 8463, Appendix A.
const rfc8463Message = "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;\r\n" +
	" d=football.example.com; i=@football.example.com;\r\n" +
	" q=dns/txt; s=brisbane; t=1528637909; h=from : to :\r\n" +
	" subject : date : message-id : from : subject : date;\r\n" +
	" bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n" +
	" b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus\r\n" +
	" Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==\r\n" +
	"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;\r\n" +
	" d=football.example.com; i=@football.example.com;\r\n" +
	" q=dns/txt; s=test; t=1528637909; h=from : to : subject :\r\n" +
	" date : message-id : from : subject : date;\r\n" +
	" bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n" +
	" b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3\r\n" +
	" DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz\r\n" +
	" dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=\r\n" +
	"From: Joe SixPack <joe@football.example.com>\r\n" +
	"To: Suzie Q <suzie@shopping.example.net>\r\n" +
	"Subject: Is dinner ready?\r\n" +
	"Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n" +
	"Message-ID: <20030712040037.46341.5F8J@football.example.com>\r\n" +
	"\r\n" +
	"Hi.\r\n" +
	"\r\n" +
	"We lost the game.  Are you hungry yet?\r\n" +
	"\r\n" +
	"Joe.\r\n" +
	"\r\n"

func rfc8463Keys(t *testing.T) {
	old := dkimLookupTXT
	t.Cleanup(func() { dkimLookupTXT = old })
	dkimLookupTXT = func(_ context.Context, name string) ([]string, error) {
		switch name {
		case "brisbane._domainkey.football.example.com":
			return []string{"v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="}, nil
		case "test._domainkey.football.example.com":
			return []string{"v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWR",
				"iGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutAC",
				"DfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3",
				"Ip3G+2kryOTIKT+l/K4w3QIDAQAB"}, nil
		}
		return nil, errors.New("unexpected lookup " + name)
	}
}

func TestDKIMRFC8463(t *testing.T) {
	rfc8463Keys(t)
	for _, msg := range []string{rfc8463Message, strings.ReplaceAll(rfc8463Message, "\r\n", "\n")} {
		results := dkimVerifyAll(context.Background(), msg)
		if len(results) != 2 {
			t.Fatalf("got %d results", len(results))
		}
		for i, r := range results {
			if r.err != nil || r.domain != "football.example.com" {
				t.Errorf("signature %d: %v (%s)", i, r.err, r.domain)
			}
		}
	}
	changed := strings.Replace(rfc8463Message, "hungry", "Hungry", 1)
	for i, r := range dkimVerifyAll(context.Background(), changed) {
		if r.err == nil {
			t.Errorf("signature %d verified a changed body", i)
		}
	}
	forged := strings.Replace(rfc8463Message, "Subject: Is dinner ready?", "Subject: Pay now", 1)
	for i, r := range dkimVerifyAll(context.Background(), forged) {
		if r.err == nil {
			t.Errorf("signature %d verified a changed subject", i)
		}
	}
}

func TestReceivedAndAlignment(t *testing.T) {
	m := receivedFromRE.FindStringSubmatch("from mail-a.example.org (mail-a.example.org [192.0.2.7]) by panel.example.net (Postfix) with ESMTPS id 4X; Wed")
	if m == nil || m[1] != "mail-a.example.org" || m[2] != "mail-a.example.org" || m[3] != "192.0.2.7" {
		t.Fatalf("received: %q", m)
	}
	if m := receivedFromRE.FindStringSubmatch("from [10.0.0.1] (unknown [IPv6:2001:db8::1]) by x"); m == nil || m[2] != "unknown" || m[3] != "2001:db8::1" {
		t.Fatalf("received v6: %q", m)
	}
	cases := []struct {
		a, b, mode string
		want       bool
	}{
		{"mail.example.co.uk", "example.co.uk", "r", true},
		{"mail.example.co.uk", "example.co.uk", "s", false},
		{"example.com", "example.com", "s", true},
		{"example.com", "example.net", "r", false},
		{"", "example.com", "r", false},
	}
	for _, c := range cases {
		if got := dmarcAligned(c.a, c.b, c.mode); got != c.want {
			t.Errorf("dmarcAligned(%s, %s, %s) = %v", c.a, c.b, c.mode, got)
		}
	}
}

func TestAuthPolicyInherits(t *testing.T) {
	yes := true
	cfg := scanConfig{Default: scanPolicy{DMARCAction: "quarantine"}, Domains: map[string]scanPolicy{"a.test": {SPFAction: "junk", SPFSoftfail: &yes}}}
	e := effectivePolicy(cfg, "a.test")
	if e.DMARCAction != "quarantine" || e.SPFAction != "junk" || !e.SPFSoftfail || e.RDNSAction != "off" || !e.DMARCPolicy {
		t.Fatalf("effective: %+v", e)
	}
	if !authChecksOn(e) || authChecksOn(effectivePolicy(scanConfig{}, "x")) {
		t.Error("authChecksOn")
	}
	if validScanPolicy(scanPolicy{SPFAction: "bounce"}) == nil {
		t.Error("bad action accepted")
	}
}
