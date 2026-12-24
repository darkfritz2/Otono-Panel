package main

import "testing"

func TestRewriteZoneUpdate(t *testing.T) {
	const base = `zone "ex.com" { type master; file "/var/named/otono/ex.com.zone";`
	const dnssec = ` dnssec-policy default; inline-signing yes; key-directory "/var/named/otono";`
	const acme = ` update-policy { grant otono-acme.ex.com name _acme-challenge.ex.com. TXT; grant otono-acme.ex.com name _acme-challenge.www.ex.com. TXT; };`
	const both = ` update-policy { grant otono-ex_com zonesub ANY; grant otono-acme.ex.com name _acme-challenge.ex.com. TXT; grant otono-acme.ex.com name _acme-challenge.www.ex.com. TXT; };`
	cases := []struct {
		in   string
		acme bool
		want string
	}{
		{base + ` allow-update { 127.0.0.1; }; };`, false, base + ` };`},
		{base + ` allow-update { 127.0.0.1; }; };`, true, base + acme + ` };`},
		{base + ` allow-update { 127.0.0.1; key "otono-ex_com"; }; };`, false, base + ` allow-update { key "otono-ex_com"; }; };`},
		{base + ` allow-update { 127.0.0.1; key "otono-ex_com"; }; };`, true, base + both + ` };`},
		{base + dnssec + ` allow-update { 127.0.0.1; }; };`, true, base + dnssec + acme + ` };`},
		{base + ` };`, true, base + acme + ` };`},
	}
	for _, c := range cases {
		got := rewriteZoneUpdate(c.in, "ex.com", c.acme)
		if got != c.want {
			t.Fatalf("rewrite %q:\n got %q\nwant %q", c.in, got, c.want)
		}
		if again := rewriteZoneUpdate(got, "ex.com", c.acme); again != got {
			t.Fatalf("not idempotent: %q", again)
		}
	}
}

func TestRewriteAcmeConf(t *testing.T) {
	const ex = `zone "ex.com" { type master; file "/var/named/otono/ex.com.zone"; };`
	const other = `zone "ex.com.au" { type master; file "/var/named/otono/ex.com.au.zone"; allow-update { 127.0.0.1; }; };`
	const otherFixed = `zone "ex.com.au" { type master; file "/var/named/otono/ex.com.au.zone"; };`
	const key = `key "otono-acme.ex.com" { algorithm hmac-sha256; secret "AAAA"; };`
	prepared, found := rewriteAcmeConf(other+"\n"+ex+"\n", "ex.com", key)
	want := other + "\n" + key + "\n" + `zone "ex.com" { type master; file "/var/named/otono/ex.com.zone"; update-policy { grant otono-acme.ex.com name _acme-challenge.ex.com. TXT; grant otono-acme.ex.com name _acme-challenge.www.ex.com. TXT; }; };` + "\n"
	if !found || prepared != want {
		t.Fatalf("prepare:\n got %q\nwant %q", prepared, want)
	}
	if revoked, _ := rewriteAcmeConf(prepared, "ex.com", ""); revoked != other+"\n"+ex+"\n" {
		t.Fatalf("revoke: %q", revoked)
	}
	if secured, _ := rewriteAcmeConf(prepared, "", ""); secured != otherFixed+"\n"+ex+"\n" {
		t.Fatalf("secure: %q", secured)
	}
	if _, found := rewriteAcmeConf(other, "ex.com", key); found {
		t.Fatal("ex.com.au must not match ex.com")
	}
}
