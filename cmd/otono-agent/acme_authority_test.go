package main

import (
	"os"
	"strings"
	"testing"
)

func TestACMEDirectoryAddress(t *testing.T) {
	for _, ok := range []string{"https://acme.zerossl.com/v2/DV90", "https://dv.acme-v02.api.pki.goog/directory", "https://ca.example.com:443/d"} {
		if _, err := acmeURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "http://ca.example.com/", "https://127.0.0.1/d", "https://[::1]/d", "https://localhost/d", "https://ca.example.com:8443/d", "https://u:p@ca.example.com/", "https://ca.example.com/ --x", "--config", "https://ca.example.com/#a"} {
		// 127.0.0.1 looks like a name to domainRE: the dialer refuses it.
		if _, err := acmeURL(bad); err == nil && bad != "https://127.0.0.1/d" {
			t.Errorf("accepted %q", bad)
		}
	}
	// Refused before anything is sent.
	if err := checkACMEDirectory("https://127.0.0.1/d"); err == nil || !strings.Contains(err.Error(), "not a public address") {
		t.Errorf("loopback: %v", err)
	}
}

func TestACMEEndpoints(t *testing.T) {
	hosts, err := acmeEndpoints([]byte(`{"newNonce":"https://a.example.com/n","newAccount":"https://a.example.com/a","newOrder":"https://b.example.com/o","meta":{"externalAccountRequired":true}}`))
	if err != nil || len(hosts) != 2 || !hosts["b.example.com"] {
		t.Error(hosts, err)
	}
	for _, bad := range []string{"<html>", "{}", "null", `{"newNonce":"https://a.example.com/n","newAccount":"http://10.0.0.1/a","newOrder":"https://a.example.com/o"}`, `{"newNonce":1,"newAccount":2,"newOrder":3}`} {
		if _, err := acmeEndpoints([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestEABConfig(t *testing.T) {
	args, remove, err := eabConfig("kid_1", "-ab_C=")
	if err != nil || len(args) != 2 || args[0] != "--config" {
		t.Fatal(args, err)
	}
	info, err := os.Stat(args[1])
	if err != nil || info.Mode().Perm() != 0600 {
		t.Error(info, err)
	}
	if raw, _ := os.ReadFile(args[1]); string(raw) != "eab-kid = kid_1\neab-hmac-key = -ab_C=\n" {
		t.Errorf("%q", raw)
	}
	remove()
	if fileExists(args[1]) {
		t.Error("the file stays")
	}
	for _, none := range [][2]string{{"", ""}, {"a", ""}, {"", "b"}} {
		if args, _, err := eabConfig(none[0], none[1]); err != nil || args != nil {
			t.Error(none, args, err)
		}
	}
	// The worker recognizes "cannot be used" (certificateError).
	if _, _, err := acmeServerArgsFor(map[string]any{"server": "https://127.0.0.1:9000/directory"}, false, ""); err == nil || !strings.Contains(err.Error(), "the certificate authority https://127.0.0.1:9000/directory cannot be used: ") {
		t.Error(err)
	}
	for _, bad := range [][2]string{{"a\nserver = x", "b"}, {"a", "b c"}} {
		if _, _, err := eabConfig(bad[0], bad[1]); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestSameACMEServer(t *testing.T) {
	le := "# renew_before\n[renewalparams]\naccount = x\nserver = https://acme-v02.api.letsencrypt.org/directory\n"
	zero := "[renewalparams]\nserver = https://acme.zerossl.com/v2/DV90\n"
	for _, c := range []struct {
		renewal, server string
		same            bool
	}{{le, "", true}, {zero, "", false}, {zero, "https://acme.zerossl.com/v2/DV90", true}, {le, "https://acme.zerossl.com/v2/DV90", false}} {
		if sameACMEServer(c.renewal, c.server) != c.same {
			t.Errorf("%+v", c)
		}
	}
}
