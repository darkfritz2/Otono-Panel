package main

import (
	"strings"
	"testing"
)

const clusterTestConf = `key "otono-a_test" { algorithm hmac-sha256; secret "x"; };
zone "b.test" { type master; file "/var/named/otono/b.test.zone"; };
zone "a.test" { type master; file "/var/named/otono/a.test.zone"; allow-update { key "otono-a_test"; }; };
`

func TestClusterZonesConf(t *testing.T) {
	c := dnsCluster{Catalog: "host.test.otono-cluster", Secret: "c2VjcmV0", Peers: []string{"192.0.2.5 53", "2001:db8::5 54"}, Public: true}
	with, zones := clusterZonesConf(clusterTestConf, c)
	if strings.Join(zones, " ") != "a.test b.test" {
		t.Errorf("zones: %v", zones)
	}
	for _, want := range []string{
		`key "host.test.otono-cluster" { algorithm hmac-sha256; secret "c2VjcmV0"; };`,
		`zone "b.test" { /*otono-access*/ allow-query { any; }; allow-transfer { key "host.test.otono-cluster"; }; also-notify { 192.0.2.5 port 53 key "host.test.otono-cluster"; 2001:db8::5 port 54 key "host.test.otono-cluster"; }; /*end*/ type master;`,
		`zone "host.test.otono-cluster" { type master; file "` + catalogZoneFile + `"; allow-query { key`,
	} {
		if strings.Count(with, want) != 1 {
			t.Errorf("want once: %s\nin:\n%s", want, with)
		}
	}
	if again, _ := clusterZonesConf(with, c); again != with {
		t.Errorf("a second pass changes the file:\n%s", again)
	}
	// The agent's start rewrites update clauses; it must not see a change each time.
	if same, _ := rewriteAcmeConf(with, "", ""); same != with {
		t.Errorf("rewriteAcmeConf changes the file:\n%s", same)
	}
	// An ACME run and its end keep the clause and the DDNS grant.
	acme, _ := rewriteAcmeConf(with, "a.test", `key "otono-acme.a.test" { x };`)
	if back, _ := rewriteAcmeConf(acme, "a.test", ""); back != with || acme == with {
		t.Errorf("after an ACME run:\n%s", back)
	}
	c.Peers, c.Public = nil, false
	without, _ := clusterZonesConf(with, c)
	if strings.Contains(without, "otono-cluster") || strings.Count(without, "allow-transfer { none; };") != 2 || strings.Contains(without, "allow-query") {
		t.Errorf("without peers:\n%s", without)
	}
}

func TestClusterPeer(t *testing.T) {
	for raw, want := range map[string]string{"192.0.2.1": "192.0.2.1:53", " 192.0.2.1:54 ": "192.0.2.1:54", "2001:db8::1": "[2001:db8::1]:53", "[2001:db8::1]:5": "[2001:db8::1]:5",
		"ns1.test": "", "ns1.test:53": "", "192.0.2.1; };": "", "0.0.0.0": "", "fe80::1%eth0": "", "192.0.2.1:0": "", "": ""} {
		got, err := clusterPeer(raw)
		if (err != nil) != (want == "") || err == nil && got.String() != want {
			t.Errorf("%q: got %v %v, want %q", raw, got, err, want)
		}
	}
}

func TestNamedConfChecks(t *testing.T) {
	stock := "options {\n\tlisten-on port 53 { 127.0.0.1; };\n\tlisten-on-v6 port 53 { ::1; };\n\tallow-query     { localhost; };\n\trecursion yes;\n};\n"
	if !namedLocalOnly(stock) || namedLocalOnly(namedListenRE.ReplaceAllString(stock, "$1{ any; };")) || namedLocalOnly("options { };") {
		t.Error("namedLocalOnly")
	}
	for conf, open := range map[string]bool{
		"options {\n\trecursion yes;\n\tallow-query {\n\t\t\"any\";\n\t};\n};\n":                                            true,
		"options {\n\tallow-query {\n\t\t\"localhost\";\n\t};\n};\nzone \"a\" {\n\tallow-query {\n\t\t\"any\";\n\t};\n};\n": false,
		stock:                                  false,
		"\tallow-query { any; };\n":            true,
		"\tallow-query { localhost; any; };\n": true,
		"\tallow-query { any; };\n\tallow-recursion { localhost; };\n": false,
		"\tallow-query { any; };\n\trecursion no;\n":                   false,
		"\tallow-query { localhost; };\n\tallow-recursion { any; };\n": true,
		"options { directory \"/var/named\"; };\n":                     false,
	} {
		if openResolver(conf) != open {
			t.Errorf("openResolver(%q) is not %v", conf, open)
		}
	}
}

func TestCatalogZone(t *testing.T) {
	zone := catalogZone([]string{"a.test"}, 7)
	if !strings.Contains(zone, ".zones IN PTR a.test.\n") || catalogSerialRE.FindStringSubmatch(zone)[1] != "7" {
		t.Error(zone)
	}
}

// Two servers with the same host name must not share a catalog name, and a renamed catalog takes its
// old key out of the configuration.
func TestCatalogName(t *testing.T) {
	a, b := catalogName("localhost.localdomain", []byte("one")), catalogName("localhost.localdomain", []byte("two"))
	if a == b || !catalogNameRE.MatchString(a) || !catalogNameRE.MatchString(b) || strings.HasPrefix(a, "localhost.") {
		t.Errorf("%s, %s", a, b)
	}
	c := dnsCluster{Catalog: "localhost.localdomain.otono-cluster", Secret: "b2xk", Peers: []string{"192.0.2.5 53"}, Public: true}
	conf, _ := clusterZonesConf(`zone "a.test" { type master; file "/var/named/otono/a.test.zone"; };`+"\n", c)
	c.Catalog, c.Secret = a, "bmV3"
	conf, _ = clusterZonesConf(conf, c)
	if strings.Contains(conf, `"localhost.localdomain.otono-cluster"`) || strings.Contains(conf, "b2xk") || strings.Count(conf, "\nkey ")+strings.Count(conf[:4], "key ") != 1 {
		t.Errorf("old key left:\n%s", conf)
	}
}
