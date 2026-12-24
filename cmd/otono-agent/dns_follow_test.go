package main

import (
	"strings"
	"testing"
)

func TestDNSFollow(t *testing.T) {
	secret := strings.Repeat("A", 43) + "="
	source := func(catalog, secret, address string) []any {
		return []any{map[string]any{"catalog": catalog, "secret": secret, "address": address}}
	}
	for _, bad := range [][]any{
		source(`x";};.otono-cluster`, secret, "192.0.2.1"), source("a.test", secret, "192.0.2.1"),
		source("a.test.otono-cluster", `"; };`, "192.0.2.1"), source("a.test.otono-cluster", secret, "192.0.2.1; };"),
		source("a.test.otono-cluster", secret, "fe80::1%eth0"),
	} {
		if _, err := followSources(bad, ""); err == nil {
			t.Errorf("accepted: %v", bad)
		}
	}
	got, err := followSources(source("a.test.otono-cluster", secret, "192.0.2.1"), "a.test.otono-cluster")
	if err != nil || len(got) != 0 {
		t.Errorf("a server follows itself: %v, %v", got, err)
	}
	got, _ = followSources(source("a.test.otono-cluster", secret, "192.0.2.1"), "b.test.otono-cluster")
	options, zones := followConf(got)
	if !strings.Contains(options, `zone "a.test.otono-cluster" default-primaries { 192.0.2.1 key "a.test.otono-cluster"; }`) || !strings.Contains(zones, "type secondary") {
		t.Errorf("%s%s", options, zones)
	}
	_, both := followConf(append(got, followSource{"c.test.otono-cluster", secret, "192.0.2.3"}))
	if followAction(zones, both) != "reload" || followAction("", zones) != "reload" || followAction(both, zones) != "restart" || followAction(zones, "") != "restart" {
		t.Error("named is reloaded when a server is dropped, or restarted when none is")
	}
	kept := keepFollowed([]followSource{{"c.test.otono-cluster", secret, "192.0.2.3"}}, zones)
	if len(kept) != 2 || kept[1] != got[0] {
		t.Errorf("a partial list drops a server that was followed: %v", kept)
	}
	if kept = keepFollowed([]followSource{{"c.test.otono-cluster", secret, "192.0.2.1"}}, zones); len(kept) != 1 {
		t.Errorf("the list of a server that was installed again stays: %v", kept)
	}
	conf, err := followIncludes("// options {\noptions {\n\tdirectory \"/var/named\";\n};\n")
	if err != nil || !strings.HasPrefix(conf, "// options {\noptions {\n\tinclude \""+followOptions+"\";\n\tdirectory") || !strings.HasSuffix(conf, "};\ninclude \""+followZones+"\";\n") {
		t.Errorf("%v\n%s", err, conf)
	}
	if again, _ := followIncludes(conf); again != conf {
		t.Errorf("included twice:\n%s", again)
	}
}

func TestZoneLoadedFrom(t *testing.T) {
	status := "name: a.test\ntype: primary\nfiles: /var/named/otono/a.test.zone\nserial: 3\n"
	if !zoneLoadedFrom(status, "/var/named/otono/a.test.zone") {
		t.Error("the removed zone is not recognised")
	}
	if zoneLoadedFrom("name: a.test\ntype: secondary\nfiles: slaves/__catz__x_a.test.db\n", "/var/named/otono/a.test.zone") {
		t.Error("the copy from another server is taken for the removed zone")
	}
}
