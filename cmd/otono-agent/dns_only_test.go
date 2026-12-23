package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDNSOnlyDenied(t *testing.T) {
	old := dnsOnlyMark
	dnsOnlyMark = filepath.Join(t.TempDir(), "dns-only")
	defer func() { dnsOnlyMark = old }()
	if err := dnsOnlyDenied("site.apply"); err != nil {
		t.Errorf("a server for accounts: %v", err)
	}
	if err := os.WriteFile(dnsOnlyMark, nil, 0644); err != nil {
		t.Fatal(err)
	}
	for op, allowed := range map[string]bool{"site.apply": false, "account.create": false, "dns.apply": false, "dns.cluster.follow": true, "node.ping": true} {
		if (dnsOnlyDenied(op) == nil) != allowed {
			t.Errorf("%s: allowed is not %v", op, allowed)
		}
	}
}
