package main

import "testing"

func TestMainDomain(t *testing.T) {
	if got := cpMainDomain("BWLIMIT=1\nDNS=Example.com\nDNS1=other.com\n"); got != "example.com" {
		t.Errorf("main domain %q", got)
	}
	if got := cpMainDomain("DNS=bad name;\n"); got != "" {
		t.Errorf("bad main domain accepted: %q", got)
	}
}
