package api

import (
	"fmt"
	"testing"
)

func TestStarterRecords(t *testing.T) {
	names := func(ns ...string) string {
		out := ""
		for _, r := range starterRecords("example.com", "192.0.2.1", ns)[:len(ns)+1] {
			out += fmt.Sprint(r[0], " ", r[1], " ", r[2], ";")
		}
		return out
	}
	if got, want := names("ns1.host.net", "ns2.host.net"), "@ NS ns1.host.net;@ NS ns2.host.net;@ A 192.0.2.1;"; got != want {
		t.Errorf("outside name servers: got %s want %s", got, want)
	}
	// Inside the domain, they need their address in the zone.
	if got, want := names("ns1.example.com"), "@ NS ns1.example.com;ns1 A 192.0.2.1;"; got != want {
		t.Errorf("inside name server: got %s want %s", got, want)
	}
	if got, want := names("ns1.notexample.com"), "@ NS ns1.notexample.com;@ A 192.0.2.1;"; got != want {
		t.Errorf("a longer name is not inside: got %s want %s", got, want)
	}
}
