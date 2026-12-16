package main

import (
	"slices"
	"testing"
)

func TestHostAccessPanelPorts(t *testing.T) {
	ports := servicePorts("panel")
	if len(ports) != 2 || ports[1] != 2090 || ports[0] <= 0 {
		t.Fatalf("panel ports: %v", ports)
	}
	if all := servicePorts("all"); !slices.Contains(all, ports[0]) || !slices.Contains(all, 2090) {
		t.Errorf("all misses the panel ports: %v", all)
	}
	rule := func(service string) []any {
		return []any{map[string]any{"service": service, "action": "allow", "address": "192.0.2.0/24"}}
	}
	if _, err := parseHostAccessRules(rule("panel")); err != nil {
		t.Errorf("panel refused: %v", err)
	}
	if _, err := parseHostAccessRules(rule("bogus")); err == nil {
		t.Error("unknown service accepted")
	}
}
