package main

import "testing"

// A service that is off on purpose is not shown as down; one that should run is.
func TestServiceUsed(t *testing.T) {
	for _, c := range []struct {
		unit, active, file string
		csf, want          bool
	}{
		{"nginx", "inactive", "masked", false, false},
		{"nginx", "inactive", "disabled", false, false},
		{"nginx", "failed", "disabled", false, true},
		{"httpd", "inactive", "enabled", false, true},
		{"httpd", "active", "disabled", false, true},
		{"firewalld", "inactive", "masked", true, false},
		{"firewalld", "inactive", "disabled", false, true}, // no firewall at all: show it
		{"csf", "inactive", "enabled", true, true},
		{"csf", "inactive", "disabled", false, false},
		{"lfd", "inactive", "disabled", false, false},
	} {
		if got := serviceUsed(c.unit, c.active, c.file, c.csf); got != c.want {
			t.Errorf("%s %s %s csf=%v: %v, want %v", c.unit, c.active, c.file, c.csf, got, c.want)
		}
	}
}
