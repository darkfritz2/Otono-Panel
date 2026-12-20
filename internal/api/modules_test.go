package api

import "testing"

func TestStackModulesOff(t *testing.T) {
	cases := []struct {
		stack string
		off   []string
		on    []string
	}{
		{"nginx_apache", []string{"lscache"}, []string{"nginx_cache", "web_disk", "ip_blocker"}},
		{"apache", []string{"nginx_cache", "web_disk", "lscache"}, []string{"ip_blocker"}},
		{"lsws", []string{"nginx_cache", "web_disk"}, []string{"ip_blocker", "lscache"}},
		{"openlitespeed", []string{"nginx_cache", "web_disk", "ip_blocker"}, []string{"lscache"}},
	}
	for _, c := range cases {
		got := stackModulesOff(c.stack)
		for _, k := range c.off {
			if got[k] == "" {
				t.Errorf("%s: %s should be off", c.stack, k)
			}
		}
		for _, k := range c.on {
			if got[k] != "" {
				t.Errorf("%s: %s should be on, got %q", c.stack, k, got[k])
			}
		}
	}
}
