package store

import "testing"

func TestTweakRegistry(t *testing.T) {
	seen := map[string]bool{}
	for _, tw := range Tweaks {
		if seen[tw.Key] {
			t.Errorf("%s: duplicate key", tw.Key)
		}
		seen[tw.Key] = true
		if tw.Label == "" || tw.Tab == "" {
			t.Errorf("%s: label and tab are required", tw.Key)
		}
		if tw.Kind == "link" {
			if tw.Route == "" {
				t.Errorf("%s: link without a route", tw.Key)
			}
			continue
		}
		// A setting nobody reads is a fake control.
		if tw.Reader == "" {
			t.Errorf("%s: no reader", tw.Key)
		}
		if _, err := ValidateTweak(tw.Key, jsonForm(tw.Default)); err != nil {
			t.Errorf("%s: default fails its own validation: %v", tw.Key, err)
		}
	}
}

func jsonForm(v any) any {
	if n, ok := v.(int); ok {
		return float64(n)
	}
	return v
}

func TestValidateTweak(t *testing.T) {
	bad := []struct {
		key   string
		value any
	}{
		{"dns.spf_new_zones", "yes"},
		{"mail.dmarc_policy", "drop"},
		{"mail.mailbox_default_quota_mb", float64(-1)},
		{"mail.mailbox_default_quota_mb", 1.5},
		{"ui.logout_redirect_url", "javascript:alert(1)"},
		{"ui.logout_redirect_url", "//evil.example"},
		{"link.backups", true},
		{"ui.design", "<x>"},
		{"no.such.key", true},
	}
	for _, c := range bad {
		if _, err := ValidateTweak(c.key, c.value); err == nil {
			t.Errorf("%s=%v: accepted", c.key, c.value)
		}
	}
	good := []struct {
		key   string
		value any
	}{
		{"ui.logout_redirect_url", "https://example.com/bye"},
		{"ui.logout_redirect_url", ""},
		{"accounts.default_shell", "jailed"},
		{"packages.default_disk_mb", float64(0)},
	}
	for _, c := range good {
		if _, err := ValidateTweak(c.key, c.value); err != nil {
			t.Errorf("%s=%v: %v", c.key, c.value, err)
		}
	}
}
