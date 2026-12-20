package api

import (
	"strings"
	"testing"
)

// A premium plugin's baseline findings offer the trust action; the version finding names a
// folder, so it must never offer quarantine.
func TestDetectionActionsPluginBaseline(t *testing.T) {
	for _, rule := range []string{"plugin-version-changed", "plugin-unverified"} {
		if got := strings.Join(detectionActions(detectionFinding{Kind: "file", Rule: rule, AccountID: 1}), ","); got != "trust-baseline" {
			t.Errorf("%s actions = %q", rule, got)
		}
	}
	got := strings.Join(detectionActions(detectionFinding{Kind: "file", Rule: "plugin-changed", AccountID: 1}), ",")
	if got != "quarantine,restore,trust-baseline" {
		t.Errorf("plugin-changed actions = %q", got)
	}
	if got := detectionActions(detectionFinding{Kind: "file", Rule: "plugin-too-large", AccountID: 1}); len(got) != 0 {
		t.Errorf("plugin-too-large actions = %v", got)
	}
	got = strings.Join(detectionActions(detectionFinding{Kind: "file", Rule: "wp-modified", AccountID: 1}), ",")
	if got != "quarantine,restore" {
		t.Errorf("wp-modified actions = %q", got)
	}
}
