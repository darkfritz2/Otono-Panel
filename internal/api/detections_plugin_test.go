package api

import (
	"strings"
	"testing"
)

// A premium plugin's baseline findings offer the trust action; the version finding names a
// folder, so it must never offer quarantine.
func TestDetectionActionsPluginBaseline(t *testing.T) {
	got := strings.Join(detectionActions(detectionFinding{Kind: "file", Rule: "plugin-version-changed", AccountID: 1}), ",")
	if got != "trust-baseline" {
		t.Errorf("plugin-version-changed actions = %q", got)
	}
	got = strings.Join(detectionActions(detectionFinding{Kind: "file", Rule: "plugin-changed", AccountID: 1}), ",")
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
