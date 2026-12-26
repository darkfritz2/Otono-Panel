package main

import "testing"

func TestWAFEngine(t *testing.T) {
	for _, c := range []struct {
		payload map[string]any
		rulesOn bool
		want    string
	}{
		{map[string]any{"wafAuto": true, "wafMode": "detection"}, true, "On"},
		{map[string]any{"wafAuto": true}, false, "Off"},
		{map[string]any{"wafEnabled": true, "wafMode": "on"}, false, "On"},
		{map[string]any{"wafEnabled": true, "wafMode": "detection"}, true, "DetectionOnly"},
		{map[string]any{"wafEnabled": false, "wafMode": "on"}, true, "Off"},
		{map[string]any{}, true, "Off"},
	} {
		if got := wafEngine(c.payload, c.rulesOn); got != "SecRuleEngine "+c.want {
			t.Errorf("%v, rules on %v: %s", c.payload, c.rulesOn, got)
		}
	}
}
