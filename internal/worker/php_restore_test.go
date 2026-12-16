package worker

import "testing"

func TestNearestPHP(t *testing.T) {
	installed := []string{"8.3", "7.4", "8.1", "8.10"}
	for _, c := range []struct{ want, got string }{
		{"7.4", "7.4"},  // installed
		{"7.3", "7.4"},  // lowest above
		{"8.0", "8.1"},  // lowest above, not the highest
		{"8.4", "8.10"}, // 8.10 is above 8.4: numbers, not text
		{"8.11", "8.10"},
		{"9.0", "8.10"}, // none above: the highest
	} {
		if got := nearestPHP(c.want, installed); got != c.got {
			t.Errorf("nearestPHP(%q) = %q, want %q", c.want, got, c.got)
		}
	}
	if got := nearestPHP("7.4", nil); got == "" {
		t.Error("no versions installed: want the system version")
	}
}
