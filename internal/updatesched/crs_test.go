package updatesched

import "testing"

func TestCRSNewer(t *testing.T) {
	for _, c := range []struct {
		from, to string
		want     bool
	}{
		{"4.25.2", "4.25.3", true}, {"4.25.9", "4.25.10", true}, {"4.9.0", "4.31.0", true},
		{"4.25.2", "4.25.2", false},
		{"4.31.0", "4.25.2", false}, // LTS chosen after "latest": going back needs a click
		{"", "4.25.2", false}, {"4.25.2", "", false}, {"4.25.2", "4.26", false},
	} {
		if got := crsNewer(c.from, c.to); got != c.want {
			t.Errorf("%q to %q: got %v", c.from, c.to, got)
		}
	}
}
