package api

import "testing"

func TestBestTarget(t *testing.T) {
	const gb = 1024
	for name, c := range map[string]struct {
		targets []importTarget
		want    int
	}{
		"alike: the first":             {[]importTarget{{freeMB: 50 * gb, busy: 20}, {freeMB: 50 * gb, busy: 20}}, 0},
		"fewer accounts":               {[]importTarget{{used: 5, freeMB: 50 * gb, busy: 20}, {used: 2, freeMB: 50 * gb, busy: 20}}, 1},
		"more disk outweighs accounts": {[]importTarget{{used: 1, freeMB: 10 * gb, busy: 20}, {used: 3, freeMB: 70 * gb, busy: 20}}, 1},
		"a busy server":                {[]importTarget{{freeMB: 50 * gb, busy: 80}, {used: 1, freeMB: 50 * gb, busy: 10}}, 1},
		"a full disk":                  {[]importTarget{{freeMB: 4 * gb, busy: 1}, {used: 500, freeMB: 6 * gb, busy: 80}}, 1},
		"all full":                     {[]importTarget{{used: 9, freeMB: 4 * gb}, {freeMB: 4 * gb}}, 1},
		"no figures at all: the count": {[]importTarget{{used: 2, freeMB: -1, busy: -1}, {used: 1, freeMB: -1, busy: -1}}, 1},
		"no figures against a small":   {[]importTarget{{used: 3, freeMB: 50 * gb, busy: 20}, {used: 1, freeMB: -1, busy: -1}}, 1},
	} {
		if got := bestTarget(c.targets); got != c.want {
			t.Errorf("%s: server %d", name, got)
		}
	}
	// A list of 80 is spread by room: about three to one.
	targets := []importTarget{{freeMB: 60 * gb, busy: 20}, {freeMB: 20 * gb, busy: 20}}
	for range 80 {
		targets[bestTarget(targets)].used++
	}
	if targets[0].used < 58 || targets[0].used > 62 {
		t.Errorf("spread: %d and %d", targets[0].used, targets[1].used)
	}
}
