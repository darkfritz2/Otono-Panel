package main

import (
	"strings"
	"testing"
	"time"
)

func TestPMASSOExpired(t *testing.T) {
	now := time.Unix(0x67000000, 0) // lifetime one hour
	for _, c := range []struct {
		user string
		want bool
	}{
		{"otono_sso_66ffe000_0a1b2c3d", true},    // 2h16m old
		{"otono_sso_66fff800_0a1b2c3d", false},   // 34m old
		{"otono_sso_66ffe000_0a1b2c3", false},    // not a name pmaSSO makes
		{"otono_sso_66ffe000_zzzzzzzz", false},   // not hex
		{"otono_sso_66ffe000_0a1b2c3d_x", false}, // extra part
		{"mau_sso_66ffe000_0a1b2c3d", false},
		{"root", false},
	} {
		if got := pmaSSOExpired(c.user, now); got != c.want {
			t.Errorf("pmaSSOExpired(%q) = %v, want %v", c.user, got, c.want)
		}
	}
}

func TestPMAWithBlock(t *testing.T) {
	base := "<?php\n$cfg['Servers'][$i]['auth_type'] = 'cookie';\n"
	once, _ := pmaWithBlock(base)
	if !strings.HasSuffix(once, pmaConfigBlock) || !strings.HasPrefix(once, base) {
		t.Fatalf("block not appended:\n%s", once)
	}
	if again, _ := pmaWithBlock(once); again != once {
		t.Fatalf("not idempotent:\n%s", again)
	}
	closed, _ := pmaWithBlock(base + "?>\n")
	if !strings.HasSuffix(closed, pmaConfigBlock+"?>\n") {
		t.Fatalf("block not before ?>:\n%s", closed)
	}
	if again, _ := pmaWithBlock(closed); strings.Count(again, pmaBlockStart) != 1 {
		t.Fatal("block doubled")
	}
	if _, ok := pmaWithBlock(base + pmaBlockStart + "\n$x = 1;\n"); ok {
		t.Fatal("a block without its end marker was rewritten")
	}
}
