package main

import (
	"strings"
	"testing"
)

func TestMailboxNames(t *testing.T) {
	for _, good := range []string{"info", "a", "john.smith", "j.r.r_t", "no-reply", "2024", "a--b.c", strings.Repeat("a", 200)} {
		if !mailboxLocalRE.MatchString(good) || !mailLocalRE.MatchString(good) {
			t.Errorf("refused %q", good)
		}
	}
	for _, bad := range []string{"", ".", "..", ".a", "a.", "a..b", "-a", "a-", "a.-b", "a+b", "a%u", "a/b", "a b", "a:b", "A", "a\nb", "a\n"} {
		if mailboxLocalRE.MatchString(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}
