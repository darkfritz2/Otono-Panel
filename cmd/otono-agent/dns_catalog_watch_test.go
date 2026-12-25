package main

import (
	"os"
	"slices"
	"testing"
	"time"
)

func TestCatalogWatch(t *testing.T) {
	text := "x.otono-cluster. 300 IN SOA\tinvalid. invalid. 1 600 120 604800 300\n" +
		"version.x.otono-cluster. 300 IN TXT \"2\"\n" +
		"b37045ebe96712aa9580827106c7e08fa77943f1.zones.x.otono-cluster. 300 IN PTR\tMoved.test.\n" +
		"1c243461f87dff4e9c3cf576107dfb017cf8cc1a.zones.x.otono-cluster. 300 IN PTR\t-bad.\n"
	if got := catalogMembers(text); !slices.Equal(got, []string{"moved.test"}) {
		t.Errorf("members: %q", got)
	}
	before := map[string][]string{"old": {"moved.test", "deleted.test", "stays.test"}, "new": {"moved.test"}}
	after := map[string][]string{"old": {"stays.test"}, "new": {"moved.test", "added.test"}}
	if got := leftCatalog(before, after); !slices.Equal(got, []string{"moved.test"}) {
		t.Errorf("at risk: %q", got)
	}
	// A server that is no longer followed drops its whole list.
	if got := leftCatalog(before, map[string][]string{"new": {"moved.test"}}); !slices.Equal(got, []string{"moved.test"}) {
		t.Errorf("at risk without the old server: %q", got)
	}
	if got := leftCatalog(nil, after); len(got) != 0 {
		t.Errorf("first look: %q", got)
	}
	if got := newInCatalog(before, after); !slices.Equal(got, []string{"added.test"}) {
		t.Errorf("new: %q", got)
	}
	if got := newInCatalog(nil, after); len(got) != 0 {
		t.Errorf("new at the first look: %q", got)
	}
}

func TestSameLinesAndRates(t *testing.T) {
	if !sameLines("a\nb\n", "b\na\n") || sameLines("a\nb\n", "a\nb;\n") || sameLines("a\n", "a\na\n") {
		t.Error("sameLines")
	}
	if got := followRates("", "options { serial-query-rate 50; };"); got != "transfers-per-ns 5;\n" {
		t.Errorf("rates: %q", got)
	}
	both := followRates("", "")
	if got := followRates(both, "options { "+both+" };"); got != both {
		t.Errorf("our own rates are dropped the second time: %q", got)
	}
}

// TestCatalogWatchLive runs the watch for that long on a name server that follows two others, while a
// zone is put on both and taken off the first by hand: CATALOG_WATCH=50s.
func TestCatalogWatchLive(t *testing.T) {
	d, err := time.ParseDuration(os.Getenv("CATALOG_WATCH"))
	if err != nil {
		t.Skip("CATALOG_WATCH not set")
	}
	go catalogWatch()
	time.Sleep(d)
}
