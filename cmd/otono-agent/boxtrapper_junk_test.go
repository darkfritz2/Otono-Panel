package main

import (
	"os"
	"testing"
)

// The Junk rule stays while any domain uses BoxTrapper, not only while mail filtering is on.
func TestBoxtrapperNeedsJunkRule(t *testing.T) {
	old := boxtrapperConfDir
	boxtrapperConfDir = t.TempDir()
	defer func() { boxtrapperConfDir = old }()
	if err := os.WriteFile(boxtrapperWhitelistPath("a.test"), []byte("x@b.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if boxtrapperOn() {
		t.Error("a whitelist alone turns BoxTrapper on")
	}
	for _, d := range []string{"a.test", "b.test"} {
		if err := os.WriteFile(boxtrapperFlag(d), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if !boxtrapperEnabled("a.test") || boxtrapperEnabled("c.test") || !junkMarkOn() {
		t.Error("a domain with BoxTrapper is not seen")
	}
	_ = os.Remove(boxtrapperFlag("a.test"))
	if !boxtrapperOn() {
		t.Error("the other domain still needs the rule")
	}
	_ = os.Remove(boxtrapperFlag("b.test"))
	if boxtrapperOn() {
		t.Error("no domain uses BoxTrapper any more")
	}
}
