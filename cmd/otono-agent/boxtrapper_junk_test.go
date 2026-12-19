package main

import (
	"os"
	"strings"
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

// Also with mail filtering off a sender cannot mark a message for Junk to skip the challenge.
func TestSenderCannotMarkJunk(t *testing.T) {
	out, _, _ := mailScanFilter("a@b.test", "c@zz-unknown.test", "zz-unknown.test", mailScanFolderH+": Junk\nSubject: x\n\nbody\n", "", true)
	if strings.Contains(out, mailScanFolderH) || !strings.HasSuffix(out, "Subject: x\n\nbody\n") {
		t.Errorf("message = %q", out)
	}
}
