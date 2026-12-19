package main

import (
	"strings"
	"testing"
)

func catchallLines(t *testing.T, state, boxes, aliases string) (map[string]string, []string) {
	t.Helper()
	text, circles := catchallText(parseCatchall(state), boxes, aliases, func(d string) bool { return d != "away.test" })
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			out[f[0]] = f[1]
		}
	}
	// What is written must read back as the same state.
	a, b := parseCatchall(state), parseCatchall(text)
	if len(a.targets) != len(b.targets) || len(a.forwards) != len(b.forwards) {
		t.Fatalf("state not kept: %v %v from\n%s", b.targets, b.forwards, text)
	}
	return out, circles
}

func TestDomainForward(t *testing.T) {
	boxes := "info@a.test x\nsales@b.test x\ninfo@b.test x\nceo@c.test x\n"
	aliases := "help@b.test someone@example.com\nown@a.test info@a.test\n"

	// Known names only; a's own mailbox and forwarder win; a chain passes on what is behind it.
	got, circles := catchallLines(t, "#fwd a.test b.test\n#fwd b.test c.test\n", boxes, aliases)
	want := map[string]string{"sales@a.test": "sales@b.test", "help@a.test": "help@b.test", "ceo@a.test": "ceo@b.test", "ceo@b.test": "ceo@c.test"}
	if len(circles) != 0 || len(got) != len(want) {
		t.Fatalf("got %v circles %v", got, circles)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s: got %q want %q", k, got[k], v)
		}
	}

	// b takes every name, so a does too, and a's mailboxes keep their mail.
	got, _ = catchallLines(t, "#fwd a.test b.test\n@b.test sales@b.test\n", boxes, aliases)
	if got["@a.test"] != "@b.test" || got["info@a.test"] != "info@a.test" || got["sales@a.test"] != "sales@b.test" {
		t.Fatalf("catch-all behind a forward: %v", got)
	}
	// a's own catch-all takes what b does not have.
	got, _ = catchallLines(t, "#fwd a.test b.test\n@a.test info@a.test\n", boxes, aliases)
	if got["@a.test"] != "info@a.test" || got["sales@a.test"] != "sales@b.test" {
		t.Fatalf("own catch-all: %v", got)
	}
	// A domain whose mail goes elsewhere is left alone.
	if got, _ = catchallLines(t, "#fwd a.test away.test\n#fwd away.test b.test\n#@away.test x@b.test\n", boxes+"z@away.test x\n", aliases); len(got) != 1 {
		t.Fatalf("parked: %v", got)
	}

	// Circles: through forwarders, and through the catch-all of the domain behind.
	got, circles = catchallLines(t, "#fwd a.test b.test\n", "", "x@b.test y@a.test\ny@b.test x@a.test\n")
	if len(circles) != 1 || len(got) != 0 {
		t.Fatalf("forwarder circle: %v %v", got, circles)
	}
	got, circles = catchallLines(t, "#fwd a.test b.test\n@b.test gone@a.test\n", "", "")
	if len(circles) != 1 || got["@a.test"] != "" {
		t.Fatalf("catch-all circle: %v %v", got, circles)
	}
	fw := map[string]string{"b.test": "c.test", "c.test": "a.test"}
	if domainForwardChain(fw, "a.test", "b.test") == nil || domainForwardChain(fw, "x.test", "b.test") != nil {
		t.Fatal("chain check")
	}

	// A suspended domain's forwarded addresses are kept for it, as its forwarders are.
	if got := suspendAliasText(map[string]string{"a.test": "u"}, "", "info@a.test info@a.test\nsales@a.test sales@b.test\n@a.test @b.test\n#fwd a.test b.test\n"); got != "@a.test @a.test\nsales@a.test sales@a.test\n" {
		t.Fatalf("suspended: %q", got)
	}
}

func TestSplitDomainForwards(t *testing.T) {
	forwards := map[string]string{"a.test": "b.test", "c.test": "a.test", "a2.test": "a.test", "x.test": "y.test"}
	dropped := splitDomainForwards(forwards, map[string]bool{"a.test": true, "a2.test": true})
	if strings.Join(dropped, ",") != "a.test > b.test,c.test > a.test" || len(forwards) != 2 || forwards["a2.test"] != "a.test" || forwards["x.test"] != "y.test" {
		t.Fatalf("dropped %v, left %v", dropped, forwards)
	}
}
