package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRadicaleShareScript(t *testing.T) {
	if !fileExists("/usr/bin/python3") {
		t.Skip("no python3")
	}
	base := t.TempDir()
	shares, root := filepath.Join(base, "shares"), filepath.Join(base, "root")
	for _, d := range []string{filepath.Join(shares, "map"), filepath.Join(root, "a@x.test/work"), filepath.Join(root, "a@x.test/plain")} {
		if err := os.MkdirAll(d, 0750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "a@x.test/work/.Radicale.props"), []byte(`{"tag":"VCALENDAR","D:displayname":"Team \"A\""}`), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(q map[string]any) map[string]any {
		t.Helper()
		q["shares"], q["root"] = shares, root
		out, err := radicaleScript(true, q)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	list := func(email, key string) []any {
		t.Helper()
		items, _ := run(map[string]any{"op": "list", "email": email})[key].([]any)
		return items
	}
	if c := list("a@x.test", "collections"); len(c) != 1 || str(c[0].(map[string]any), "title") != `Team "A"` {
		t.Fatalf("collections: %v", c)
	}
	set := func(with, access string) {
		run(map[string]any{"op": "set", "email": "a@x.test", "with": with, "collection": "work", "title": "Team", "access": access})
	}
	set("b@x.test", "read")
	set("b@x.test", "write") // again: changed, not added
	set("c@y.test", "read")
	if given := list("a@x.test", "given"); len(given) != 2 {
		t.Fatalf("given: %v", given)
	}
	got := list("b@x.test", "received")
	if len(got) != 1 || got[0].(map[string]any)["write"] != true || str(got[0].(map[string]any), "title") != "Team (a@x.test)" {
		t.Fatalf("received: %v", got)
	}
	set("b@x.test", "")
	if got := list("b@x.test", "received"); len(got) != 0 {
		t.Fatalf("still shared: %v", got)
	}
	// Both domains moved to the same account: the share stays.
	if n := run(map[string]any{"op": "split", "domains": []string{"x.test", "y.test"}})["dropped"]; n != float64(0) {
		t.Fatalf("split dropped %v", n)
	}
	if n := run(map[string]any{"op": "split", "domains": []string{"y.test"}})["dropped"]; n != float64(1) {
		t.Fatalf("split dropped %v", n)
	}
	set("c@y.test", "read")
	// Deleting one side's domain ends the share; a domain that only ends alike stays.
	if n := run(map[string]any{"op": "drop", "email": "@otherx.test"})["dropped"]; n != float64(0) {
		t.Fatalf("dropped %v", n)
	}
	if n := run(map[string]any{"op": "drop", "email": "@y.test"})["dropped"]; n != float64(1) {
		t.Fatalf("dropped %v", n)
	}
	if entries, _ := os.ReadDir(filepath.Join(shares, "map")); len(entries) != 0 {
		t.Fatalf("left over: %v", entries)
	}
}

// The share file must pass Radicale's own check, where Radicale is installed.
func TestRadicaleShareFormat(t *testing.T) {
	if !fileExists("/usr/local/bin/radicale") || os.Getuid() != 0 {
		t.Skip("no Radicale here")
	}
	base := t.TempDir()
	shares, col := filepath.Join(base, "shares"), filepath.Join(base, "col")
	for _, d := range []string{filepath.Join(shares, "map"), filepath.Join(shares, "token"), filepath.Join(col, "collection-root/a@x.test/work")} {
		if err := os.MkdirAll(d, 0750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(col, "collection-root/a@x.test/work/.Radicale.props"), []byte(`{"tag":"VCALENDAR"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := radicaleScript(true, map[string]any{"op": "check", "shares": shares}); err != nil || out["ok"] != true {
		t.Fatalf("this Radicale is not supported: %v %v", out, err)
	}
	if _, err := radicaleScript(true, map[string]any{"op": "set", "shares": shares, "email": "a@x.test", "with": "b@x.test", "collection": "work", "title": "Work", "access": "write"}); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(base, "config")
	text := "[storage]\nfilesystem_folder = " + col + "\n[rights]\ntype = owner_only\n" + strings.Replace(radicaleSharingText, radicaleShares, shares, 1)
	if err := os.WriteFile(conf, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/usr/local/bin/radicale", "--config", conf, "--verify-sharing").CombinedOutput(); err != nil {
		t.Fatalf("Radicale refuses the share: %s", lastLines(string(out), 3))
	}
}
