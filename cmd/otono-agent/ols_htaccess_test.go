package main

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOLSHtaccessChanged(t *testing.T) {
	now := map[string]olsSiteState{"a.test": {"u1", "1"}, "b.test": {"u1", "2"}, "c.test": {"u2", "3"}}
	for _, c := range []struct {
		name, stored, want string
	}{
		{"nothing", `{"a.test":"1","b.test":"2","c.test":"3"}`, ""},
		{"a site went away", `{"a.test":"1","b.test":"2","c.test":"3","d.test":"4"}`, ""},
		{"one edit", `{"a.test":"x","b.test":"2","c.test":"3"}`, "u1"},
		{"a new site", `{"a.test":"1","b.test":"2"}`, "u2"},
		{"a state file from before", "0123abcd\n", "u1 u2"},
	} {
		if got := strings.Join(olsHtaccessChanged(olsHtaccessStored([]byte(c.stored)), now), " "); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if olsHtaccessStored([]byte("\n")) != nil {
		t.Error("an empty file is no state")
	}
}

func TestReloadBudget(t *testing.T) {
	b, at := reloadBudget{}, time.Unix(1_800_000_000, 0)
	for i := range olsHtaccessBurst {
		if !b.take([]string{"loop"}, at) {
			t.Fatalf("refused at %d", i)
		}
	}
	if b.take([]string{"loop"}, at) {
		t.Error("over the budget")
	}
	if !b.take([]string{"loop", "other"}, at) {
		t.Error("another account must still reload")
	}
	if b.take([]string{"loop"}, at.Add(olsHtaccessRefill/2)) || !b.take([]string{"loop"}, at.Add(olsHtaccessRefill+time.Second)) {
		t.Error("one more after the refill time, not before")
	}
}

func TestHtaccessEvents(t *testing.T) {
	e, err := newHtaccessEvents()
	if err != nil {
		t.Skipf("no fanotify here: %v", err)
	}
	defer e.close()
	root := t.TempDir()
	if err := e.watch(root); err != nil {
		t.Skipf("no filesystem mark here: %v", err)
	}
	// Other programs share the filesystem, so "no event" is only tested on the parser below.
	expect := func(what string, change func() error) {
		t.Helper()
		e.changed.Store(false)
		if err := change(); err != nil {
			t.Fatal(err)
		}
		for range 100 {
			if e.changed.Load() {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Errorf("%s: no event", what)
	}
	file := filepath.Join(root, "sub", ".htaccess")
	if err := os.Mkdir(filepath.Dir(file), 0755); err != nil {
		t.Fatal(err)
	}
	expect("write", func() error { return os.WriteFile(file, []byte("a"), 0644) })
	expect("rights", func() error { return os.Chmod(file, 0600) })
	expect("moved away", func() error { return os.Rename(file, file+".off") })
	expect("moved back", func() error { return os.Rename(file+".off", file) })
	expect("folder renamed", func() error { return os.Rename(filepath.Join(root, "sub"), filepath.Join(root, "sub2")) })
	expect("removed", func() error { return os.Remove(filepath.Join(root, "sub2", ".htaccess")) })
}

func TestHtaccessEventParser(t *testing.T) {
	event := func(mask uint64, name string) []byte {
		info := make([]byte, 28) // header 4, filesystem id 8, handle size 4, type 4, handle 8
		info[0], info[12] = unix.FAN_EVENT_INFO_TYPE_DFID_NAME, 8
		info = append(append(info, name...), 0)
		for len(info)%4 != 0 {
			info = append(info, 0)
		}
		info[2] = byte(len(info))
		meta := make([]byte, 24)
		meta[0] = byte(len(meta) + len(info))
		for i := range 8 {
			meta[8+i] = byte(mask >> (8 * i))
		}
		return append(meta, info...)
	}
	overflow := event(unix.FAN_Q_OVERFLOW, "")[:24]
	overflow[0] = 24
	for _, c := range []struct {
		name string
		buf  []byte
		want bool
	}{
		{"another file", event(unix.FAN_CLOSE_WRITE, "index.php"), false},
		{"longer name", event(unix.FAN_CLOSE_WRITE, ".htaccess2"), false},
		{"htaccess", event(unix.FAN_CLOSE_WRITE, ".htaccess"), true},
		{"second event", append(event(unix.FAN_CREATE, "a"), event(unix.FAN_DELETE, ".htaccess")...), true},
		{"new folder", event(unix.FAN_CREATE|unix.FAN_ONDIR, "sub"), false},
		{"moved folder", event(unix.FAN_MOVED_TO|unix.FAN_ONDIR, "sub"), true},
		{"overflow", overflow, true},
		{"cut short", event(unix.FAN_CREATE, "a")[:30], true},
	} {
		if got := htaccessEvent(c.buf); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// A document root OpenLiteSpeed refuses is named: a link in its place or above it, another owner.
func TestOLSRootProblem(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: chown")
	}
	// nobody's home is /, so every folder down to the root is looked at.
	base, err := os.MkdirTemp("/home", "zz-olsroot-") // only roots in a home are looked at
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(base)
	if why := olsRootProblem(olsSite{User: "nobody", Root: t.TempDir()}); why != "" {
		t.Fatalf("a root outside the homes: %q", why)
	}
	root := filepath.Join(base, "site", "public")
	if err := os.MkdirAll(root, 0755); err != nil {
		t.Fatal(err)
	}
	site := olsSite{Domain: "zz.test", User: "nobody", Root: root}
	account, err := user.Lookup("nobody")
	if err != nil {
		t.Skip("no user nobody")
	}
	uid, _ := strconv.Atoi(account.Uid)
	for _, owner := range []int{0, 4242} {
		if err := os.Chown(root, owner, owner); err != nil {
			t.Fatal(err)
		}
		if why := olsRootProblem(site); !strings.Contains(why, "another user") {
			t.Fatalf("owner %d: %q", owner, why)
		}
	}
	if err := os.Chown(root, uid, uid); err != nil {
		t.Fatal(err)
	}
	if why := olsRootProblem(site); why != "" {
		t.Fatalf("the account's own folder: %q", why)
	}
	if why := olsRootProblem(olsSite{User: "nobody", Root: root, Redirect: "https://example.com/"}); why != "" {
		t.Fatalf("a redirect serves no files: %q", why)
	}
	for _, swapped := range []string{root, filepath.Dir(root)} {
		aside := swapped + ".aside"
		if err := os.Rename(swapped, aside); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(aside, swapped); err != nil {
			t.Fatal(err)
		}
		// To the account's own folder: OpenLiteSpeed serves it. To another owner's: refused.
		if why := olsRootProblem(site); why != "" {
			t.Fatalf("%s swapped for a link to the account's own folder: %q", swapped, why)
		}
		target, _ := filepath.EvalSymlinks(root)
		_ = os.Chown(target, 4242, 4242)
		if why := olsRootProblem(site); !strings.Contains(why, "a link in the place of "+swapped) {
			t.Fatalf("%s swapped for a link to another owner's folder: %q", swapped, why)
		}
		_ = os.Chown(target, uid, uid)
		_ = os.Remove(swapped)
		_ = os.Rename(aside, swapped)
	}
	// A refusal stays in the alert for olsRootSticky after it was last seen, then it goes. The number
	// comes first, and one account's many sites do not push another account's site out.
	seen, start := map[string]olsRefusal{}, time.Now()
	if got := *olsRefusedText(seen, nil, start); got != "" {
		t.Fatalf("nothing refused: %q", got)
	}
	many := []olsRefusal{{domain: "zz-victim.test", user: "other", why: "x"}}
	for i := range 11 {
		many = append(many, olsRefusal{domain: fmt.Sprintf("a%02d.test", i), user: "loud", why: strings.Repeat("long ", 40)})
	}
	got := *olsRefusedText(seen, many, start)
	if !strings.HasPrefix(got, "OpenLiteSpeed does not serve 12 site(s), first: a00.test (long ") || !strings.Contains(got, ", zz-victim.test (x), a01.test") || strings.Contains(got, "a04.test") || len(got) > 500 {
		t.Fatalf("twelve refused: %q", got)
	}
	if got := *olsRefusedText(seen, many[:1], start.Add(olsRootSticky-time.Second)); !strings.Contains(got, " 12 site(s)") {
		t.Fatalf("repaired a moment ago: %q", got)
	}
	if got := *olsRefusedText(seen, nil, start.Add(olsRootSticky)); got != "OpenLiteSpeed does not serve 1 site(s), first: zz-victim.test (x)" {
		t.Fatalf("eleven repaired long ago: %q", got)
	}
	if got := *olsRefusedText(seen, nil, start.Add(3*olsRootSticky)); got != "" || len(seen) != 0 {
		t.Fatalf("all repaired: %q, %d kept", got, len(seen))
	}
}
