package main

import (
	"os"
	"path/filepath"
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
