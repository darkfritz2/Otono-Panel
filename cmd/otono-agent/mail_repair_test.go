package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The user of the mailbox can put links into it: nothing outside may change.
func TestMailRepairWalk(t *testing.T) {
	base := t.TempDir()
	box, secret := filepath.Join(base, "box"), filepath.Join(base, "secret")
	for _, d := range []string{"cur", ".Sent/cur"} {
		if err := os.MkdirAll(filepath.Join(box, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, mode os.FileMode) string {
		if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	mode := func(path string) os.FileMode {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	write(secret, 0666)
	message := write(filepath.Join(box, "cur/1"), 0666)
	locked := write(filepath.Join(box, ".Sent/cur/2"), 0040)
	uidvalidity := write(filepath.Join(box, "dovecot-uidvalidity.1a"), 0444)
	fine := write(filepath.Join(box, "cur/3"), 0600)
	if err := os.Symlink(secret, filepath.Join(box, "cur/link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(base, filepath.Join(box, "folder")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(box, "cur"), 0777); err != nil {
		t.Fatal(err)
	}
	report := &mailRepairReport{}
	fix := &mailFixer{uid: os.Getuid(), gid: os.Getgid(), dirOff: 0026, fileOff: 0137, takeFrom: mailRepairTake, report: report}
	dir, err := os.Open(box)
	if err != nil {
		t.Fatal(err)
	}
	if err := fix.walk(dir, "", 0); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{secret: 0666, message: 0640, locked: 0640, uidvalidity: 0444, fine: 0600, filepath.Join(box, "cur"): 0751} {
		if got := mode(path); got != want {
			t.Errorf("%s: %o, want %o", path, got, want)
		}
	}
	if report.Mode != 3 || report.Skipped != 2 || report.Owner != 0 {
		t.Errorf("report: %+v", report)
	}
	if os.Getuid() != 0 {
		return
	}
	// As root: take over what a copy left as root, not another user's file nor a hard link.
	theirs := write(filepath.Join(box, "cur/daemon"), 0600)
	if err := os.Chown(theirs, 2, 2); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(secret, filepath.Join(box, "cur/hard")); err != nil {
		t.Fatal(err)
	}
	report = &mailRepairReport{}
	fix = &mailFixer{uid: 64999, gid: 64999, dirOff: 0026, fileOff: 0137, takeFrom: mailRepairTake, report: report}
	if dir, err = os.Open(box); err != nil {
		t.Fatal(err)
	}
	if err := fix.walk(dir, "", 0); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]uint32{secret: 0, theirs: 2, message: 64999, filepath.Join(box, ".Sent/cur"): 64999} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if uid := info.Sys().(*syscall.Stat_t).Uid; uid != want {
			t.Errorf("%s belongs to %d, want %d", path, uid, want)
		}
	}
	if !strings.Contains(strings.Join(report.Items, "\n"), "belongs to another user") {
		t.Errorf("report: %v", report.Items)
	}
}
