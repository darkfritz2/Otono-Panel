package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const mailText = "Return-Path: <a@a.test>\r\nReceived: by here;\r\n\tlater\r\nSubject: hi\r\n\r\nbody\r\n"

// A file of root in the mailbox may be one the customer moved there to read it.
func TestMailRepairContent(t *testing.T) {
	for _, c := range []struct {
		base, text string
		want       bool
	}{
		{"1.M1P1.host,S=9", mailText, true},
		{"1.M1P1.host,S=9", "", true},
		{"1.M1P1.host,S=9", "[client]\npassword=x\n", false},
		{"1.M1P1.host,S=9", "password: x\nfrom: y\nuser: z\n", false},
		{"1.M1P1.host,S=9", "-----BEGIN PRIVATE KEY-----\nMIIE\n", false},
		{"1.M1P1.host,S=9", "a secret\n\n" + mailText, false},
		{"dovecot.index.cache", "\x01\x08\x00", true},
		{"dovecot.index.log", "password=x\n", false},
		{"dovecot-uidlist", "3 V1700000000 N5 G1a\n1 :1.host\n", true},
		{"dovecot-uidlist", "root:$6$x\n", false},
		{"dovecot-uidvalidity", "6766a1b2", true},
		{"dovecot-uidvalidity", "6766a1b2 secret", false},
		{"subscriptions", "V\t2\n\nSent\n", true},
		{"maildirsize", "1000S,0C\n12 1\n", true},
	} {
		path := filepath.Join(t.TempDir(), "f")
		if err := os.WriteFile(path, []byte(c.text), 0600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := mailRepairContent(int(f.Fd()), c.base, int64(len(c.text))); got != c.want {
			t.Errorf("%s %q: %v", c.base, c.text, got)
		}
		f.Close()
	}
}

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
		if err := os.WriteFile(path, []byte(mailText), 0600); err != nil {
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
	moved := write(filepath.Join(box, "cur/moved"), 0600)
	if err := os.WriteFile(moved, []byte("[client]\npassword=x\n"), 0600); err != nil {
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
	for path, want := range map[string]uint32{secret: 0, moved: 0, theirs: 2, message: 64999, filepath.Join(box, ".Sent/cur"): 64999} {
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
