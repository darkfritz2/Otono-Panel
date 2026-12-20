package main

// The agent runs as root and must reject hostile input itself, even when the API already
// checked it: these tests pin the operation allowlist and the validators in front of files.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDispatchRejectsUnknownOperation(t *testing.T) {
	for _, op := range []string{"", "shell", "exec", "site.apply ", "SITE.APPLY", "../site.apply", "git.deploy;id"} {
		if _, err := dispatch(request{Op: op, Payload: map[string]any{}}); err == nil || !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("op %q: got %v, want not allowed", op, err)
		}
	}
}

func TestDispatchRejectsHostileAccountInput(t *testing.T) {
	// Each request must fail validation before touching the system.
	for _, req := range []request{
		{Op: "cron.list", Payload: map[string]any{"username": "../etc/shadow"}},
		{Op: "cron.list", Payload: map[string]any{"username": "Root"}},
		{Op: "git.deploy", Payload: map[string]any{"username": "a;id", "homeDir": "/home/a"}},
		{Op: "git.deploy", Payload: map[string]any{"username": "alice", "homeDir": "/etc"}},
		{Op: "git.deploy", Payload: map[string]any{"username": "alice", "homeDir": "/home/alice/../bob"}},
	} {
		if _, err := dispatch(req); err == nil {
			t.Errorf("%s %v: accepted", req.Op, req.Payload)
		}
	}
}

func TestRootTerminalOffByDefault(t *testing.T) {
	saved := rootTerminalFlag
	defer func() { rootTerminalFlag = saved }()
	dir := t.TempDir()
	rootTerminalFlag = filepath.Join(dir, "root-terminal")
	if rootTerminalAllowed() == nil {
		t.Fatal("allowed without the opt-in file")
	}
	if _, err := dispatch(request{Op: "terminal.root", Payload: map[string]any{"command": "id"}}); err == nil {
		t.Fatal("terminal.root ran without the opt-in file")
	}
	// A symlink to a root-owned file must not count.
	if err := os.Symlink("/etc/hostname", rootTerminalFlag); err != nil {
		t.Fatal(err)
	}
	if rootTerminalAllowed() == nil {
		t.Fatal("allowed through a symlink")
	}
	_ = os.Remove(rootTerminalFlag)
	if err := os.WriteFile(rootTerminalFlag, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// The file is owned by whoever runs the test: allowed only when that is root.
	if got := rootTerminalAllowed() == nil; got != (os.Getuid() == 0) {
		t.Fatalf("allowed=%v for uid %d", got, os.Getuid())
	}
	if os.Getuid() == 0 {
		if err := os.Chmod(rootTerminalFlag, 0o666); err != nil {
			t.Fatal(err)
		}
		if rootTerminalAllowed() == nil {
			t.Fatal("allowed a world-writable file")
		}
	}
}

func TestValidMailAddress(t *testing.T) {
	for _, ok := range []string{"user@example.test", "first.last+tag@sub.example.test", "User@Example.test"} {
		if !validMailAddress(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	// Addresses are written to Postfix maps and used as /var/vmail/<domain>/<local> paths.
	for _, bad := range []string{"", "user", "@example.test", "user@", "|/bin/sh@example.test", "a b@example.test", "../x@example.test", ".x@example.test", "x..y@example.test", "x@example..test", "x@-example.test", "x@example.test\nroot", `"x"@example.test`, "x@example"} {
		if validMailAddress(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestValidCronLine(t *testing.T) {
	for _, ok := range []string{"*/5 * * * * php cron.php", "0 3 * * 1-5 /home/u/bin/job", "@daily php x.php"} {
		if !validCronLine(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	// A newline would add a second, unchecked crontab line.
	for _, bad := range []string{"", "* * * * *", "* * * * * job\n* * * * * other", "@sometimes job", "@daily", "x * * * * job", "* * * *"} {
		if validCronLine(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestCronPath(t *testing.T) {
	if p, err := cronPath("alice"); err != nil || p != "/var/spool/cron/alice" {
		t.Errorf("got %q %v", p, err)
	}
	for _, bad := range []string{"", "../root", "a/b", "Alice", "al"} {
		if _, err := cronPath(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestCleanManagedHome(t *testing.T) {
	for in, want := range map[string]string{"/home/alice": "/home/alice", "/home2/bob/": "/home2/bob"} {
		if got, err := cleanManagedHome(in); err != nil || got != want {
			t.Errorf("%q: got %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "/", "/home", "/home/", "/root", "/etc/alice", "/home/alice/sub", "/home/../root", "home/alice", "/home/alice/.."} {
		if _, err := cleanManagedHome(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestSafeRedirect(t *testing.T) {
	if !safeRedirect("https://example.test/new") {
		t.Error("rejected https URL")
	}
	// The target is written into a vhost: quotes, spaces and newlines would inject directives.
	for _, bad := range []string{"javascript:x", "/local", "https://a.test/\nRewriteRule", "https://a.test/ x", `https://a.test/"`, "https://a.test/{x}", "https://a.test/$1"} {
		if safeRedirect(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestValidWebdiskDir(t *testing.T) {
	for _, ok := range []string{"", "public_html", "files/share"} {
		if !validWebdiskDir(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"/etc", "..", "../x", "a/../../x", "a/./b", ".", "a\x00b", "a\nb", `a\b`} {
		if validWebdiskDir(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestValidPrivacyUser(t *testing.T) {
	if !validPrivacyUser("guest_1") {
		t.Error("rejected guest_1")
	}
	// The name is a line in an htpasswd file: no colon, whitespace or control characters.
	for _, bad := range []string{"", "a:b", "a b", "a\nb", strings.Repeat("x", 65)} {
		if validPrivacyUser(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestSkeletonPath(t *testing.T) {
	if p, err := skeletonPath("public_html/index.html"); err != nil || p != skeletonRoot+"/public_html/index.html" {
		t.Errorf("got %q %v", p, err)
	}
	for _, bad := range []string{"", "/etc/passwd", "../x", "a/../../x", "a/./b", "a//b", "a b"} {
		if _, err := skeletonPath(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestFirewallCovers(t *testing.T) {
	for spec, want := range map[string]bool{"22": true, "2087": true, "23": false, "20-25": true, "2000-3000": true, "80": false, "x": false, "1-x": false} {
		if got := firewallCovers(spec, []int{22, 2087}); got != want {
			t.Errorf("firewallCovers(%q) = %v, want %v", spec, got, want)
		}
	}
}
