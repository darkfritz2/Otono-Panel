package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestCpmoveEntriesSafe: links are allowed inside cpmove-*/homedir/ only; a link anywhere
// else, or a homedir that is itself a link, refuses the archive.
func TestCpmoveEntriesSafe(t *testing.T) {
	build := func(t *testing.T, link, target string) string {
		staging := t.TempDir()
		root := filepath.Join(staging, "cpmove-user")
		for _, dir := range []string{"homedir/public_html", "cron", "mysql"} {
			if err := os.MkdirAll(filepath.Join(root, dir), 0755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(root, "mysql", "user_db.sql"), []byte("SELECT 1;"), 0644); err != nil {
			t.Fatal(err)
		}
		if link != "" {
			full := filepath.Join(root, link)
			_ = os.RemoveAll(full)
			if err := os.Symlink(target, full); err != nil {
				t.Fatal(err)
			}
		}
		return staging
	}
	cases := []struct {
		name, link, target string
		ok                 bool
	}{
		{"plain tree", "", "", true},
		{"link inside homedir", "homedir/www", "public_html", true},
		{"link deep inside homedir", "homedir/public_html/etc", "/etc", true},
		{"cron file is a link", "cron/user", "/etc/shadow", false},
		{"homedir is a link", "homedir", "/root", false},
		{"link at the top", "ssl", "/etc/pki", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := cpmoveEntriesSafe(build(t, c.link, c.target))
			if (err == nil) != c.ok {
				t.Fatalf("ok=%v, got err=%v", c.ok, err)
			}
		})
	}
}
