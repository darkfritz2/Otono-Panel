package main

import (
	"os"
	"path/filepath"
	"testing"
)

// A jail whose mounts are gone is removed; anything that still holds a file stays whole.
func TestRemoveJailSkeleton(t *testing.T) {
	build := func() string {
		root := filepath.Join(t.TempDir(), "acme")
		for _, dir := range []string{"usr", "etc", "dev/pts", "proc", "tmp", "var/lib/mysql", "srv/home/acme"} {
			if err := os.MkdirAll(filepath.Join(root, dir), 0711); err != nil {
				t.Fatal(err)
			}
		}
		_ = os.Symlink("usr/bin", filepath.Join(root, "bin"))
		_ = os.Symlink("pts/ptmx", filepath.Join(root, "dev/ptmx"))
		_ = os.WriteFile(filepath.Join(root, "dev/null"), nil, 0644)
		return root
	}
	root := build()
	removeJailSkeleton(root, "/srv/home/acme")
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatalf("empty jail still there: %v", err)
	}
	// As if the home and /usr were still mounted: their files must survive.
	root = build()
	for _, file := range []string{"srv/home/acme/index.php", "usr/keep"} {
		if err := os.WriteFile(filepath.Join(root, file), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	removeJailSkeleton(root, "/srv/home/acme")
	for _, file := range []string{"srv/home/acme/index.php", "usr/keep"} {
		if _, err := os.Stat(filepath.Join(root, file)); err != nil {
			t.Fatalf("%s was removed: %v", file, err)
		}
	}
}
