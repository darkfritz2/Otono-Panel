package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Logs in OpenLiteSpeed's reach are readable for their owner only, also those made later.
func TestOwnerOnlyFiles(t *testing.T) {
	dir := t.TempDir()
	mode := func(name string) os.FileMode {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	outside := filepath.Join(t.TempDir(), "outside")
	for _, path := range []string{filepath.Join(dir, "old.log"), outside} {
		if err := os.WriteFile(path, []byte("x"), 0644); err != nil || os.Chmod(path, 0644) != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := ownerOnlyFiles(dir); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "new.log"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if mode("old.log") != 0600 || mode("new.log") != 0600 {
		t.Errorf("old %o, new %o", mode("old.log"), mode("new.log"))
	}
	if info, _ := os.Stat(outside); info.Mode().Perm() != 0644 {
		t.Error("a link was followed")
	}
}
