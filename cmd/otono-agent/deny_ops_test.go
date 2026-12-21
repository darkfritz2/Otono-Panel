package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpDenied(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deny")
	if err := opDenied(path, "pty.root"); err != nil {
		t.Fatal(err) // no list: nothing is refused
	}
	if err := os.WriteFile(path, []byte("# root shells\npty.*\nconfig.file # raw\n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for op, denied := range map[string]bool{"pty.root": true, "pty.user": true, "config.file": true, "config.files": false, "site.apply": false} {
		if (opDenied(path, op) != nil) != denied {
			t.Errorf("%s: denied should be %v", op, denied)
		}
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if opDenied(path, "site.apply") == nil {
		t.Error("a list others can write must refuse everything")
	}
	// A good list in a folder others can write is no better: they can swap the file.
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0777); err != nil {
		t.Fatal(err)
	}
	if opDenied(path, "site.apply") == nil {
		t.Error("a list in a folder others can write must refuse everything")
	}
}
