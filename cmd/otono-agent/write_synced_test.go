package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSyncedWrites: each way to write a config replaces the content and leaves no temporary file. That
// the flush comes before the rename shows only from outside: strace -e trace=fsync,renameat.
func TestSyncedWrites(t *testing.T) {
	const want = "new content\n"
	for name, write := range map[string]func(string) error{
		"atomic":  func(p string) error { return writeFileAtomic(p, []byte(want), 0644) },
		"owner":   func(p string) error { return writeKeepingOwner(p, []byte(want)) },
		"inplace": func(p string) error { return writeFileSynced(p, []byte(want), 0644) },
	} {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte("old\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := write(path); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if raw, err := os.ReadFile(path); err != nil || string(raw) != want {
			t.Errorf("%s: %q, %v", name, raw, err)
		}
		if _, err := os.Stat(path + ".otono-tmp"); err == nil {
			t.Errorf("%s: the temporary file is still there", name)
		}
	}
}
