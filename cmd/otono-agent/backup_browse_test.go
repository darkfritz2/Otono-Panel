package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBackupRel(t *testing.T) {
	for in, want := range map[string]string{"": "", "/": "", "public_html": "public_html", "/a/b/": "a/b"} {
		if got, ok := backupRel(in); !ok || got != want {
			t.Errorf("backupRel(%q) = %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"..", "a/../b", "a//b", "./a", "a/.", "a\nb"} {
		if _, ok := backupRel(bad); ok {
			t.Errorf("backupRel(%q) accepted", bad)
		}
	}
}

// A link above the chosen entry is refused; the entry itself may be a link.
func TestSnapshotPathPlain(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "a", "b"), 0755)
	_ = os.Symlink("/etc", filepath.Join(root, "evil"))
	if !snapshotPathPlain(root, "a/b") || !snapshotPathPlain(root, "evil") {
		t.Fatal("plain paths refused")
	}
	if snapshotPathPlain(root, "evil/passwd") || snapshotPathPlain(root, "missing/x") {
		t.Fatal("a path through a link or a missing folder was accepted")
	}
}
