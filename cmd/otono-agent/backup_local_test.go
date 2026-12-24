package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The agent's own NFS mount lies in a system folder (/run; here /tmp) and is allowed; a link that leads
// out of it, and any other system folder, is not.
func TestInsideFolderNFS(t *testing.T) {
	old := nfsRoot
	defer func() { nfsRoot = old }()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := notSystemFolder(root); err == nil {
		t.Skip("the test folder is not in a system folder")
	}
	point := filepath.Join(root, "abc")
	if err := os.Mkdir(point, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := insideFolder(point, filepath.Join(point, "otono"), true); err == nil {
		t.Error("a system folder that is no NFS mount was accepted")
	}
	nfsRoot = root
	if dir, err := insideFolder(point, filepath.Join(point, "otono"), true); err != nil || dir != filepath.Join(point, "otono") {
		t.Errorf("%q, %v", dir, err)
	}
	if err := os.Symlink("/etc", filepath.Join(point, "out")); err != nil {
		t.Fatal(err)
	}
	if _, err := insideFolder(point, filepath.Join(point, "out"), true); err == nil {
		t.Error("a link out of the share was accepted")
	}
	if _, err := insideFolder(point, filepath.Join(point, "none"), false); err == nil {
		t.Error("a missing folder was accepted for reading")
	}
}
