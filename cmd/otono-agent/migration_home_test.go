package main

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

// TestRestoreArchiveHomeAsUser: the home of an archive is unpacked as the account user. A link
// the user planted in the home must not make root write outside it.
func TestRestoreArchiveHomeAsUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const name = "zzrsthome"
	if _, err := user.Lookup(name); err == nil {
		t.Fatalf("user %s exists already", name)
	}
	if out, err := exec.Command("useradd", "-m", name).CombinedOutput(); err != nil {
		t.Skipf("useradd: %s", out)
	}
	t.Cleanup(func() { _ = exec.Command("userdel", "-r", name).Run() })
	account, err := user.Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	home := account.HomeDir
	if err := os.Chmod(home, 0711); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir() // root-owned: the user cannot write here
	if err := os.Symlink(outside, filepath.Join(home, "planted")); err != nil {
		t.Fatal(err)
	}
	source := t.TempDir()
	for file, mode := range map[string]os.FileMode{"homedir/public_html/index.html": 0640, "homedir/planted/x.txt": 0644} {
		path := filepath.Join(source, file)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("hello"), mode); err != nil {
			t.Fatal(err)
		}
	}
	_ = restoreArchiveHome(nil, name, home, source, nil) // an error for the planted link is fine
	if _, err := os.Lstat(filepath.Join(outside, "x.txt")); err == nil {
		t.Fatal("a file was written through the planted link")
	}
	info, err := os.Lstat(filepath.Join(home, "public_html", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if uid := strconv.Itoa(int(info.Sys().(*syscall.Stat_t).Uid)); uid != account.Uid || info.Mode().Perm() != 0640 {
		t.Fatalf("index.html: uid %s mode %v", uid, info.Mode().Perm())
	}
	if info, err := os.Stat(home); err != nil || info.Mode().Perm() != 0711 {
		t.Fatalf("the home lost its mode: %v %v", info, err)
	}
}
