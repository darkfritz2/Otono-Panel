package main

import (
	"archive/tar"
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
	archive := filepath.Join(t.TempDir(), "cpmove-joe.tar.gz")
	writeTestArchive(t, archive, []tar.Header{
		{Name: "./cpmove-joe/homedir/", Typeflag: tar.TypeDir, Mode: 0700},
		{Name: "./cpmove-joe/homedir/public_html/index.html", Mode: 0640},
		{Name: "./cpmove-joe/homedir/public_html/twin.html", Typeflag: tar.TypeLink, Linkname: "./cpmove-joe/homedir/public_html/index.html"},
		{Name: "./cpmove-joe/homedir/www", Typeflag: tar.TypeSymlink, Linkname: "public_html"},
		{Name: "./cpmove-joe/homedir/app.sock", Typeflag: tar.TypeFifo, Mode: 0600},
		{Name: "./cpmove-joe/homedir/disk", Typeflag: tar.TypeBlock, Mode: 0600},
		{Name: "./cpmove-joe/cp/joe", Mode: 0600},
	})
	staged, err := stageArchive(nil, archive, t.TempDir(), false)
	if err != nil || len(staged.dropped) != 2 {
		t.Fatalf("first read: %v, not imported %q", err, staged.dropped)
	}
	if err := restoreArchiveHome(name, home, t.TempDir(), func() error { return staged.copyHome(nil, archive, name, home) }); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(home, "public_html", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if st := info.Sys().(*syscall.Stat_t); strconv.Itoa(int(st.Uid)) != account.Uid || info.Mode().Perm() != 0640 || st.Nlink != 2 {
		t.Fatalf("index.html: uid %d mode %v links %d", st.Uid, info.Mode().Perm(), st.Nlink)
	}
	if to, _ := os.Readlink(filepath.Join(home, "www")); to != "public_html" {
		t.Errorf("www points to %q", to)
	}
	for _, left := range []string{"app.sock", "disk", "cp"} {
		if _, err := os.Lstat(filepath.Join(home, left)); err == nil {
			t.Errorf("%s is in the home", left)
		}
	}
	if info, err := os.Stat(home); err != nil || info.Mode().Perm() != 0711 {
		t.Fatalf("the home lost its mode: %v %v", info, err)
	}
	writeTestArchive(t, archive, []tar.Header{{Name: "cpmove-joe/homedir/planted/x.txt", Mode: 0644}})
	if staged, err = stageArchive(nil, archive, t.TempDir(), false); err != nil {
		t.Fatal(err)
	}
	_ = restoreArchiveHome(name, home, t.TempDir(), func() error { return staged.copyHome(nil, archive, name, home) }) // an error is fine
	if _, err := os.Lstat(filepath.Join(outside, "x.txt")); err == nil {
		t.Fatal("a file was written through the planted link")
	}
}
