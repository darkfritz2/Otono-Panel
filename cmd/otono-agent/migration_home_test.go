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
// the user planted in the home must not make root write outside it. Both ways: unpacked as a whole, and in pieces.
func TestRestoreArchiveHomeAsUser(t *testing.T) {
	t.Run("whole", func(t *testing.T) { testRestoreHome(t, false) })
	t.Run("pieces", func(t *testing.T) { testRestoreHome(t, true) })
}

func testRestoreHome(t *testing.T, pieces bool) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		t.Skip("needs systemd: a user's programs run in a unit")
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
	read := func() (dropped []string, copyHome func() error, err error) {
		staging := t.TempDir()
		if pieces {
			staged, err := stageArchive(nil, archive, staging, false)
			return staged.dropped, func() error { return staged.copyHome(nil, archive, name, home) }, err
		}
		dropped, err = unpackArchive(nil, archive, staging, staging, false)
		return dropped, func() error { return copyUnpackedHome(nil, filepath.Join(staging, "cpmove-joe"), name, home, 0) }, err
	}
	writeTestArchive(t, archive, []tar.Header{
		{Name: "./cpmove-joe/homedir/", Typeflag: tar.TypeDir, Mode: 0700},
		{Name: "./cpmove-joe/homedir/public_html/index.html", Mode: 0640},
		{Name: "./cpmove-joe/homedir/public_html/twin.html", Typeflag: tar.TypeLink, Linkname: "./cpmove-joe/homedir/public_html/index.html"},
		{Name: "./cpmove-joe/homedir/www", Typeflag: tar.TypeSymlink, Linkname: "public_html"},
		{Name: "./cpmove-joe/homedir/app.sock", Typeflag: tar.TypeFifo, Mode: 0600},
		{Name: "./cpmove-joe/homedir/disk", Typeflag: tar.TypeBlock, Mode: 0600},
		{Name: "./cpmove-joe/cp/joe", Mode: 0600},
	})
	dropped, copyHome, err := read()
	if err != nil || len(dropped) != 2 {
		t.Fatalf("first read: %v, not imported %q", err, dropped)
	}
	if err := restoreArchiveHome(name, home, t.TempDir(), copyHome); err != nil {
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
	if _, copyHome, err = read(); err != nil {
		t.Fatal(err)
	}
	_ = restoreArchiveHome(name, home, t.TempDir(), copyHome) // an error is fine
	if _, err := os.Lstat(filepath.Join(outside, "x.txt")); err == nil {
		t.Fatal("a file was written through the planted link")
	}
}
