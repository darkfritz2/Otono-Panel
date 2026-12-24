package main

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A restore unpacks everything when that fits, asks when only pieces fit, and refuses when neither does.
func TestArchiveFit(t *testing.T) {
	dir := t.TempDir()
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		t.Fatal(err)
	}
	room := int64(fs.Bavail)*int64(fs.Bsize) - 1<<30
	if room < 1<<30 {
		t.Skip("less than 2 GB free")
	}
	for _, c := range []struct {
		home         int64
		tight, fails bool
	}{{room / 4, false, false}, {room * 3 / 4, true, false}, {room * 2, false, true}} {
		tight, err := archiveSizes{total: c.home + 1000, home: c.home, databases: 500}.fit(dir, dir, dir)
		if (tight != "") != c.tight || (err != nil) != c.fails {
			t.Errorf("a home of %d MB with room for %d: %q %v", c.home>>20, room>>20, tight, err)
		}
	}
}

// A large file that may not fit is asked about at once; a small one is measured instead.
func TestMaybeTight(t *testing.T) {
	dir := t.TempDir()
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		t.Fatal(err)
	}
	room := int64(fs.Bavail)*int64(fs.Bsize) - 1<<30
	archive := filepath.Join(dir, "a.tar.gz")
	for size, want := range map[int64]bool{1 << 20: false, max(room, 2<<30): true} {
		if err := os.WriteFile(archive, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(archive, size); err != nil { // a hole: takes no space
			t.Fatal(err)
		}
		if got := maybeTight(archive, dir, dir); (got != "") != want {
			t.Errorf("an archive of %d MB with room for %d: %q", size>>20, room>>20, got)
		}
	}
}

func TestMeasureAndUnpackArchive(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "a.tar.gz")
	writeTestArchive(t, archive, []tar.Header{{Name: "joe/cp/joe"}, {Name: "joe/mysql/joe_a.sql"}, {Name: "joe/homedir/a.txt"},
		{Name: "joe/cron/joe", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"}, {Name: "joe/homedir/www", Typeflag: tar.TypeSymlink, Linkname: "public_html"}})
	sizes, err := measureArchive(nil, archive)
	if err != nil || sizes != (archiveSizes{10 + 19 + 17, 17, 19}) {
		t.Errorf("%+v %v", sizes, err)
	}
	into := t.TempDir()
	dropped, err := unpackArchive(nil, archive, into, into, false)
	if err != nil || len(dropped) != 1 || !strings.Contains(dropped[0], "cron/joe") {
		t.Errorf("not imported %q, %v", dropped, err)
	}
	for name, want := range map[string]bool{"cp/joe": true, "homedir/a.txt": true, "homedir/www": true, "cron/joe": false} {
		if _, err := os.Lstat(filepath.Join(into, "joe", name)); (err == nil) != want {
			t.Errorf("%s unpacked: %v, want %v", name, err == nil, want)
		}
	}
	raw, _ := os.ReadFile(archive)
	if err := os.WriteFile(archive, raw[:len(raw)-10], 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := measureArchive(nil, archive); err == nil {
		t.Error("a cut archive was accepted")
	}
	writeTestArchive(t, archive, []tar.Header{{Name: "joe/../../x"}})
	if _, err := measureArchive(nil, archive); err == nil {
		t.Error("a way out was accepted")
	}
}
