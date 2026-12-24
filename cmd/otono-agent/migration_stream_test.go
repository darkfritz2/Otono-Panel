package main

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTestArchive makes a tar.gz; every plain file holds its own name.
func writeTestArchive(t *testing.T, path string, entries []tar.Header) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, hdr := range entries {
		if hdr.Typeflag == 0 {
			hdr.Typeflag, hdr.Size = tar.TypeReg, int64(len(hdr.Name))
		}
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag == tar.TypeReg {
			_, _ = tw.Write([]byte(hdr.Name))
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
}

// The first read keeps the settings, the dumps and what the import reads of the home, and nothing else.
func TestStageArchive(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "a.tar.gz")
	stage := func(flat bool, entries ...tar.Header) (string, stagedArchive, error) {
		writeTestArchive(t, archive, entries)
		into := t.TempDir()
		staged, err := stageArchive(nil, archive, into, flat)
		return into, staged, err
	}
	link := func(name, target string) tar.Header {
		return tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target}
	}
	into, staged, err := stage(false, tar.Header{Name: "joe/cp/joe"}, tar.Header{Name: "joe/mysql/joe_a.sql"}, link("joe/cron/joe", "/etc/shadow"),
		tar.Header{Name: "joe/homedir/", Typeflag: tar.TypeDir}, tar.Header{Name: "joe/homedir/etc/a.test/shadow"}, link("joe/homedir/.autorespond", "/root"),
		tar.Header{Name: "joe/homedir/public_html/", Typeflag: tar.TypeDir}, tar.Header{Name: "joe/homedir/public_html/big.zip"}, link("joe/homedir/www", "public_html"))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"cp/joe": true, "mysql/joe_a.sql": true, "homedir/etc/a.test/shadow": true, "homedir/public_html": true,
		"cron/joe": false, "homedir/public_html/big.zip": false, "homedir/www": false, "homedir/.autorespond": false} {
		if _, err := os.Lstat(filepath.Join(into, "joe", name)); (err == nil) != want {
			t.Errorf("%s unpacked: %v, want %v", name, err == nil, want)
		}
	}
	if staged.home != "joe/homedir" || staged.homeSize != int64(len("joe/homedir/etc/a.test/shadow")+len("joe/homedir/public_html/big.zip")) || len(staged.dropped) != 1 || !strings.Contains(staged.dropped[0], "cron/joe") {
		t.Errorf("%+v", staged)
	}
	if _, staged, err := stage(false, tar.Header{Name: "./cpmove-zzhomedir/homedir/a"}); err != nil || staged.home != "./cpmove-zzhomedir/homedir" {
		t.Errorf("an account named like the folder: %+v %v", staged, err)
	}
	into, staged, err = stage(true, tar.Header{Name: "homedir/a.txt"}, tar.Header{Name: "mysql/joe_a.sql"}, tar.Header{Name: "dnszones/x.db"})
	if _, zones := os.Lstat(filepath.Join(into, "dnszones")); err != nil || staged.home != "homedir" || zones == nil {
		t.Errorf("the panel's own backup: %+v %v", staged, err)
	}
	for name, entry := range map[string]tar.Header{"a way out": {Name: "joe/../../x"}, "an absolute name": {Name: "/etc/x"}, "a home that is a link": link("joe/homedir", "/root"),
		"a device": {Name: "joe/cp/joe", Typeflag: tar.TypeBlock}} {
		if _, _, err := stage(false, entry); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, _, err := stage(false, tar.Header{Name: "joe/homedir/a"}, tar.Header{Name: "./joe/homedir/b"}); err == nil {
		t.Error("two names of the home were accepted")
	}
	raw, _ := os.ReadFile(archive)
	if err := os.WriteFile(archive, raw[:len(raw)-6], 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := stageArchive(nil, archive, t.TempDir(), false); err == nil {
		t.Error("an archive cut off was accepted")
	}
}

// Of cPanel's own archive only the part before the home is read.
func TestArchiveListingStops(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "a.tar.gz")
	for _, mark := range []string{"packaged_in_version", "version"} {
		writeTestArchive(t, archive, []tar.Header{{Name: "joe/" + mark}, {Name: "joe/homedir/", Typeflag: tar.TypeDir}, {Name: "joe/cp/joe"}, {Name: "joe/homedir/a"}, {Name: "joe/manifest.json"}})
		got, err := archiveListing(newCopyClock(), archive)
		if err != nil || !strings.Contains(got, "joe/cp/joe\n") || strings.Contains(got, "manifest") != (mark == "version") {
			t.Errorf("%s: %q %v", mark, got, err)
		}
	}
}
