package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFmEntryName(t *testing.T) {
	for name, ok := range map[string]bool{
		"a.txt": true, "dir/": true, "dir/b.txt": true, "./c": true, ".": true,
		"../x": false, "/etc/passwd": false, "a/../../x": false, "..\\x": false, "a/..": true,
	} {
		_, err := fmEntryName(name)
		if (err == nil) != ok {
			t.Errorf("fmEntryName(%q) err=%v, want ok=%v", name, err, ok)
		}
	}
}

func writeZip(t *testing.T, file string, entries map[string]os.FileMode) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, mode := range entries {
		h := &zip.FileHeader{Name: name}
		h.SetMode(mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte("data of " + name))
	}
	zw.Close()
	if err := os.WriteFile(file, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
}

func writeTarGz(t *testing.T, file string, headers []*tar.Header) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, h := range headers {
		body := []byte("x")
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write(body)
		}
	}
	tw.Close()
	gw.Close()
	if err := os.WriteFile(file, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestFmExtractRefusesUnsafe(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	os.Mkdir(out, 0755)
	cases := map[string]func(string){
		"slip.zip": func(f string) { writeZip(t, f, map[string]os.FileMode{"ok.txt": 0644, "../evil.txt": 0644}) },
		"link.zip": func(f string) { writeZip(t, f, map[string]os.FileMode{"ln": os.ModeSymlink | 0777}) },
		"slip.tar.gz": func(f string) {
			writeTarGz(t, f, []*tar.Header{{Name: "../evil.txt", Typeflag: tar.TypeReg, Mode: 0644}})
		},
		"abs.tar.gz": func(f string) {
			writeTarGz(t, f, []*tar.Header{{Name: "/tmp/evil.txt", Typeflag: tar.TypeReg, Mode: 0644}})
		},
		"link.tgz": func(f string) {
			writeTarGz(t, f, []*tar.Header{{Name: "ln", Typeflag: tar.TypeSymlink, Linkname: "/etc", Mode: 0777}})
		},
		"hard.tgz": func(f string) {
			writeTarGz(t, f, []*tar.Header{{Name: "hl", Typeflag: tar.TypeLink, Linkname: "/etc/passwd", Mode: 0644}})
		},
	}
	for name, build := range cases {
		file := filepath.Join(dir, name)
		build(file)
		if err := fmExtract(file, out); err == nil {
			t.Errorf("%s: extract succeeded, want refusal", name)
		}
	}
	// Refused archives write nothing, not even their safe entries.
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Errorf("refused archives wrote %d entries", len(entries))
	}
	if _, err := os.Lstat(filepath.Join(dir, "evil.txt")); err == nil {
		t.Error("evil.txt escaped the target")
	}
}

func TestFmExtractStaysInsideThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	out, outside := filepath.Join(dir, "out"), filepath.Join(dir, "outside")
	os.Mkdir(out, 0755)
	os.Mkdir(outside, 0755)
	// A link the user already has in the target must not lead a write outside it.
	os.Symlink(outside, filepath.Join(out, "sub"))
	file := filepath.Join(dir, "a.zip")
	writeZip(t, file, map[string]os.FileMode{"sub/x.txt": 0644})
	if err := fmExtract(file, out); err == nil {
		t.Error("extract through a symlink leading outside succeeded")
	}
	if _, err := os.Lstat(filepath.Join(outside, "x.txt")); err == nil {
		t.Error("x.txt written outside the target")
	}
}

func TestFmCreateExtractRoundTrip(t *testing.T) {
	for _, format := range []string{"zip", "tar.gz"} {
		dir := t.TempDir()
		src := filepath.Join(dir, "src")
		os.MkdirAll(filepath.Join(src, "site", "inc"), 0755)
		os.WriteFile(filepath.Join(src, "site", "index.php"), []byte("<?php echo 1;"), 0644)
		os.WriteFile(filepath.Join(src, "site", "inc", "a.txt"), []byte("A"), 0600)
		os.WriteFile(filepath.Join(src, "note.txt"), []byte("N"), 0644)
		os.Symlink("/etc/passwd", filepath.Join(src, "site", "passwd"))
		os.Symlink("/etc", filepath.Join(src, "toplink")) // a chosen link is left out, not followed
		target := filepath.Join(dir, "pack."+format)
		if err := fmCreate(format, target, src, []string{"site", "note.txt", "toplink"}); err != nil {
			t.Fatalf("%s create: %v", format, err)
		}
		if err := fmCreate(format, target, src, []string{"note.txt"}); err == nil || !strings.Contains(err.Error(), "exists") {
			t.Errorf("%s: second create over an existing file: %v", format, err)
		}
		out := filepath.Join(dir, "out")
		os.Mkdir(out, 0755)
		if err := fmExtract(target, out); err != nil {
			t.Fatalf("%s extract: %v", format, err)
		}
		got, err := os.ReadFile(filepath.Join(out, "site", "inc", "a.txt"))
		if err != nil || string(got) != "A" {
			t.Errorf("%s: a.txt = %q, %v", format, got, err)
		}
		if _, err := os.Lstat(filepath.Join(out, "site", "passwd")); err == nil {
			t.Errorf("%s: the symlink was packed", format)
		}
		if _, err := os.Lstat(filepath.Join(out, "toplink")); err == nil {
			t.Errorf("%s: the chosen symlink was packed", format)
		}
		if _, err := os.Stat(filepath.Join(out, "note.txt")); err != nil {
			t.Errorf("%s: note.txt missing: %v", format, err)
		}
	}
}

func TestFmExtractSingleGz(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	gw.Write([]byte("hello"))
	gw.Close()
	file := filepath.Join(dir, "dump.sql.gz")
	os.WriteFile(file, buf.Bytes(), 0644)
	if err := fmExtract(file, dir); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "dump.sql")); string(got) != "hello" {
		t.Errorf("dump.sql = %q", got)
	}
}
