package main

import (
	"archive/tar"
	"os"
	"path/filepath"
	"testing"
)

func TestArchiveNeedsAndMainDomain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.tar")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	for name, size := range map[string]int{"cpmove-joe/cp/joe": 10, "cpmove-joe/homedir/public_html/mysql/x": 200, "cpmove-joe/mysql/joe_a.sql": 3000} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(size), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(make([]byte, size))
	}
	_ = tw.Close()
	_ = f.Close()
	total, home, databases, err := archiveNeeds(path)
	if err != nil || total != 3210 || home != 200 || databases != 3000 {
		t.Errorf("total %d, home %d, databases %d, %v", total, home, databases, err)
	}
	if err := archiveFits(path, "/", "/"); err != nil {
		t.Errorf("a small archive must fit: %v", err)
	}
	if got := cpMainDomain("BWLIMIT=1\nDNS=Example.com\nDNS1=other.com\n"); got != "example.com" {
		t.Errorf("main domain %q", got)
	}
	if got := cpMainDomain("DNS=bad name;\n"); got != "" {
		t.Errorf("bad main domain accepted: %q", got)
	}
}
