package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// clamFile is a signature file: a header, then a tar archive, packed or not.
func clamFile(t *testing.T, path string, packed bool, files map[string]string) {
	t.Helper()
	var archive bytes.Buffer
	w := tar.NewWriter(&archive)
	for name, text := range files {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(text))}); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(text))
	}
	w.Close()
	out := bytes.NewBuffer(bytes.Repeat([]byte(" "), 512))
	if packed {
		z := gzip.NewWriter(out)
		_, _ = z.Write(archive.Bytes())
		z.Close()
	} else {
		out.Write(archive.Bytes())
	}
	if err := os.WriteFile(path, out.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
}

func TestClamParts(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0077)) // as the agent's service
	from := t.TempDir()
	if _, _, err := clamParts(from); err == nil {
		t.Error("no signatures, and no error")
	}
	clamFile(t, from+"/main.cvd", true, map[string]string{"main.fp": "m", "main.ndb": "big"})
	clamFile(t, from+"/daily.cld", false, map[string]string{"daily.fp": "d", "daily.ign2": "i", "../daily.sfp": "s", "daily.ldb": "big"})
	dir, parts, err := clamParts(from)
	if err != nil || len(parts) != 2 {
		t.Fatal(parts, err)
	}
	defer os.RemoveAll(dir)
	for i, want := range []string{"daily.fp daily.ign2 daily.sfp main.cvd", "daily.cld main.fp"} {
		entries, _ := os.ReadDir(parts[i])
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		for _, e := range append([]string{""}, names...) { // clamscan runs as the account
			if info, err := os.Stat(filepath.Join(parts[i], e)); err != nil || info.Mode().Perm()&0044 != 0044 || info.IsDir() && info.Mode().Perm() != 0755 {
				t.Errorf("part %d: %q is closed to the account: %v %v", i, e, info.Mode(), err)
			}
		}
		if got := strings.Join(names, " "); got != want {
			t.Errorf("part %d: %s, want %s", i, got, want)
		}
	}
	if err := os.WriteFile(from+"/main.cvd", []byte("short"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := clamParts(from); err == nil {
		t.Error("a broken signature file, and no error")
	}
}

// With the real ClamAV, where it is installed: each half loads within the limit and finds its own
// (OTONO_CLAM_LIVE=1; about a minute).
func TestClamPartsLive(t *testing.T) {
	if os.Getenv("OTONO_CLAM_LIVE") == "" {
		t.Skip("OTONO_CLAM_LIVE not set")
	}
	defer syscall.Umask(syscall.Umask(0077)) // as the agent's service
	dir, parts, err := clamParts(clamDatabases)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "eicar")
	if err := os.WriteFile(file, []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$`+`EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, part := range parts {
		out, _ := exec.Command("systemd-run", "--scope", "-q", "-p", "MemoryMax=800M", "-p", "MemorySwapMax=0", "runuser", "-u", "nobody", "--",
			"clamscan", "--scan-image-fuzzy-hash=no", "--database="+part, file).CombinedOutput()
		if !clamLoadedRE.Match(out) {
			t.Errorf("%s did not load:\n%s", part, out)
		}
		if strings.Contains(string(out), " FOUND") {
			found++
		}
		t.Logf("%s", out)
	}
	if found == 0 {
		t.Error("the antivirus test text was not found")
	}
}
