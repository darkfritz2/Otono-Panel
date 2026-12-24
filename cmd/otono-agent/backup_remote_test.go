package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testArchive = "cpmove-zzremote-20261220T024100Z.tar.gz"

func TestParseRsyncList(t *testing.T) {
	out := `drwx------          4,096 2026/12/21 02:41:00 .
-rw-------    681,000,123 2026/12/21 02:41:07 cpmove-vpsserver-20261221T024100Z.tar.gz
-rw-------            512 2026/12/21 02:41:07 a name with spaces.txt
lrwxrwxrwx             11 2026/12/21 02:41:07 link -> /etc/passwd
Warning: Permanently added '192.0.2.1' to the list of known hosts.`
	files := parseRsyncList(out)
	if len(files) != 2 || files[0] != (remoteFile{"cpmove-vpsserver-20261221T024100Z.tar.gz", 681000123}) || files[1].Name != "a name with spaces.txt" {
		t.Fatalf("got %+v", files)
	}
}

func TestRemoteBackups(t *testing.T) {
	got := remoteBackups([]remoteFile{
		{"cpmove-zzremote-20261219T024100Z.tar", 1}, {testArchive, 2}, {"otono-panel-20261220T162729Z.tar", 3},
		{"20261220T024100Z.tar.gz.enc", 4}, {"20261220T024100Z.tar.gz.enc.hmac", 5},
		{"cpmove-../../x-20261220T024100Z.tar", 6}, {"cpmove-zzremote-20261220T024100Z.tar\n", 7}, {"notes.txt", 8},
	})
	accounts := got["accounts"].([]map[string]any)
	if len(accounts) != 2 || accounts[0]["name"] != testArchive || accounts[0]["userExists"] != false {
		t.Errorf("accounts, newest first: %v", accounts)
	}
	if len(got["panel"].([]map[string]any)) != 1 || got["encrypted"] != 1 || got["other"] != 3 {
		t.Errorf("got %v", got)
	}
}

func TestRemoteFetchAndDrop(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	oldDirs, oldPanel := migrationDirs, panelRestoreDir
	migrationDirs, panelRestoreDir = []string{dir, dir}, filepath.Join(dir, "panel")
	defer func() { migrationDirs, panelRestoreDir = oldDirs, oldPanel }()
	archive := func(account string) string { // what the panel makes, as small as it gets
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		manifest := `{"format":"otono-backup","version":1,"account":"` + account + `","domain":"zz.test"}`
		_ = tw.WriteHeader(&tar.Header{Name: "cpmove-" + account + "/manifest.json", Mode: 0600, Size: int64(len(manifest)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(manifest))
		_ = tw.Close()
		return buf.String()
	}
	whole, copied := archive("zzremote"), 0
	content, size := whole, int64(len(whole))
	remote := remoteDir{
		list: func() ([]remoteFile, error) {
			return []remoteFile{{testArchive, size}, {"otono-panel-20261220T162729Z.tar", size}, {"cpmove-other-20261220T024100Z.tar", size}, {"cpmove-huge-20261220T024100Z.tar", 1 << 60}}, nil
		},
		copy: func(_ *copyClock, _ remoteFile, to string) error {
			copied++
			return os.WriteFile(to, []byte(content), 0644)
		},
	}
	fetch := func(name string) (string, error) {
		res, err := remoteAction("fetch", remote, map[string]any{"name": name})
		if err != nil {
			return "", err
		}
		return res["path"].(string), nil
	}
	path, err := fetch(testArchive)
	if err != nil || path != filepath.Join(dir, "fetched-"+testArchive) {
		t.Fatalf("fetch: %q, %v", path, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("the fetched archive: %v, %v", info, err)
	}
	if path, err := fetch("otono-panel-20261220T162729Z.tar"); err != nil || filepath.Dir(path) != panelRestoreDir {
		t.Errorf("panel copy: %q, %v", path, err)
	}
	for _, name := range []string{"../etc/passwd", "-e", "notes.txt", "cpmove-gone-20261220T024100Z.tar", "cpmove-huge-20261220T024100Z.tar"} {
		before := copied
		if _, err := fetch(name); err == nil || copied != before {
			t.Errorf("%q was fetched", name)
		}
	}
	// "other" holds the backup of zzremote: the destination's names prove nothing.
	if _, err := fetch("cpmove-other-20261220T024100Z.tar"); err == nil || !strings.Contains(err.Error(), "not a backup of other") {
		t.Errorf("another account's archive: %v", err)
	}
	content = "cut" // the connection broke: no archive under its final name, the old one stays whole
	if _, err := fetch(testArchive); err == nil {
		t.Error("a cut archive was accepted")
	}
	if raw, _ := os.ReadFile(path); string(raw) != whole {
		t.Errorf("the archive from before is now %q", raw)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*.part")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	uploaded := filepath.Join(dir, testArchive)
	if err := os.WriteFile(uploaded, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{testArchive, "fetched-../" + testArchive, ""} {
		if _, err := remoteDrop(map[string]any{"name": name}); err == nil {
			t.Errorf("drop accepted %q", name)
		}
	}
	if _, err := remoteDrop(map[string]any{"name": "fetched-" + testArchive}); err != nil || fileExists(path) || !fileExists(uploaded) {
		t.Errorf("drop removes the fetched archive only: %v", err)
	}
	remote.list = func() ([]remoteFile, error) { return nil, errors.New("no route") }
	if _, err := remoteAction("list", remote, map[string]any{}); err == nil {
		t.Error("a failed listing must not look like an empty destination")
	}
}

// A mistyped sub-folder must be an error: made by the listing, it would look like an empty destination.
func TestListingMakesNoFolder(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "typo")
	if _, err := insideFolder(filepath.Dir(missing), missing, false); err == nil || !strings.Contains(err.Error(), "does not exist") || fileExists(missing) {
		t.Errorf("got %v", err)
	}
}

// A destination that sends more than it listed is stopped, not left to fill the disk.
func TestCopyLimit(t *testing.T) {
	to := filepath.Join(t.TempDir(), "x")
	if _, err := copyFor(newCopyClock(), 5, "dd", "if=/dev/zero", "of="+to, "bs=1M", "count=3"); err == nil {
		t.Error("the copy went past its limit")
	}
	if info, err := os.Stat(to); err != nil || info.Size() > 1<<20 {
		t.Errorf("written: %v, %v", info, err)
	}
}

func TestPanelRestoreRefuses(t *testing.T) {
	old, oldHold := panelRestoreDir, panelRestoreHold
	panelRestoreDir, panelRestoreHold = t.TempDir(), filepath.Join(t.TempDir(), "hold")
	defer func() { panelRestoreDir, panelRestoreHold = old, oldHold }()
	if st := panelRestoreStatus(); st["state"] != "none" || st["held"] != false {
		t.Errorf("before any run: %v", st)
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(panelRestoreDir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("state.json", `{"mode":"restore","name":"otono-panel-20261220T162729Z.tar"}`)
	write("exit", "0\n")
	if st := panelRestoreStatus(); st["state"] != "completed" || st["ready"] != false {
		t.Errorf("after a good run: %v", st)
	}
	write("exit", "1\n")
	if st := panelRestoreStatus(); st["state"] != "failed" {
		t.Errorf("after a failed run: %v", st)
	}
	for version, want := range map[string]string{"3.0.0": "", "99.0.0": "update this panel first"} {
		write("manifest.json", `{"format":"otono-panel-backup","version":"`+version+`"}`)
		tar := filepath.Join(panelRestoreDir, "x.tar")
		if out, err := runFor(5e9, "tar", "-cf", tar, "-C", panelRestoreDir, "manifest.json"); err != nil {
			t.Fatal(out)
		}
		if err := panelRestoreCheck(tar); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("version %s: %v", version, err)
		}
	}
	if err := panelRestoreCheck("/dev/null"); err == nil {
		t.Error("an empty file is not a panel backup")
	}
}

func TestFetchFits(t *testing.T) {
	const gb = int64(1) << 30
	for _, c := range []struct {
		size, free int64
		sealed     bool
		want       bool
	}{
		{gb, 3 * gb, false, true}, {gb, 3 * gb, true, true}, {gb + 1, 3 * gb, true, false}, {3 * gb, 3 * gb, false, false},
		{0, gb / 2, false, false}, {-1, 9 * gb, false, false}, {1<<62 + 1, 9 * gb, true, false}, {1<<63 - 1, 9 * gb, true, false},
	} {
		if got := fetchFits(c.size, c.free, c.sealed); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}
