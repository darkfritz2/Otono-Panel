package main

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseRsyncSizes(t *testing.T) {
	whole, added, err := parseRsyncSizes("Number of files: 3 (reg: 2, dir: 1)\nTotal file size: 1,234,567 bytes\nTotal transferred file size: 34 bytes\nLiteral data: 0 bytes\n")
	if err != nil || whole != 1234567 || added != 34 {
		t.Fatal(whole, added, err)
	}
	if _, _, err := parseRsyncSizes("Total file size: 5 bytes\n"); err == nil {
		t.Fatal("one size alone was taken")
	}
}

func TestBackupRoomIsPromisedOnce(t *testing.T) {
	dir := t.TempDir()
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		t.Fatal(err)
	}
	free := int64(fs.Bavail)*int64(fs.Bsize) - 1<<30
	if free < 1<<20 {
		t.Skip("less than 1 GB free")
	}
	release, err := takeBackupRoom(dir, free*2/3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := takeBackupRoom(dir, free*2/3); err == nil {
		t.Fatal("the same space was promised twice")
	}
	release()
	release, err = takeBackupRoom(dir, free*2/3)
	if err != nil {
		t.Fatal(err)
	}
	release()
}

func TestExpectedArchive(t *testing.T) {
	const gb = 1 << 30
	for _, c := range []struct{ whole, added, lastWhole, lastArchive, want int64 }{
		{37 * gb, 37 * gb, 0, 0, 37 * gb},             // nothing known
		{10 * gb, 0, 10 * gb, 5 * gb, 6 * gb},         // nothing new
		{31 * gb, 30 * gb, gb, gb, 31 * gb},           // new video
		{20 * gb, 0, 10 * gb, 5 * gb, 16 * gb},        // restic does not know what is new
		{30 * gb, 30 * gb, 30 * gb, 10 * gb, 12 * gb}, // a full copy, nothing linked
		{10 * gb, 9 * gb, 10 * gb, 5 * gb, 10 * gb},   // never more than all of it
	} {
		if got := expectedArchive(c.whole, c.added, c.lastWhole, c.lastArchive); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}
}

func TestPipeTarHostileNames(t *testing.T) {
	for _, h := range []tar.Header{{Name: "./a/../../b"}, {Name: "./a", Typeflag: tar.TypeLink, Linkname: "../x"}} {
		_, err := pipeTar(tar.NewWriter(io.Discard), "p", func(stdout, _ io.Writer) error {
			tw := tar.NewWriter(stdout)
			_ = tw.WriteHeader(&h)
			return tw.Close()
		})
		if err == nil {
			t.Errorf("%s to %q was taken", h.Name, h.Linkname)
		}
	}
	if _, err := pipeTar(tar.NewWriter(io.Discard), "p", func(io.Writer, io.Writer) error { return exec.Command("false").Run() }); err == nil {
		t.Error("a tar that never ran counts as good")
	}
}

func TestPipeTarEndings(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "a"), []byte("x"), 0600)
	run := func(code string) error {
		_, err := pipeTar(tar.NewWriter(io.Discard), "p", func(stdout, stderr io.Writer) error {
			cmd := exec.Command("sh", "-c", `tar -cf - -C "$1" .; echo note >&2; exit `+code, "sh", dir)
			cmd.Stdout, cmd.Stderr = stdout, stderr
			return cmd.Run()
		})
		return err
	}
	if run("0") != nil || run("1") != nil || run("2") == nil {
		t.Fatal("0 and 1 are good ends of tar, 2 is not")
	}
}

// TestBackupOffsiteLive: an account that does not fit on this disk goes straight to a destination and comes
// back whole. OTONO_OFFSITE_LIVE is a throwaway user with /home/<user>; run it in a mount namespace of its own
// where /var/backups/otono is a small tmpfs and /var/lib/otono-agent and /mnt/zz-offsite exist.
func TestBackupOffsiteLive(t *testing.T) {
	username := os.Getenv("OTONO_OFFSITE_LIVE")
	if username == "" {
		t.Skip("OTONO_OFFSITE_LIVE is not set")
	}
	syscall.Umask(0077)
	home := "/home/" + username
	var disk syscall.Statfs_t
	if err := syscall.Statfs("/var/backups/otono", &disk); err != nil || int64(disk.Blocks)*int64(disk.Bsize) > 2<<30 {
		t.Fatal("/var/backups/otono must be a small tmpfs in a mount namespace")
	}
	long := strings.Repeat("d", 90) + "/" + strings.Repeat("ä", 60) + ".txt"
	script := `cd && mkdir -p backups public_html "$(dirname "$1")" && echo own >backups/backup-20261220T010000Z.tar.gz && echo keep >backups/notes.txt &&
		echo long >"$1" && ln -sf /etc/passwd link && echo one >hard1 && ln -f hard1 hard2 && head -c 60000000 /dev/urandom >public_html/big && echo no >closed && chmod 000 closed`
	if out, err := exec.Command("runuser", "-u", username, "--", "env", "HOME="+home, "sh", "-c", script, "sh", long).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	target := map[string]any{"id": float64(7), "type": "local", "name": "zz", "config": map[string]any{"folder": "/mnt/zz-offsite"}}
	call := func(extra map[string]any) (map[string]any, error) {
		payload := map[string]any{"username": username, "homeDir": home, "snapshot": true, "compressed": true, "incremental": true, "databases": []any{}, "panel": map[string]any{"domain": "zz-offsite.test"}}
		for k, v := range extra {
			payload[k] = v
		}
		return dispatch(request{Op: "backup.create", Payload: payload})
	}
	left := func() string {
		out, _ := exec.Command("find", "/var/backups/otono/snapshots", "/var/backups/otono/archives", "/mnt/zz-offsite", "-type", "f").Output()
		return string(out)
	}
	// Too little room: refused before anything is copied, and nothing stays.
	filler := "/var/backups/otono/filler"
	free := int64(disk.Bavail)*int64(disk.Bsize) - 1<<30 - 30<<20
	if out, err := exec.Command("fallocate", "-l", strconv.FormatInt(free, 10), filler).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if _, err := call(nil); err == nil || !strings.Contains(err.Error(), "not started") || left() != "" {
		t.Fatalf("no destination: %v, left %q", err, left())
	}
	for _, sealed := range []bool{false, true} {
		result, err := call(map[string]any{"offsite": []any{target}, "encrypt": sealed})
		if err != nil {
			t.Fatalf("sealed %t: %v", sealed, err)
		}
		if warning, _ := result["warning"].(string); !strings.Contains(warning, "closed") {
			t.Errorf("the unreadable file is not named: %q", warning)
		}
		snapshot := result["path"].(string)
		if entries, _ := filepath.Glob(filepath.Join(snapshot, "mysql*")); len(entries) != 1 || filepath.Base(entries[0]) != "mysql_host_notes.json" {
			t.Errorf("dumps stay here: %v", entries)
		}
		if _, err := dispatch(request{Op: "backup.restore", Payload: map[string]any{"username": username, "homeDir": home, "path": snapshot}}); err == nil || !strings.Contains(err.Error(), "destination zz") {
			t.Errorf("a restore from the empty snapshot: %v", err)
		}
		remote := result["offsite"].(map[string]any)["remotePath"].(string)
		// Brought back by the panel's own way: list, fetch, inspect.
		listed, err := dispatch(request{Op: "backup.destination", Payload: map[string]any{"action": "list", "type": "local", "config": target["config"]}})
		if err != nil || len(listed["accounts"].([]map[string]any)) != 1 {
			t.Fatalf("list: %v, %v", listed, err)
		}
		_ = os.Remove(filler) // a fetch keeps its copy here
		fetched, err := dispatch(request{Op: "backup.destination", Payload: map[string]any{"action": "fetch", "type": "local", "config": target["config"], "name": filepath.Base(remote)}})
		if err != nil {
			t.Fatalf("fetch: %v", err)
		}
		archive := fetched["path"].(string)
		files := readTarGz(t, archive)
		root := "cpmove-" + username + "/"
		for _, name := range []string{"manifest.json", "panel.json", "mysql.sql", "homedir/backups/notes.txt", "homedir/" + long, "homedir/public_html/big", "homedir/link", "homedir/hard1", "homedir/hard2"} {
			if _, ok := files[root+name]; !ok {
				t.Errorf("sealed %t: %s is missing", sealed, name)
			}
		}
		if _, ok := files[root+"homedir/backups/backup-20261220T010000Z.tar.gz"]; ok {
			t.Error("the account's own backup is in the copy")
		}
		if files[root+"homedir/public_html/big"] != 60000000 {
			t.Errorf("big has %d bytes", files[root+"homedir/public_html/big"])
		}
		if out, err := exec.Command("sh", "-c", `mkdir "$1" && tar --no-same-owner -xzf "$2" -C "$1" && cmp "$1/cpmove-$3/homedir/public_html/big" "/home/$3/public_html/big" && [ "$(readlink "$1/cpmove-$3/homedir/link")" = /etc/passwd ] && cmp "$1/cpmove-$3/homedir/hard1" "$1/cpmove-$3/homedir/hard2"`,
			"sh", filepath.Join(t.TempDir(), "x"), archive, username).CombinedOutput(); err != nil {
			t.Errorf("sealed %t: the archive differs from the home: %v %s", sealed, err, out)
		}
		_ = os.Remove(archive)
		if _, err := dispatch(request{Op: "backup.destination", Payload: map[string]any{"action": "delete", "type": "local", "config": target["config"], "remotePath": remote}}); err != nil {
			t.Errorf("delete: %v", err)
		}
		_ = os.RemoveAll(snapshot)
		if out := left(); out != "" {
			t.Errorf("sealed %t: left behind: %s", sealed, out)
		}
		if out, err := exec.Command("fallocate", "-l", strconv.FormatInt(free, 10), filler).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		time.Sleep(time.Second) // the next name
	}
	// With room it stays here, as always, and the second one links the first.
	_ = os.Remove(filler)
	first, err := call(map[string]any{"offsite": []any{target}})
	if err != nil || first["offsite"] != nil || first["archivePath"] == "" {
		t.Fatalf("with room: %v, %v", first, err)
	}
	time.Sleep(time.Second)
	second, err := call(map[string]any{"offsite": []any{target}, "previousPath": first["path"]})
	if err != nil || second["incremental"] != true || second["offsite"] != nil {
		t.Fatalf("second: %v, %v", second, err)
	}
}

func readTarGz(t *testing.T, path string) map[string]int64 {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]int64{}
	for tr := tar.NewReader(gz); ; {
		hdr, err := tr.Next()
		if err == io.EOF {
			return files
		}
		if err != nil {
			t.Fatal(err)
		}
		files[hdr.Name] = hdr.Size
	}
}
