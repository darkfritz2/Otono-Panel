package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// useTestKeys points both keys at a temporary folder: a test must never make or read the server's.
func useTestKeys(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	oldKey, oldSeal, oldSign := backupKeyPath, panelSealKeyPath, panelSignKeyPath
	panelSignKeyPath = filepath.Join(dir, "panel-sign.key")
	backupKeyPath, panelSealKeyPath = filepath.Join(dir, "backup.key"), filepath.Join(dir, "panel-backup.key")
	t.Cleanup(func() { backupKeyPath, panelSealKeyPath, panelSignKeyPath = oldKey, oldSeal, oldSign })
	return dir
}

// folderRemote serves the files of a local folder as a destination.
func folderRemote(folder string) remoteDir {
	return remoteDir{
		list: func() ([]remoteFile, error) {
			entries, err := os.ReadDir(folder)
			files := []remoteFile{}
			for _, e := range entries {
				info, _ := e.Info()
				files = append(files, remoteFile{e.Name(), info.Size()})
			}
			return files, err
		},
		copy: func(_ *copyClock, f remoteFile, to string) error {
			raw, err := os.ReadFile(filepath.Join(folder, f.Name))
			if err != nil {
				return err
			}
			return os.WriteFile(to, raw, 0600)
		},
	}
}

// The panel backup: sealed with the recovery key, opened again with it as a person types it, and
// refused when anything about it is not as it was made.
func TestSealedPanelBackup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := useTestKeys(t)
	remote := filepath.Join(dir, "remote")
	_ = os.Mkdir(remote, 0700)
	oldPanel := panelRestoreDir
	panelRestoreDir = filepath.Join(dir, "restore")
	defer func() { panelRestoreDir = oldPanel }()
	const stamp = "20261220T162729Z"
	file, packed := filepath.Join(remote, "otono-panel-"+stamp+".tar"), 0
	pack := func() error {
		packed++
		manifest := filepath.Join(dir, "manifest.json")
		if err := os.WriteFile(manifest, []byte(`{"format":"otono-panel-backup","created":"`+stamp+`"}`), 0600); err != nil {
			return err
		}
		out, err := exec.Command("tar", "-cf", file, "-C", dir, "manifest.json").CombinedOutput()
		if err != nil {
			return errors.New(string(out))
		}
		return nil
	}
	if got, err := sealPanelCopy(file, pack); err != nil || got != file || packed != 1 {
		t.Fatalf("without a key the copy stays plain: %q, %v", got, err)
	}
	made, err := panelBackupKey(map[string]any{"action": "create"})
	if err != nil {
		t.Fatal(err)
	}
	key := made["key"].(string)
	sealed, err := sealPanelCopy(file, pack)
	if err != nil || sealed != file+".enc" || fileExists(file) || !fileExists(sealed+".hmac") {
		t.Fatalf("sealed: %q, %v", sealed, err)
	}
	if _, err := sealPanelCopy(file, pack); err != nil || packed != 1 {
		t.Errorf("a sealed copy was made again (%d), %v", packed, err)
	}
	fetch := func(name, typed string) (string, error) {
		res, err := remoteAction("fetch", folderRemote(remote), map[string]any{"name": name, "recoveryKey": typed})
		if err != nil {
			return "", err
		}
		return res["path"].(string), nil
	}
	base := filepath.Base(sealed)
	path, err := fetch(base, " "+strings.ToLower(strings.ReplaceAll(key, "-", " "))+"\n")
	if err != nil || path != filepath.Join(panelRestoreDir, "otono-panel-"+stamp+".tar") || panelRestoreCheck(path) != nil {
		t.Fatalf("open: %q, %v", path, err)
	}
	_ = os.Remove(path)
	for _, typed := range []string{"", "not a key", strings.Repeat("ABCD", 8)} {
		if _, err := fetch(base, typed); err == nil {
			t.Errorf("opened with the key %q", typed)
		}
	}
	// An older copy under a newer name, with its own valid MAC.
	newer := "otono-panel-20261221T162729Z.tar.enc"
	for _, ext := range []string{"", ".hmac"} {
		raw, _ := os.ReadFile(sealed + ext)
		_ = os.WriteFile(filepath.Join(remote, newer+ext), raw, 0600)
	}
	if _, err := fetch(newer, key); err == nil || !strings.Contains(err.Error(), "not when its name says") {
		t.Errorf("a renamed old copy: %v", err)
	}
	raw, _ := os.ReadFile(sealed)
	raw[len(raw)/2] ^= 1
	_ = os.WriteFile(sealed, raw, 0600)
	if _, err := fetch(base, key); err == nil {
		t.Error("a changed copy was opened")
	}
	_ = os.Remove(sealed + ".hmac")
	if _, err := fetch(base, key); err == nil || !strings.Contains(err.Error(), ".hmac") {
		t.Errorf("a copy without its MAC: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(panelRestoreDir, ".*")); len(left) != 0 {
		t.Errorf("left behind (the typed key must not stay): %v", left)
	}
	// A new key: the copy is packed and sealed again, and the old key no longer opens it.
	if _, err := panelBackupKey(map[string]any{"action": "create"}); err != nil {
		t.Fatal(err)
	}
	if _, err := sealPanelCopy(file, pack); err != nil || packed != 2 {
		t.Fatalf("after a new key: packed %d times, %v", packed, err)
	}
	if _, err := fetch(base, key); err == nil {
		t.Error("the old key opens the new copy")
	}
}

// An unencrypted panel copy is signed: with the fingerprint typed, only that copy under its own name
// comes back; without one nothing is checked.
func TestSignedPanelBackup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := useTestKeys(t)
	remote := filepath.Join(dir, "remote")
	_ = os.Mkdir(remote, 0700)
	oldPanel := panelRestoreDir
	panelRestoreDir = filepath.Join(dir, "restore")
	defer func() { panelRestoreDir = oldPanel }()
	const name, newer = "otono-panel-20261220T162729Z.tar", "otono-panel-20261221T162729Z.tar"
	file := filepath.Join(remote, name)
	pack := func() error { return os.WriteFile(file, []byte("a panel backup"), 0600) }
	if got, err := sealPanelCopy(file, pack); err != nil || got != file || !fileExists(file+".hmac") {
		t.Fatalf("signed: %q, %v", got, err)
	}
	status, err := panelBackupKey(map[string]any{"action": "status"})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, _ := status["fingerprint"].(string)
	if len(fingerprint) != 39 || status["encrypted"] != false {
		t.Fatalf("status: %v", status)
	}
	part := filepath.Join(dir, "part")
	check := func(name, typed string) error {
		if err := os.WriteFile(part, []byte("x"), 0600); err != nil {
			return err
		}
		raw, err := os.ReadFile(filepath.Join(remote, name))
		if err == nil {
			err = os.WriteFile(part, raw, 0600)
		}
		if err != nil {
			return err
		}
		return checkPanelSignature(part, name, filepath.Join(remote, name+".hmac"), typed)
	}
	if err := check(name, " "+strings.ToUpper(strings.ReplaceAll(fingerprint, "-", " "))+"\n"); err != nil {
		t.Errorf("the right fingerprint: %v", err)
	}
	for _, typed := range []string{"nothing", fingerprint[:34], strings.Repeat("0000-", 7) + "0000"} {
		if check(name, typed) == nil {
			t.Errorf("the fingerprint %q was taken", typed)
		}
	}
	// An older copy under a newer name.
	for _, ext := range []string{"", ".hmac"} {
		raw, _ := os.ReadFile(file + ext)
		_ = os.WriteFile(filepath.Join(remote, newer+ext), raw, 0600)
	}
	if check(newer, fingerprint) == nil {
		t.Error("a renamed copy was taken")
	}
	// Changed, and signed again with another key.
	_ = os.WriteFile(file, []byte("another content"), 0600)
	if err := check(name, fingerprint); err == nil || !strings.Contains(err.Error(), "was changed") {
		t.Errorf("a changed copy: %v", err)
	}
	_, _ = os.Remove(panelSignKeyPath), os.Remove(file+".hmac")
	if err := signPanelCopy(file); err != nil {
		t.Fatal(err)
	}
	if err := check(name, fingerprint); err == nil || !strings.Contains(err.Error(), "another server") {
		t.Errorf("signed by another key: %v", err)
	}
	// Through a destination: refused with the fingerprint, and nothing stays behind.
	fetch := func(typed string) error {
		_, err := remoteAction("fetch", folderRemote(remote), map[string]any{"name": name, "fingerprint": typed})
		return err
	}
	if err := fetch(fingerprint); err == nil || !strings.Contains(err.Error(), "another server") {
		t.Errorf("fetched: %v", err)
	}
	_ = os.Remove(file + ".hmac")
	if err := fetch(fingerprint); err == nil || !strings.Contains(err.Error(), ".hmac") {
		t.Errorf("without its signature: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(panelRestoreDir, "*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// An account's encrypted backup comes back from a destination on a server that has the backup key.
func TestSealedAccountBackup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const user, stamp = "zzseal", "20261220T024100Z"
	made := filepath.Join("/var/backups/otono/encrypted", user)
	if fileExists(made) {
		t.Fatal(made + " exists")
	}
	defer os.RemoveAll(made)
	dir := useTestKeys(t)
	oldDirs := migrationDirs
	migrationDirs = []string{dir, filepath.Join(dir, "in")}
	defer func() { migrationDirs = oldDirs }()
	snapshot := filepath.Join(dir, stamp)
	_ = os.MkdirAll(filepath.Join(snapshot, "homedir"), 0700)
	_ = os.WriteFile(filepath.Join(snapshot, "manifest.json"), []byte(`{"format":"otono-backup","version":1,"account":"`+user+`","domain":"zz.test","createdAt":"2026-12-20T02:55:00Z"}`), 0600)
	_ = os.Symlink(stamp+"/x", filepath.Join(snapshot, "homedir", "link"))
	sealed, _, err := encryptBackupSnapshot(snapshot, user, stamp)
	if err != nil || filepath.Base(sealed) != "cpmove-"+user+"-"+stamp+".tar.gz.enc" {
		t.Fatalf("%q, %v", sealed, err)
	}
	list, err := remoteAction("list", folderRemote(made), map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	accounts := list["accounts"].([]map[string]any)
	if len(accounts) != 1 || accounts[0]["username"] != user || accounts[0]["encrypted"] != true || list["other"] != 0 {
		t.Fatalf("listed as %v", list)
	}
	payload := map[string]any{"name": filepath.Base(sealed)}
	res, err := remoteAction("fetch", folderRemote(made), payload)
	if err != nil {
		t.Fatal(err)
	}
	path := res["path"].(string)
	if filepath.Base(path) != "fetched-cpmove-"+user+"-"+stamp+".tar.gz" {
		t.Errorf("fetched as %s", path)
	}
	if out, _ := exec.Command("tar", "-tvzf", path, "cpmove-"+user+"/homedir/link").Output(); !strings.HasSuffix(strings.TrimSpace(string(out)), "-> "+stamp+"/x") {
		t.Errorf("the target of a symbolic link changed: %s", out)
	}
	// The same archive under a later copy's name, with its own valid MAC.
	later := filepath.Join(made, "cpmove-"+user+"-20261225T024100Z.tar.gz.enc")
	for _, ext := range []string{"", ".hmac"} {
		raw, _ := os.ReadFile(sealed + ext)
		_ = os.WriteFile(later+ext, raw, 0600)
	}
	if _, err := remoteAction("fetch", folderRemote(made), map[string]any{"name": filepath.Base(later)}); err == nil || !strings.Contains(err.Error(), "not when its name says") {
		t.Errorf("a renamed old archive: %v", err)
	}
	madeWith, _ := os.ReadFile(backupKeyPath)
	if err := os.WriteFile(backupKeyPath, []byte("another server's\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := remoteAction("fetch", folderRemote(made), payload); err == nil || !strings.Contains(err.Error(), "panel is restored") {
		t.Errorf("another server's key: %v", err)
	}
	payload["backupKey"] = strings.TrimSpace(string(madeWith))
	if _, err := remoteAction("fetch", folderRemote(made), payload); err != nil {
		t.Errorf("another server's archive with its key: %v", err)
	}
}

// A damaged copy of the same size and time, which rsync alone skips, is sent again in full.
func TestUploadHeals(t *testing.T) {
	dir := t.TempDir()
	local, there := filepath.Join(dir, "a.tar"), filepath.Join(dir, "b.tar")
	when := time.Now().Add(-time.Hour)
	for path, text := range map[string]string{local: "whole", there: "wh0le"} {
		_ = os.WriteFile(path, []byte(text), 0600)
		_ = os.Chtimes(path, when, when)
	}
	sent := 0
	err := uploadVerified(func(again ...string) error {
		sent++
		return exec.Command("rsync", append(append([]string{"-az"}, again...), local, there)...).Run()
	}, func() error { return verifyRsyncUpload(newCopyClock(), local, there, nil) })
	if raw, _ := os.ReadFile(there); err != nil || sent != 2 || string(raw) != "whole" {
		t.Errorf("sent %d times, %q, %v", sent, raw, err)
	}
}

// What a fetch left when the agent was stopped goes; whole files stay.
func TestDropCutFetches(t *testing.T) {
	oldDirs, oldPanel := migrationDirs, panelRestoreDir
	migrationDirs, panelRestoreDir = []string{t.TempDir(), t.TempDir()}, t.TempDir()
	defer func() { migrationDirs, panelRestoreDir = oldDirs, oldPanel }()
	left := []string{migrationDirs[1] + "/.fetched-cpmove-zz-x.tar.gz.part.open", panelRestoreDir + "/.otono-panel-x.tar.part", panelRestoreDir + "/.recovery-key"}
	kept := []string{migrationDirs[1] + "/fetched-cpmove-zz-x.tar.gz", panelRestoreDir + "/state.json"}
	for _, path := range append(left, kept...) {
		_ = os.WriteFile(path, nil, 0600)
	}
	dropCutFetches()
	for _, path := range left {
		if fileExists(path) {
			t.Errorf("%s stayed", path)
		}
	}
	for _, path := range kept {
		if !fileExists(path) {
			t.Errorf("%s is gone", path)
		}
	}
	// A whole file goes after a week, and only one that was fetched.
	upload, own := migrationDirs[1]+"/.upload-fetched-cpmove-zz-y.tar.gz.part", migrationDirs[1]+"/cpmove-zz.tar.gz"
	old := time.Now().Add(-8 * 24 * time.Hour)
	for _, path := range []string{upload, own} {
		_ = os.WriteFile(path, nil, 0600)
		_ = os.Chtimes(path, old, old)
	}
	dropOldFetches()
	if !fileExists(kept[0]) || !fileExists(own) || fileExists(upload) {
		t.Errorf("fresh %v, own %v, old upload %v", fileExists(kept[0]), fileExists(own), fileExists(upload))
	}
	_ = os.Chtimes(kept[0], old, old)
	if dropOldFetches(); fileExists(kept[0]) {
		t.Error("the old fetched archive stayed")
	}
}

// The check after an upload: a copy that differs is an error, for a file and for a folder.
func TestUploadVerified(t *testing.T) {
	dir := t.TempDir()
	local, there := filepath.Join(dir, "local"), filepath.Join(dir, "there")
	for _, d := range []string{local, there} {
		_ = os.MkdirAll(filepath.Join(d, "sub"), 0700)
		_ = os.WriteFile(filepath.Join(d, "a.tar"), []byte("whole"), 0600)
		_ = os.WriteFile(filepath.Join(d, "sub", "b"), []byte("b"), 0600)
	}
	_ = os.Symlink("a.tar", filepath.Join(local, "link"))
	_ = os.Symlink("a.tar", filepath.Join(there, "link"))
	conf := filepath.Join(dir, "rclone.conf")
	_ = os.WriteFile(conf, []byte("[dest]\ntype = local\n"), 0600)
	_, rcloneErr := exec.LookPath("rclone")
	check := func(want bool) {
		t.Helper()
		got := map[string]error{
			"rsync file":   verifyRsyncUpload(newCopyClock(), filepath.Join(local, "a.tar"), filepath.Join(there, "a.tar"), nil),
			"rsync folder": verifyRsyncUpload(newCopyClock(), local+"/", there, nil),
		}
		if rcloneErr == nil {
			var how string
			how, got["rclone file"] = verifyRcloneUpload(newCopyClock(), conf, filepath.Join(local, "a.tar"), "dest:"+there)
			if want && how != "checksum" {
				t.Errorf("checked by %q", how)
			}
			_, got["rclone folder"] = verifyRcloneUpload(newCopyClock(), conf, local, "dest:"+there)
		}
		for name, err := range got {
			if (err == nil) != want {
				t.Errorf("%s: %v, want the same = %v", name, err, want)
			}
		}
	}
	check(true)
	_ = os.WriteFile(filepath.Join(there, "a.tar"), []byte("wh0le"), 0600) // same size, other bytes
	check(false)
	_ = os.Remove(filepath.Join(there, "a.tar"))
	check(false)
}

// An archive of another server opens with the key the panel kept of it. A server without a key takes
// that one over; one that has a key keeps its own.
func TestGivenBackupKey(t *testing.T) {
	old := backupKeyPath
	backupKeyPath = filepath.Join(t.TempDir(), "backup.key")
	t.Cleanup(func() { backupKeyPath = old })
	key := strings.Repeat("A", 43) + "="
	for _, bad := range []string{"x", key + "\nfile", "../" + key} {
		if _, err := givenBackupKey(t.TempDir(), bad); err == nil {
			t.Errorf("%q was taken as a key", bad)
		}
	}
	path, err := givenBackupKey(t.TempDir(), key)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{path, backupKeyPath} {
		raw, _ := os.ReadFile(file)
		if info, err := os.Stat(file); err != nil || string(raw) != key+"\n" || info.Mode().Perm() != 0600 {
			t.Errorf("%s: %q, %v", file, raw, err)
		}
	}
	other := strings.Repeat("B", 43) + "="
	if path, err = givenBackupKey(t.TempDir(), other); err != nil {
		t.Fatal(err)
	}
	given, _ := os.ReadFile(path)
	kept, _ := os.ReadFile(backupKeyPath)
	if string(given) != other+"\n" || string(kept) != key+"\n" {
		t.Errorf("given %q, kept %q", given, kept)
	}
	// The panel learns the key and since when the server has it.
	own, err := ownBackupKey()
	since, _ := own["since"].(int64)
	if age := time.Now().Unix() - since; err != nil || own["key"] != key || age < 0 || age > 60 {
		t.Errorf("own key: %v, %v", own, err)
	}
}
