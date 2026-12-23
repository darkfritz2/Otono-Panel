package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestBackupLeavesHomeArchivesLive: the account's own backups in ~/backups stay out of a copy of its
// home with both engines, other files there do not. OTONO_BACKUP_LIVE is a throwaway panel account.
func TestBackupLeavesHomeArchivesLive(t *testing.T) {
	username := os.Getenv("OTONO_BACKUP_LIVE")
	if username == "" {
		t.Skip("OTONO_BACKUP_LIVE is not set")
	}
	home := "/home/" + username
	if err := panelUserHome(username, home); err != nil {
		t.Fatal(err)
	}
	script := `mkdir -p "$1/backups" "$1/public_html/backups" && cd "$1" && for f in backups/backup-20261220T010000Z.tar.gz backups/notes.txt public_html/backups/backup-20261220T010000Z.tar.gz; do echo zz >"$f"; done`
	if out, err := exec.Command("runuser", "-u", username, "--", "sh", "-c", script, "sh", home).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	snapshot := t.TempDir()
	if err := os.Mkdir(filepath.Join(snapshot, "homedir"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := copyHomeAsUser(map[string]any{}, username, home, snapshot, ""); err != nil {
		t.Fatal(err)
	}
	found, err := exec.Command("find", filepath.Join(snapshot, "homedir"), "-type", "f", "-printf", "/%P\n").Output()
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join("/var/backups/otono/restic", username)
	if fileExists(repo) {
		t.Fatal(repo + " exists")
	}
	defer os.RemoveAll(repo)
	id, _, _, err := resticBackup(newCopyClock(), username, home, []string{home}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := resticRun(username, time.Minute, "ls", id)
	if err != nil {
		t.Fatal(err)
	}
	for engine, files := range map[string]string{"rsync": string(found), "restic": string(listed)} {
		if strings.Contains(files, "\n/backups/backup-") || strings.Contains(files, home+"/backups/backup-") || strings.HasPrefix(files, "/backups/backup-") {
			t.Errorf("%s copied the account's own backup", engine)
		}
		for _, want := range []string{"/backups/notes.txt", "/public_html/backups/backup-20261220T010000Z.tar.gz"} {
			if !strings.Contains(files, want+"\n") {
				t.Errorf("%s left out %s", engine, want)
			}
		}
	}
	// A move to another server takes them along: the old home is deleted afterwards.
	if _, err := copyHomeAsUser(map[string]any{"ownBackups": true}, username, home, snapshot, ""); err != nil {
		t.Fatal(err)
	}
	if !fileExists(filepath.Join(snapshot, "homedir/backups/backup-20261220T010000Z.tar.gz")) {
		t.Error("rsync left out the account's own backup in a move")
	}
	if id, _, _, err = resticBackup(newCopyClock(), username, home, []string{home}, true, nil); err != nil {
		t.Fatal(err)
	}
	if listed, err = resticRun(username, time.Minute, "ls", id); err != nil || !strings.Contains(string(listed), home+"/backups/backup-20261220T010000Z.tar.gz\n") {
		t.Errorf("restic left out the account's own backup in a move (%v)", err)
	}
}
