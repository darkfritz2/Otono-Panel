package worker

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestDropUploadedArchiveLive: the local archive goes with the last successful upload, not
// before, and stays listed when the agent could not delete it. It needs an empty scratch
// database whose name starts with zz.
func TestDropUploadedArchiveLive(t *testing.T) {
	dsn := os.Getenv("OTONO_TEST_DSN")
	if dsn == "" {
		t.Skip("OTONO_TEST_DSN not set")
	}
	if !strings.Contains(dsn, "/zz") {
		t.Fatal("OTONO_TEST_DSN must name a database that starts with zz")
	}
	st, err := store.Open(config.Config{DSN: dsn, AdminPassword: os.Getenv("OTONO_ADMIN_PASSWORD")})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	exec := func(query string, args ...any) int64 {
		t.Helper()
		res, err := st.DB.Exec(query, args...)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		id, _ := res.LastInsertId()
		return id
	}

	// An agent that records what it is asked to delete.
	socket := filepath.Join(t.TempDir(), "agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	asked, refuse := []any{}, true
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(conn).ReadBytes('\n')
			var request struct {
				Op      string
				Payload struct{ Paths []any }
			}
			_ = json.Unmarshal(line, &request)
			removed := request.Payload.Paths
			if refuse {
				removed = []any{}
			}
			asked = append(asked, request.Payload.Paths...)
			answer, _ := json.Marshal(map[string]any{"ok": request.Op == "backup.prune", "result": map[string]any{"removed": removed}})
			_, _ = conn.Write(append(answer, '\n'))
			conn.Close()
		}
	}()

	w := &Worker{Store: st}
	destination := func(name string) {
		exec("INSERT INTO backup_destinations(name,type,config,secret,enabled) VALUES (?,'rsync','{}','{}',1)", name)
	}
	destination("zz-one")
	destination("zz-two")
	const archive = "/var/backups/otono/archives/zz/cpmove-zz.tar.gz"
	backup := exec("INSERT INTO backups(type,status,path,encrypted_path,archive_path) VALUES ('account','completed','/var/backups/otono/snapshots/zz/1','',?)", archive)
	w.queueBackupUploads(backup, true)
	var jobs int
	if err := st.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='backup.upload' AND JSON_VALUE(payload,'$.dropArchive')=1").Scan(&jobs); err != nil || jobs != 2 {
		t.Fatalf("%d upload jobs that drop the archive (%v), want 2", jobs, err)
	}
	listed := func() string {
		var path string
		if err := st.DB.QueryRow("SELECT archive_path FROM backups WHERE id=?", backup).Scan(&path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	drop := func() error { return w.dropUploadedArchive("unix://"+socket, backup) }

	for _, other := range []string{"queued", "running", "failed"} {
		exec("UPDATE backup_uploads SET status='completed' WHERE backup_id=?", backup)
		exec("UPDATE backup_uploads SET status=? WHERE backup_id=? ORDER BY id DESC LIMIT 1", other, backup)
		if err := drop(); err != nil || len(asked) != 0 || listed() != archive {
			t.Fatalf("other upload %s: %v, asked %v", other, err, asked)
		}
	}
	exec("UPDATE backup_uploads SET status='completed' WHERE backup_id=?", backup)
	if err := drop(); err == nil || listed() != archive {
		t.Fatalf("not deleted, yet forgotten (%v)", err)
	}
	refuse = false
	if err := drop(); err != nil || listed() != "" || len(asked) != 2 || asked[1] != archive {
		t.Fatalf("after the last upload: %v, listed %q, asked %v", err, listed(), asked)
	}
}
