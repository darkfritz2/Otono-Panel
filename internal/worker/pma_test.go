package worker

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestSuspendClosesPMALive: suspending and terminating an account close the phpMyAdmin of its owner and
// people, of nobody else, and an unsuspend closes none. It needs an empty scratch database whose name
// starts with zz (see TestMergeCPanelZoneLive).
func TestSuspendClosesPMALive(t *testing.T) {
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

	// The stand-in agent keeps whose phpMyAdmin it closed; it fails for the users in broken.
	var mu sync.Mutex
	var closed []string
	broken := map[string]bool{}
	socket := filepath.Join(t.TempDir(), "a.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(conn).ReadBytes('\n')
			var req struct {
				Op      string         `json:"op"`
				Payload map[string]any `json:"payload"`
			}
			_ = json.Unmarshal(line, &req)
			out := map[string]any{"ok": true, "result": map[string]any{}}
			mu.Lock()
			if req.Op == "pma.sso.end" {
				owner := fmt.Sprint(req.Payload["owner"])
				closed = append(closed, owner)
				if broken[owner] {
					out = map[string]any{"ok": false, "error": "broken"}
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(conn).Encode(out)
			conn.Close()
		}
	}()
	exec("UPDATE nodes SET endpoint=?", "unix://"+socket)
	exec("DELETE FROM jobs")

	user := func(name, role string) int64 {
		return exec("INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,'x',?,'active')", name, name+"@outside.example", role)
	}
	account := func(name string) (int64, int64) {
		owner := user(name, "account")
		return exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),?,?,?,'active'", owner, name+".test", name, "/home/"+name), owner
	}
	accountID, owner := account("zzone")
	otherID, _ := account("zztwo")
	jane, other := user("jane@zzone", "subuser"), user("joe@zztwo", "subuser")
	exec("INSERT INTO subuser_accounts(user_id,account_id,permissions) VALUES (?,?,'[]'),(?,?,'[]')", jane, accountID, other, otherID)

	w := &Worker{Store: st}
	run := func(kind string) (status, note string) {
		t.Helper()
		mu.Lock()
		closed = nil
		mu.Unlock()
		id := exec("INSERT INTO jobs(type,status,payload) VALUES (?,'queued',JSON_OBJECT('accountId',?,'previousStatus','active'))", kind, accountID)
		for range 20 { // an unsuspend queues others
			if err := w.processOne(); err != nil {
				t.Fatal(err)
			}
			if err := st.DB.QueryRow("SELECT status,COALESCE(error,'') FROM jobs WHERE id=?", id).Scan(&status, &note); err != nil {
				t.Fatal(err)
			}
			if status == "completed" || status == "failed" {
				break
			}
		}
		if status != "completed" {
			t.Fatalf("%s: %s %s", kind, status, note)
		}
		exec("DELETE FROM jobs WHERE status='queued'")
		return status, note
	}
	both := func(what string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		got := strings.Join(closed, " ") + " "
		if len(closed) != 2 || !strings.Contains(got, fmt.Sprintf("u%d ", owner)) || !strings.Contains(got, fmt.Sprintf("u%d ", jane)) {
			t.Errorf("%s closes phpMyAdmin of %q, want u%d and u%d", what, got, owner, jane)
		}
	}
	if _, note := run("account.suspend"); note != "" {
		t.Errorf("suspend: %q", note)
	}
	both("suspend")
	run("account.unsuspend")
	if len(closed) != 0 {
		t.Errorf("unsuspend closes %v", closed)
	}
	broken[fmt.Sprintf("u%d", owner)] = true
	if _, note := run("account.suspend"); !strings.Contains(note, "within the hour") {
		t.Errorf("phpMyAdmin stays open and the job does not say so: %q", note)
	}
	both("suspend with one failure")
	broken = map[string]bool{}
	run("account.terminate")
	both("terminate")
}
