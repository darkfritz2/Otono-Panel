package worker

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestDatabaseMoveJobLive: the panel's records follow what the agent says about a moved database, its
// old copy goes with the account, and a job that a restart cut off runs again. A stand-in agent; it
// needs an empty scratch database whose name starts with zz.
func TestDatabaseMoveJobLive(t *testing.T) {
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
	count := func(query string, args ...any) (n int) {
		t.Helper()
		if err := st.DB.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return n
	}

	var mu sync.Mutex
	places, old, last, refuse := map[string]any{}, map[string]any{}, map[string]map[string]any{}, false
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
			mu.Lock()
			last[req.Op] = req.Payload
			name, _ := req.Payload["name"].(string)
			result := map[string]any{}
			switch {
			case req.Op == "dbserver.sync":
				result = map[string]any{"databases": places, "old": old, "errors": map[string]any{}}
			case req.Op == "database.move" && !refuse:
				before, away := places[name]
				if !away {
					before = 0
				}
				old[name] = map[string]any{"server": before, "note": "new host"}
				if places[name] = req.Payload["serverId"]; places[name] == 0.0 {
					delete(places, name)
				}
				result["note"] = "new host"
			case req.Op == "database.move.clean":
				delete(old, name)
			}
			answer := map[string]any{"ok": true, "result": result}
			if refuse && req.Op == "database.move" {
				answer = map[string]any{"ok": false, "error": "not enough disk space" + strings.Repeat("ă", 40000)}
			}
			raw, _ := json.Marshal(answer)
			mu.Unlock()
			_, _ = conn.Write(append(raw, '\n'))
			conn.Close()
		}
	}()
	exec("DELETE FROM jobs")
	exec("UPDATE nodes SET endpoint=? WHERE is_local=1", "unix://"+socket)
	node := count("SELECT id FROM nodes WHERE is_local=1")
	user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzmove','zzmove@outside.example','x','account','active')")
	account := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),?,'zzmove.test','zzmove','/home/zzmove','active'", user, node)
	exec("INSERT INTO sites(account_id,node_id,domain,document_root,php_version,engine,status) VALUES (?,?,'zzmove.test','/home/zzmove/public_html','8.3','apache','active')", account, node)
	exec("INSERT INTO account_databases(account_id,name,username,engine,status,remote_hosts) VALUES (?,'zzmove_db','zzmove_db','mariadb','active','[]')", account)
	server := exec("INSERT INTO database_servers(name,host,username,password,ca) VALUES ('zz second','db.outside.example','otono','','')")
	w := &Worker{Store: st}
	run := func(kind string, serverID int64, want string) string {
		t.Helper()
		id := exec("INSERT INTO jobs(type,status,payload) VALUES (?,'queued',JSON_OBJECT('accountId',?,'name','zzmove_db','serverId',?))", kind, account, serverID)
		if err := w.processOne(); err != nil {
			t.Fatal(err)
		}
		for try := 0; count("SELECT COUNT(*) FROM jobs WHERE id=? AND status IN ('queued','running')", id) != 0; try++ {
			if try > 500 {
				t.Fatal("the job does not end")
			}
			time.Sleep(20 * time.Millisecond)
		}
		var status, message string
		if err := st.DB.QueryRow("SELECT status,COALESCE(error,'') FROM jobs WHERE id=?", id).Scan(&status, &message); err != nil || status != want {
			t.Fatalf("%s: %s %q (%v), want %s", kind, status, message, err, want)
		}
		return message
	}
	at := func(places, copies int, where string) {
		t.Helper()
		if n := count("SELECT COUNT(*) FROM database_locations WHERE name='zzmove_db' AND server_id=?", server); n != places {
			t.Errorf("%s: %d places on the second server, want %d", where, n, places)
		}
		if n := count("SELECT COUNT(*) FROM database_old_copies WHERE name='zzmove_db' AND account_id=?", account); n != copies {
			t.Errorf("%s: %d old copies, want %d", where, n, copies)
		}
	}

	refuse = true
	if m := run("database.move", server, "failed"); !strings.Contains(m, "disk space") {
		t.Errorf("message: %q", m)
	}
	at(0, 0, "refused")
	mu.Lock()
	refuse = false
	mu.Unlock()
	if m := run("database.move", server, "completed"); m != "new host" {
		t.Errorf("message: %q", m)
	}
	at(1, 1, "there")
	mu.Lock()
	call, _ := json.Marshal(last["database.move"])
	mu.Unlock()
	if want := `"homeDir":"/home/zzmove","name":"zzmove_db","serverId":` + itoa(server) + `,"sites":[{"engine":"apache","path":"public_html","phpVersion":"8.3"}],"username":"zzmove"`; !strings.Contains(string(call), want) {
		t.Errorf("the agent got %s", call)
	}
	run("database.move.clean", 0, "completed")
	at(1, 0, "cleaned")
	run("database.move", 0, "completed")
	at(0, 1, "back")
	if n := count("SELECT COUNT(*) FROM database_old_copies WHERE server_id=?", server); n != 1 {
		t.Error("the old copy is not on the second server")
	}
	// The next message to the agent names the copy, for the case that its list was lost.
	w.syncDatabaseServers()
	mu.Lock()
	known, _ := json.Marshal(last["dbserver.sync"]["old"])
	mu.Unlock()
	if string(known) != `{"zzmove_db":`+itoa(server)+`}` {
		t.Errorf("old copies in the sync: %s", known)
	}

	// A new password for one of its databases waits for the move like every other job of the account.
	if n := count("SELECT " + JobAccountSQL("x.p") + " FROM (SELECT CONCAT('{\"databaseId\":',id,'}') AS p FROM account_databases WHERE name='zzmove_db') x"); int64(n) != account {
		t.Errorf("a job with a databaseId belongs to account %d", n)
	}

	// Not for a suspended account, nor for somebody else's database.
	if _, _, err := DatabaseMoveCall(st, account+1000, "zzmove_db", 0); err == nil {
		t.Error("a move for another account")
	}
	exec("UPDATE accounts SET status='suspended' WHERE id=?", account)
	if _, _, err := DatabaseMoveCall(st, account, "zzmove_db", server); err == nil {
		t.Error("a move for a suspended account")
	}
	exec("UPDATE accounts SET status='active' WHERE id=?", account)

	// Cut off by a restart: it runs again.
	cut := exec("INSERT INTO jobs(type,status,payload,attempts) VALUES ('database.move','running',JSON_OBJECT('accountId',?,'name','zzmove_db','serverId',0),1)", account)
	w.requeueInterrupted()
	if count("SELECT COUNT(*) FROM jobs WHERE id=? AND status='queued'", cut) != 1 {
		t.Error("a move that was cut off is not repeated")
	}
	exec("DELETE FROM jobs")

	// The account's removal takes the copy along, after the database.
	if errs := w.terminateServices("unix://"+socket, account); len(errs) > 0 {
		t.Errorf("removal: %v", errs)
	}
	mu.Lock()
	if len(old) != 0 || last["database.move.clean"]["serverId"] != float64(server) {
		t.Errorf("the old copy stayed: %v, %v", old, last["database.move.clean"])
	}
	mu.Unlock()
	at(0, 0, "removed")
}

func itoa(n int64) string { raw, _ := json.Marshal(n); return string(raw) }
