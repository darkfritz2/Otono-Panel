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
	"time"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// processOne runs the next job here, whatever its server.
func (w *Worker) processOne() error {
	j, err := w.nextJob()
	if err != nil || j == nil {
		return err
	}
	return w.run(j, nil)
}

// TestServerLanesLive: each server works through its accounts' jobs beside the other, one at a time and in
// order, and a job of another kind waits for both and runs alone. It needs an empty scratch
// database whose name starts with zz.
func TestServerLanesLive(t *testing.T) {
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

	// Two stand-in servers that take a moment for every call.
	var mu sync.Mutex
	now, most := map[string]int{}, map[string]int{} // calls at once, by server and "both"
	agent := func(name string) string {
		socket := filepath.Join(t.TempDir(), "a.sock")
		listener, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		serve := func(conn net.Conn) {
			defer conn.Close()
			line, _ := bufio.NewReader(conn).ReadBytes('\n')
			var req struct {
				Op string `json:"op"`
			}
			_ = json.Unmarshal(line, &req)
			if req.Op != "job.progress" {
				mu.Lock()
				now[name]++
				most[name] = max(most[name], now[name])
				most["both"] = max(most["both"], now["one"]+now["two"])
				mu.Unlock()
				time.Sleep(20 * time.Millisecond)
				mu.Lock()
				now[name]--
				mu.Unlock()
			}
			_, _ = conn.Write([]byte(`{"ok":true,"result":{"record":"v=DKIM1; p=zz"}}` + "\n"))
		}
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go serve(conn)
			}
		}()
		return "unix://" + socket
	}
	exec("DELETE FROM jobs")
	exec(`INSERT INTO settings(setting_key,setting_value) VALUES ('notify.events','{"account_created":false,"account_welcome":false,"job_failed":false}') ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)`)
	exec("UPDATE nodes SET endpoint=? WHERE is_local=1", agent("one"))
	first := int64(count("SELECT id FROM nodes WHERE is_local=1"))
	second := exec("INSERT INTO nodes(name,hostname,role,endpoint,status) VALUES ('zz-two','two.example','all',?,'online')", agent("two"))

	const accounts = 12
	last := int64(0)
	for i := range accounts {
		name := fmt.Sprintf("zzlane%d", i)
		node := []int64{first, second}[i%2]
		user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,'x','account','active')", name, name+"@outside.example")
		id := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),?,?,?,?,'pending'", user, node, name+".test", name, "/home/"+name)
		exec("INSERT INTO sites(account_id,node_id,domain,document_root,engine,php_version,status) VALUES (?,?,?,?,'apache','8.3','pending')", id, node, name+".test", "/home/"+name+"/public_html")
		exec("INSERT INTO dns_zones(account_id,node_id,domain,primary_ns,admin_email) VALUES (?,?,?,'ns1.example.test','hostmaster@example.test')", id, node, name+".test")
		exec("INSERT INTO jobs(type,status,payload) VALUES ('account.provision','queued',JSON_OBJECT('accountId',?))", id)
		last = id
	}

	// A zone on another server than its account belongs to no lane.
	moved := exec("INSERT INTO dns_zones(account_id,node_id,domain,primary_ns,admin_email) VALUES (?,?,'zzelsewhere.test','ns1.example.test','hostmaster@example.test')", last, first)
	elsewhere := exec("INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','completed',JSON_OBJECT('zoneId',?))", moved)
	home := exec("INSERT INTO jobs(type,status,payload) SELECT 'dns.apply','completed',JSON_OBJECT('zoneId',MIN(id)) FROM dns_zones WHERE account_id=?", last)
	shell := exec("INSERT INTO jobs(type,status,payload) VALUES ('account.suspend','completed',JSON_OBJECT('accountId',?))", last)
	for id, want := range map[int64]int64{elsewhere: 0, home: second, shell: 0} {
		if got := int64(count("SELECT "+laneSQL("q")+" FROM jobs q WHERE id=?", id)); got != want {
			t.Errorf("job %d is in lane %d, want %d", id, got, want)
		}
	}

	w, running := &Worker{Store: st}, newLanes()
	drain := func() {
		t.Helper()
		for deadline := time.Now().Add(time.Minute); count("SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running')") > 0; {
			if time.Now().After(deadline) {
				t.Fatal("the queue did not empty")
			}
			for {
				more, err := w.startNext(running)
				if err != nil {
					t.Fatal(err)
				}
				if !more {
					break
				}
			}
			select {
			case <-running.freed:
			case <-time.After(20 * time.Millisecond):
			}
		}
		running.jobs.Wait()
	}
	drain()

	if n := count("SELECT COUNT(*) FROM jobs WHERE status<>'completed'"); n != 0 {
		var kind, note string
		_ = st.DB.QueryRow("SELECT type,COALESCE(error,'') FROM jobs WHERE status<>'completed' LIMIT 1").Scan(&kind, &note)
		t.Fatalf("%d jobs did not complete, the first is %s: %s", n, kind, note)
	}
	// Nothing an account needs is lost: each has its whole chain.
	for _, kind := range []string{"account.provision", "mail.domain", "mail.auth"} {
		if n := count("SELECT COUNT(*) FROM jobs WHERE type=?", kind); n != accounts {
			t.Errorf("%d %s jobs, want %d", n, kind, accounts)
		}
	}
	if n := count("SELECT COUNT(DISTINCT zone_id) FROM dns_records WHERE name='otono._domainkey'"); n != accounts {
		t.Errorf("%d zones have a DKIM record, want %d", n, accounts)
	}
	if most["one"] != 1 || most["two"] != 1 || most["both"] != 2 {
		t.Errorf("calls at once: %v, want 1 on each server and 2 on both", most)
	}
	// On one server each kind keeps its order.
	if n := count(`SELECT COUNT(*) FROM jobs a JOIN jobs b ON b.node_id=a.node_id AND b.id>a.id AND b.started_at<a.started_at WHERE a.type='account.provision' AND b.type='account.provision'`); n != 0 {
		t.Errorf("%d accounts were set up before an older one of the same server", n)
	}

	// A job of another kind waits for both servers, and what is behind it waits for that job.
	exec("DELETE FROM jobs")
	apply := "INSERT INTO jobs(type,status,payload) SELECT 'mail.auth','queued',JSON_OBJECT('mailDomainId',id) FROM mail_domains WHERE domain=?"
	exec(apply, "zzlane0.test")
	exec(apply, "zzlane1.test")
	between := exec("INSERT INTO jobs(type,status,payload) SELECT 'account.resources','queued',JSON_OBJECT('accountId',id) FROM accounts WHERE username='zzlane2'")
	exec(apply, "zzlane3.test")
	drain()
	if n := count(`SELECT COUNT(*) FROM jobs a JOIN jobs o ON o.id=? WHERE a.type='mail.auth' AND (a.id<o.id AND a.finished_at>o.started_at OR a.id>o.id AND a.started_at<o.finished_at)`, between); n != 0 {
		t.Errorf("%d jobs ran beside one that runs alone", n)
	}
}
