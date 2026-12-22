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
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// TestNodeRoutingLive: with an account on a second server, the jobs that used to go to the
// panel's own server go to the account's, and each server deletes its own old backups. It
// needs an empty scratch database whose name starts with zz (see TestMergeCPanelZoneLive).
func TestNodeRoutingLive(t *testing.T) {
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

	// Two stand-in agents that keep what they were asked.
	var mu sync.Mutex
	calls := map[string][]string{}
	agent := func(name string) string {
		socket := filepath.Join(t.TempDir(), "a.sock")
		listener, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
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
				payload, _ := json.Marshal(req.Payload)
				mu.Lock()
				calls[name] = append(calls[name], req.Op+" "+string(payload))
				mu.Unlock()
				removed, _ := req.Payload["paths"].([]any)
				answer, _ := json.Marshal(map[string]any{"ok": true, "result": map[string]any{"removed": removed}})
				_, _ = conn.Write(append(answer, '\n'))
				conn.Close()
			}
		}()
		return "unix://" + socket
	}
	// took: how often a server got an op that names text; it forgets all calls of both.
	took := func(op, text string) (own, other int) {
		mu.Lock()
		defer mu.Unlock()
		count := func(name string) (n int) {
			for _, c := range calls[name] {
				if strings.HasPrefix(c, op+" ") && strings.Contains(c, text) {
					n++
				}
			}
			return n
		}
		own, other = count("own"), count("other")
		calls = map[string][]string{}
		return own, other
	}
	exec("UPDATE nodes SET endpoint=? WHERE is_local=1", agent("own"))
	second := exec("INSERT INTO nodes(name,hostname,role,endpoint,status) VALUES ('zz-two','two.example','all',?,'online')", agent("other"))
	user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzroute','zzroute@outside.example','x','account','active')")
	accountID := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),?,'zzroute.test','zzroute','/home/zzroute','active'", user, second)
	exec("INSERT INTO mail_domains(account_id,domain) VALUES (?,'zzroute.test')", accountID)

	w := &Worker{Store: st}
	run := func(kind, payload string) {
		t.Helper()
		id := exec("INSERT INTO jobs(type,status,payload) VALUES (?,'queued',?)", kind, payload)
		if err := w.processOne(); err != nil {
			t.Fatal(err)
		}
		var status, note string
		if err := st.DB.QueryRow("SELECT status,COALESCE(error,'') FROM jobs WHERE id=?", id).Scan(&status, &note); err != nil || status != "completed" {
			t.Fatalf("%s: %s %s (%v)", kind, status, note, err)
		}
	}
	there := func(what, op, text string) {
		t.Helper()
		if own, other := took(op, text); own != 0 || other != 1 {
			t.Errorf("%s: %d calls on the panel's server, %d on the account's, want 0 and 1", what, own, other)
		}
	}

	// The rows are gone when these jobs run: the account and the mail domain still name the server.
	run("ftp.delete", `{"username":"zzroute_ftp","accountId":`+security.Itoa(accountID)+`}`)
	there("FTP login removed", "ftp.delete", "zzroute_ftp")
	run("mail.forwarder", `{"source":"info@zzroute.test","destination":"a@outside.example"}`)
	there("forwarder removed", "mail.forwarder", "info@zzroute.test")

	// A PHP setting reaches both servers; a server without that version is left out.
	exec("UPDATE nodes SET php_runtimes='8.3/fpm' WHERE id=?", second)
	run("php.configure", `{"version":"8.3","handler":"fpm","ini":{"memory_limit":"200M"}}`)
	if own, other := took("php.configure", "200M"); own != 1 || other != 1 {
		t.Errorf("php.configure: %d and %d calls, want 1 on each server", own, other)
	}
	run("php.configure", `{"version":"8.1","handler":"fpm","ini":{"memory_limit":"200M"}}`)
	if own, other := took("php.configure", "200M"); own != 1 || other != 0 {
		t.Errorf("php.configure of a version the other server lacks: %d and %d calls, want 1 and 0", own, other)
	}

	// A web stack switch of the other server changes that server and its sites only.
	site := "INSERT INTO sites(account_id,node_id,domain,document_root,engine,php_version,status) SELECT ?,?,?,'/home/zzroute/public_html','apache','8.3','active'"
	moved := exec(site, accountID, second, "zzroute.test")
	var stackBefore string
	_ = st.DB.QueryRow("SELECT COALESCE(MAX(setting_value),'') FROM settings WHERE setting_key='web.stack'").Scan(&stackBefore)
	stackJob := exec("INSERT INTO jobs(type,status,payload) VALUES ('web.stack','queued',?)", `{"stack":"openlitespeed","nodeId":`+security.Itoa(second)+`}`)
	if err := w.processOne(); err != nil {
		t.Fatal(err)
	}
	status := ""
	for range 60 { // it asks the agent every 3 seconds
		if _ = st.DB.QueryRow("SELECT status FROM jobs WHERE id=?", stackJob).Scan(&status); status == "completed" || status == "failed" {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	var nodeStack, engine, stackAfter string
	_ = st.DB.QueryRow("SELECT web_stack FROM nodes WHERE id=?", second).Scan(&nodeStack)
	_ = st.DB.QueryRow("SELECT engine FROM sites WHERE id=?", moved).Scan(&engine)
	_ = st.DB.QueryRow("SELECT COALESCE(MAX(setting_value),'') FROM settings WHERE setting_key='web.stack'").Scan(&stackAfter)
	if status != "completed" || nodeStack != "openlitespeed" || engine != "openlitespeed" || stackAfter != stackBefore {
		t.Errorf("switch of the other server: job %s, its stack %q, its site %q, the panel's setting %q (was %q)", status, nodeStack, engine, stackAfter, stackBefore)
	}
	if own, other := took("web.stack", `"action":"switch"`); own != 0 || other != 1 {
		t.Errorf("the switch: %d calls on the panel's server, %d on the other, want 0 and 1", own, other)
	}
	exec("DELETE FROM jobs WHERE status='queued'")

	// Old backups of accounts that are gone: each server deletes its own.
	exec("UPDATE backup_settings SET daily_keep=1 WHERE id=1")
	old := "INSERT INTO backups(type,status,tier,username,path,node_id,created_at) VALUES ('account','completed','daily',?,?,?,DATE_SUB(UTC_TIMESTAMP(3), INTERVAL 60 DAY))"
	exec(old, "zzhere", "/var/backups/otono/snapshots/zzhere/1", nil)
	exec(old, "zzthere", "/var/backups/otono/snapshots/zzthere/1", second)
	run("backup.retention", `{}`)
	mu.Lock()
	own, other := strings.Join(calls["own"], "\n"), strings.Join(calls["other"], "\n")
	mu.Unlock()
	if !strings.Contains(own, "snapshots/zzhere/1") || strings.Contains(own, "zzthere") {
		t.Errorf("the panel's server was asked: %s", own)
	}
	if !strings.Contains(other, "snapshots/zzthere/1") || strings.Contains(other, "zzhere") {
		t.Errorf("the other server was asked: %s", other)
	}
}
