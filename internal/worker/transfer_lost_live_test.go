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

// TestTransferLostLive: an account whose server is gone comes back on another one from its uploaded
// backup, and nothing is asked of the lost server; a restore that fails can be tried again; when the
// lost server answers after all, its copy is closed. Stand-in agents; it needs an empty scratch
// database whose name starts with zz.
func TestTransferLostLive(t *testing.T) {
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
	calls := map[string][]string{}
	broken := map[string]bool{} // "server op", or "server" for all of them
	wake := ""                  // "server op": the lost server answers again from this call on
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	var since int64 // since when the server has its key; 0 as an agent from before 3.0.9, which does not say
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
				answer := map[string]any{"ok": true, "result": map[string]any{}}
				if wake == name+" "+req.Op {
					broken["dead"] = false
				}
				if broken[name] || broken[name+" "+req.Op] {
					answer = map[string]any{"ok": false, "error": "gone"}
				} else if req.Op == "backup.destination" && req.Payload["action"] == "fetch" {
					answer["result"] = map[string]any{"path": "/var/lib/otono/migrations/fetched-cpmove-zzlost-20261220T024100Z.tar.gz"}
				} else if req.Op == "backup.destination" && req.Payload["action"] == "key" {
					answer["result"] = map[string]any{"key": key, "since": since}
				} else if req.Op == "backup.adopt" {
					answer["result"] = map[string]any{"path": "/var/backups/otono/snapshots/zzlost/import-1"}
				}
				mu.Unlock()
				raw, _ := json.Marshal(answer)
				_, _ = conn.Write(append(raw, '\n'))
				conn.Close()
			}
		}()
		return "unix://" + socket
	}
	took := func(server, op, text string) (n int) {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range calls[server] {
			if strings.HasPrefix(c, op) && strings.Contains(c, text) {
				n++
			}
		}
		return n
	}
	set := func(name string, value bool) { mu.Lock(); broken[name] = value; mu.Unlock() }

	exec("UPDATE nodes SET endpoint=? WHERE is_local=1", agent("panel"))
	node := func(name, status string) int64 {
		return exec("INSERT INTO nodes(name,hostname,role,endpoint,status,web_stack) VALUES (?,?,'all',?,?,'apache')", "zz-"+name, name+".example", agent(name), status)
	}
	dead, fresh, older := node("dead", "offline"), node("fresh", "online"), node("older", "online")
	set("dead", true)
	user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzlost','zzlost@outside.example','x','account','active')")
	account := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status,ip_address) SELECT ?,(SELECT MIN(id) FROM packages),?,'zzlost.test','zzlost','/home/zzlost','transferring','192.0.2.1'", user, dead)
	exec("INSERT INTO sites(account_id,node_id,domain,document_root,engine,status) VALUES (?,?,'zzlost.test','/home/zzlost/public_html','openlitespeed','active')", account, dead)
	exec("INSERT INTO mail_domains(account_id,domain) VALUES (?,'zzlost.test')", account)
	zone := exec("INSERT INTO dns_zones(account_id,node_id,domain,primary_ns,admin_email,serial) VALUES (?,?,'zzlost.test','ns1.zz.test','a@zz.test',5)", account, fresh) // leaveServer moved it
	exec("INSERT INTO dns_records(zone_id,name,type,content,ttl) VALUES (?,'@','A','192.0.2.1',300)", zone)

	// The upload keeps the server's key, sealed; the fetch on another server gets it.
	place := exec("INSERT INTO backup_destinations(name,type,config,secret,enabled) VALUES ('zz','local','{}','{}',1)")
	backup := exec("INSERT INTO backups(account_id,type,status,path,node_id) VALUES (?,'account','completed','/x',?)", account, dead)
	upload := exec("INSERT INTO backup_uploads(backup_id,destination_id,status,remote_path) VALUES (?,?,'completed','dest:/x/cpmove-zzlost-20261220T024100Z.tar.gz.enc')", backup, place)
	keyFile := filepath.Join(t.TempDir(), "totp.key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("a", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := security.LoadTOTPKey(keyFile); err != nil {
		t.Fatal(err)
	}
	w := &Worker{Store: st}
	set("dead", false)
	if err := w.keepBackupKey(w.endpointOf(t, dead), upload); err != nil {
		t.Fatal(err)
	}
	if count("SELECT COUNT(*) FROM backup_keys k JOIN backup_uploads u ON u.key_id=k.id WHERE u.id=? AND k.node_id=? AND k.backup_key NOT LIKE ?", upload, dead, "%"+key+"%") != 1 {
		t.Error("the backup key is not kept, or not sealed")
	}
	// Installed again since, it has another key: the older upload keeps the one it was made with.
	mu.Lock()
	key = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="
	since = time.Now().Add(-time.Hour).Unix()
	mu.Unlock()
	// Two uploads the panel has no key of: only the one from after the server got this key was made with it.
	before := exec("INSERT INTO backup_uploads(backup_id,destination_id,status,remote_path,finished_at) VALUES (?,?,'completed','dest:/x/cpmove-zzlost-20261217T024100Z.tar.gz.enc',DATE_SUB(UTC_TIMESTAMP(3),INTERVAL 2 HOUR))", backup, place)
	after := exec("INSERT INTO backup_uploads(backup_id,destination_id,status,remote_path,finished_at) VALUES (?,?,'completed','dest:/x/cpmove-zzlost-20261218T024100Z.tar.gz.enc',DATE_SUB(UTC_TIMESTAMP(3),INTERVAL 30 MINUTE))", backup, place)
	later := exec("INSERT INTO backup_uploads(backup_id,destination_id,status,remote_path) VALUES (?,?,'completed','dest:/x/cpmove-zzlost-20261219T024100Z.tar.gz.enc')", backup, place)
	for range 2 {
		if err := w.keepBackupKey(w.endpointOf(t, dead), later); err != nil {
			t.Fatal(err)
		}
	}
	if count("SELECT COUNT(*) FROM backup_uploads WHERE id=? AND key_id IS NULL", before) != 1 {
		t.Error("an upload from before the server had this key was given it")
	}
	if count("SELECT COUNT(*) FROM backup_uploads a JOIN backup_uploads l ON l.key_id=a.key_id WHERE a.id=? AND l.id=?", after, later) != 1 {
		t.Error("an upload without a key, made with the server's key, did not get it")
	}
	key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	if count("SELECT COUNT(*) FROM backup_keys") != 2 || count("SELECT COUNT(DISTINCT key_id) FROM backup_uploads WHERE key_id IS NOT NULL") != 2 {
		t.Error("the keys of a server that was installed again")
	}
	set("dead", true)
	mu.Lock()
	calls = map[string][]string{}
	mu.Unlock()

	// An older move left a copy on a third server.
	exec("INSERT INTO account_transfers(account_id,from_node,to_node,username,home_dir,from_ip,to_ip,engine,status) VALUES (?,?,?,'zzlost','/home/zzlost','192.0.2.9','192.0.2.1','apache','moved')", account, older, dead)
	exec("DELETE FROM jobs")
	move := func(want string) int64 {
		t.Helper()
		exec("UPDATE accounts SET status='transferring' WHERE id=?", account)
		id := exec(`INSERT INTO account_transfers(account_id,from_node,to_node,username,home_dir,from_ip,to_ip,engine,move_dns,upload_id,undo_state) VALUES (?,?,?,'zzlost','/home/zzlost','192.0.2.1','203.0.113.2','apache',1,?,'{"status":"suspended"}')`, account, dead, fresh, upload)
		jobID := exec("INSERT INTO jobs(type,status,payload) VALUES ('account.transfer','queued',JSON_OBJECT('accountId',?,'transferId',?))", account, id)
		if err := w.processOne(); err != nil {
			t.Fatal(err)
		}
		for try := 0; count("SELECT COUNT(*) FROM jobs WHERE id=? AND status IN ('queued','running')", jobID) != 0; try++ {
			if try > 500 {
				t.Fatal("the move does not end")
			}
			time.Sleep(20 * time.Millisecond) // it runs beside the loop (offLoop)
		}
		var status, note string
		if err := st.DB.QueryRow("SELECT status,COALESCE(error,'') FROM jobs WHERE id=?", jobID).Scan(&status, &note); err != nil || status != want {
			t.Fatalf("the move: %s, %s (%v), want %s", status, note, err, want)
		}
		return id
	}

	// The new server cannot set the account up: everything is as before, and suspended as it was.
	set("fresh account.provision", true)
	move("failed")
	if count("SELECT COUNT(*) FROM accounts WHERE id=? AND node_id=? AND status='suspended' AND ip_address='192.0.2.1'", account, dead) != 1 {
		t.Error("a failed restore did not put the account's record back")
	}
	if count("SELECT COUNT(*) FROM dns_records WHERE zone_id=? AND content='192.0.2.1'", zone) != 1 || count("SELECT COUNT(*) FROM dns_zones WHERE id=? AND node_id=?", zone, fresh) != 1 {
		t.Error("the zone after a failed restore")
	}
	if took("fresh", "account.terminate", "zzlost") != 1 {
		t.Error("the part on the new server was not removed")
	}
	set("fresh account.provision", false)
	exec("DELETE FROM jobs")
	exec("UPDATE sites SET status='active'")

	// It answers again before the restore starts: nothing is put over its accounts.
	set("dead", false)
	fetched := took("fresh", "backup.destination", `"action":"fetch"`)
	move("failed")
	if took("fresh", "backup.destination", `"action":"fetch"`) != fetched || count("SELECT COUNT(*) FROM accounts WHERE id=? AND node_id=? AND status='suspended'", account, dead) != 1 {
		t.Error("a server that answers again was replaced all the same")
	}
	set("dead", true)
	exec("DELETE FROM jobs")
	exec("UPDATE sites SET status='active'")

	// It answers again while the backup is fetched, or while the account is set up: the records stay
	// or go back, and nothing is restored.
	for _, during := range []string{"fresh backup.destination", "fresh account.provision"} {
		restored := took("fresh", "backup.adopt", "")
		mu.Lock()
		wake = during
		mu.Unlock()
		move("failed")
		mu.Lock()
		wake = ""
		mu.Unlock()
		if took("fresh", "backup.adopt", "") != restored || count("SELECT COUNT(*) FROM accounts WHERE id=? AND node_id=? AND status='suspended' AND ip_address='192.0.2.1'", account, dead) != 1 {
			t.Errorf("the lost server answered during %q and was replaced all the same", during)
		}
		set("dead", true)
		exec("DELETE FROM jobs")
		exec("UPDATE sites SET status='active'")
	}

	id := move("completed")
	if n := took("dead", "", "") - took("dead", "node.ping", ""); n != 0 {
		t.Errorf("%d calls to the lost server: %v", n, calls["dead"])
	}
	if took("fresh", "backup.destination", `"backupKey":"`+key) == 0 {
		t.Error("the new server did not get the key of the encrypted backup")
	}
	if took("fresh", "backup.destination", `"action":"drop"`) == 0 {
		t.Error("the fetched archive stays on the new server")
	}
	if count("SELECT COUNT(*) FROM accounts WHERE id=? AND node_id=? AND status='active' AND ip_address='203.0.113.2'", account, fresh) != 1 ||
		count("SELECT COUNT(*) FROM sites WHERE account_id=? AND node_id=? AND engine='apache'", account, fresh) != 1 ||
		count("SELECT COUNT(*) FROM dns_records WHERE zone_id=? AND content='203.0.113.2'", zone) != 1 {
		t.Error("the panel's records do not point to the new server")
	}
	if count("SELECT COUNT(*) FROM jobs WHERE type='account.suspend' AND status='queued'") != 1 {
		t.Error("an account that was suspended is not suspended again")
	}
	if count("SELECT COUNT(*) FROM backups WHERE id=? AND node_id=?", backup, dead) != 1 {
		t.Error("the backup's server changed")
	}
	if count("SELECT COUNT(*) FROM account_transfers WHERE from_node=? AND to_node=? AND status='moved'", older, fresh) != 1 {
		t.Error("the older copy still sends its mail to the lost server")
	}

	// It answers again: its copy is closed, once, and its zone goes.
	// Also when the panel was told to forget the copy meanwhile.
	set("dead", false)
	exec("UPDATE account_transfers SET status='forgotten' WHERE id=?", id)
	if w.copyReturned() {
		t.Error("a server that is still away has come back")
	}
	exec("UPDATE nodes SET status='online' WHERE id=?", dead)
	if !w.copyReturned() {
		t.Error("the server that came back is not noticed")
	}
	w.forwardHeldMail()
	w.forwardHeldMail()
	if w.copyReturned() {
		t.Error("the closed copy is closed again and again")
	}
	if took("dead", "account.suspend", "zzlost") != 1 || took("dead", "dns.remove", "zzlost.test") != 1 {
		t.Errorf("the copy on the server that came back: %v", calls["dead"])
	}
	if tr, err := w.loadTransfer(id); err != nil || !tr.undo.Closed {
		t.Errorf("not noted as closed: %v", err)
	}

	// An account that could not come back is deleted from the panel alone.
	set("dead", true)
	exec("UPDATE nodes SET status='offline',replaced_by=? WHERE id=?", fresh, dead)
	exec("DELETE FROM jobs")
	other := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzgone','zzgone@outside.example','x','account','active')")
	gone := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),?,'zzgone.test','zzgone','/home/zzgone','active'", other, dead)
	exec("INSERT INTO mail_domains(account_id,domain) VALUES (?,'zzgone.test')", gone)
	exec("INSERT INTO jobs(type,status,payload) VALUES ('account.terminate','queued',JSON_OBJECT('accountId',?,'previousStatus','active'))", gone)
	if err := w.processOne(); err != nil {
		t.Fatal(err)
	}
	if count("SELECT COUNT(*) FROM accounts WHERE id=?", gone) != 0 {
		var note string
		_ = st.DB.QueryRow("SELECT COALESCE(error,'') FROM jobs WHERE type='account.terminate'").Scan(&note)
		t.Errorf("an account on a lost server cannot be deleted: %s", note)
	}

	// Restore from destination, a local folder: the server that has the archive is found, whichever it is.
	var archiveNode int64 = -1
	w.RestoreNew = func(_ int64, _ string, from, _, _ int64, _ map[string]any) (int64, error) {
		archiveNode = from
		return 7, nil
	}
	fetch := func() (status, message string) {
		t.Helper()
		id := exec("INSERT INTO migrations(kind,username,status,archive_path) VALUES ('restore','zzunknown','queued','cpmove-zzunknown-20261220T024100Z.tar')")
		jobID := exec("INSERT INTO jobs(type,status,payload) VALUES ('backup.fetch','queued',JSON_OBJECT('migrationId',?,'destinationId',?,'restoreAs',1))", id, place)
		if err := w.processOne(); err != nil {
			t.Fatal(err)
		}
		for try := 0; count("SELECT COUNT(*) FROM jobs WHERE id=? AND status IN ('queued','running')", jobID) != 0; try++ {
			if try > 500 {
				t.Fatal("the fetch does not end")
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err := st.DB.QueryRow("SELECT status,message FROM migrations WHERE id=?", id).Scan(&status, &message); err != nil {
			t.Fatal(err)
		}
		return status, message
	}
	exec("UPDATE jobs SET status='completed' WHERE status='queued'")
	asked := took("dead", "backup.destination", "")
	set("panel backup.destination", true)
	set("fresh backup.destination", true)
	if status, message := fetch(); status != "completed" || archiveNode != older {
		t.Errorf("an archive on another server: %s, %s, restored from server %d, want %d", status, message, archiveNode, older)
	}
	set("older backup.destination", true)
	if status, message := fetch(); status != "failed" || !strings.Contains(message, "zz-fresh: gone") || !strings.Contains(message, "zz-older: gone") {
		t.Errorf("an archive on no server: %s, %s", status, message)
	}
	exec("UPDATE backup_destinations SET type='nfs' WHERE id=?", place) // the same from everywhere: one server is asked
	if status, message := fetch(); status != "failed" || message != "gone" {
		t.Errorf("a share that cannot be read: %s, %s", status, message)
	}
	if took("dead", "backup.destination", "") != asked {
		t.Error("a server that is offline was asked")
	}
}
