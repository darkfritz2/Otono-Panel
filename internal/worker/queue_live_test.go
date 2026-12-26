package worker

import (
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestBackupQueueOrderLive: backups run off the job loop, so the queue itself keeps their
// order: an account's jobs wait for its running backup, other accounts move on, and retention
// waits for the backups queued before it. It needs an empty scratch database (name starts
// with zz).
func TestBackupQueueOrderLive(t *testing.T) {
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
	exec("DELETE FROM jobs")

	// A job that runs long is given up only when nothing moves any more.
	started := func(hours int) int64 {
		return exec("INSERT INTO jobs(type,status,payload,started_at) VALUES ('migration.restore','running','{}',UTC_TIMESTAMP(3) - INTERVAL ? HOUR)", hours)
	}
	moving, silent, lost, endless, young := started(30), started(30), started(30), started(24*8), started(5)
	jobActive(moving, time.Minute)
	jobActive(silent, 7*time.Hour)
	jobActive(endless, 0)
	(&Worker{Store: st}).reapStuck()
	for id, want := range map[int64]string{moving: "running", silent: "failed", lost: "failed", endless: "failed", young: "running"} {
		var got string
		if err := st.DB.QueryRow("SELECT status FROM jobs WHERE id=?", id).Scan(&got); err != nil || got != want {
			t.Errorf("job %d is %s, want %s (%v)", id, got, want, err)
		}
	}
	exec("DELETE FROM jobs")
	account := func(name string) int64 {
		user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,'x','account','active')", name, name+"@outside.example")
		return exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),?,?,?,'active'", user, name+".test", name, "/home/"+name)
	}
	one, two := account("zzqone"), account("zzqtwo")
	backup := exec("INSERT INTO backups(account_id,type,kind,status) VALUES (?,'account','full','queued')", one)
	create := exec("INSERT INTO jobs(type,status,payload) VALUES ('backup.create','queued',JSON_OBJECT('backupId',?))", backup)
	retention := exec("INSERT INTO jobs(type,status,payload) VALUES ('backup.retention','queued','{}')")
	sameAccount := exec("INSERT INTO jobs(type,status,payload) VALUES ('account.suspend','queued',JSON_OBJECT('accountId',?))", one)
	otherAccount := exec("INSERT INTO jobs(type,status,payload) VALUES ('account.suspend','queued',JSON_OBJECT('accountId',?))", two)

	w := &Worker{Store: st}
	// The server a job runs on: noted when it starts, by any id that leads to one.
	other := exec("INSERT INTO nodes(name,role,endpoint,status,is_local) VALUES ('zz-other','edge','tls://198.51.100.9:7443','online',0)")
	here := exec("INSERT INTO jobs(type,status,payload) VALUES ('web.stack','completed','{\"nodeId\":0}')")
	named := exec("INSERT INTO jobs(type,status,payload) VALUES ('node.php','completed',JSON_OBJECT('nodeId',?))", other)
	exec("UPDATE accounts SET node_id=? WHERE id=?", other, two)
	for id, want := range map[int64]string{create: "local", otherAccount: "other", retention: "none", here: "local", named: "other"} {
		w.noteServer(id)
		var got string
		if err := st.DB.QueryRow("SELECT COALESCE((SELECT IF(n.is_local=1,'local','other') FROM nodes n WHERE n.id=j.node_id),'none') FROM jobs j WHERE j.id=?", id).Scan(&got); err != nil || got != want {
			t.Errorf("job %d is noted on %q, want %q (%v)", id, got, want, err)
		}
	}
	exec("UPDATE accounts SET node_id=(SELECT id FROM nodes WHERE is_local=1) WHERE id=?", two)
	exec("DELETE FROM jobs WHERE id IN (?,?)", here, named)
	exec("DELETE FROM nodes WHERE id=?", other)

	next := func() int64 {
		t.Helper()
		query, err := w.nextJobQuery()
		if err != nil {
			t.Fatal(err)
		}
		var id int64
		var kind string
		var raw []byte
		if err := st.DB.QueryRow(query).Scan(&id, &kind, &raw); err != nil && !errors.Is(err, sql.ErrNoRows) {
			t.Fatal(err)
		}
		return id
	}
	if got := next(); got != create {
		t.Fatalf("first job %d, want the backup %d", got, create)
	}
	// Two backups of other accounts run: this one is held, and its account's suspend with it.
	busy := []int64{}
	for range 2 {
		busy = append(busy, exec("INSERT INTO jobs(type,status,payload) VALUES ('backup.upload','running','{}')"))
	}
	if got := next(); got != otherAccount {
		t.Fatalf("beside a held backup job %d runs, want the other account's %d", got, otherAccount)
	}
	for _, id := range busy {
		exec("UPDATE jobs SET status='completed' WHERE id=?", id)
	}
	exec("UPDATE jobs SET status='running' WHERE id=?", create)
	// The backup runs: retention and the same account's suspend wait, the other account moves on.
	if got := next(); got != otherAccount {
		t.Fatalf("beside a running backup job %d runs, want %d (not retention %d, not the same account's %d)", got, otherAccount, retention, sameAccount)
	}
	exec("UPDATE jobs SET status='completed' WHERE id IN (?,?)", create, otherAccount)
	if got := next(); got != retention {
		t.Fatalf("after the backup job %d runs, want retention %d", got, retention)
	}

	// Moves: one at a time onto a server, beside one onto another.
	exec("UPDATE jobs SET status='completed'")
	first := exec("INSERT INTO nodes(name,hostname,role,endpoint,status) VALUES ('zz-q1','','all','q1','online')")
	second := exec("INSERT INTO nodes(name,hostname,role,endpoint,status) VALUES ('zz-q2','','all','q2','online')")
	move := func(account, to int64) int64 {
		id := exec("INSERT INTO account_transfers(account_id,from_node,to_node,username,home_dir,from_ip,to_ip,engine) SELECT id,node_id,?,username,home_dir,'','','apache' FROM accounts WHERE id=?", to, account)
		return exec("INSERT INTO jobs(type,status,payload) VALUES ('account.transfer','queued',JSON_OBJECT('accountId',?,'transferId',?))", account, id)
	}
	three := account("zzqthree")
	running, held, elsewhere := move(one, first), move(two, first), move(three, second)
	exec("UPDATE jobs SET status='running' WHERE id=?", running)
	if got := next(); got != elsewhere {
		t.Fatalf("beside a move onto the same server job %d runs, want %d onto another", got, elsewhere)
	}
	exec("UPDATE jobs SET status='completed' WHERE id IN (?,?)", running, elsewhere)
	if got := next(); got != held {
		t.Fatalf("after the move job %d runs, want the next one %d", got, held)
	}
	exec("DELETE FROM account_transfers")

	// Restore from destination: one archive at a time, and not while a restore waits or an account is made.
	exec("UPDATE jobs SET status='completed'")
	fetch := exec("INSERT INTO jobs(type,status,payload) VALUES ('backup.fetch','queued','{}')")
	if got := next(); got != fetch {
		t.Fatalf("job %d runs, want the fetch %d", got, fetch)
	}
	for _, busy := range [][2]string{{"backup.fetch", "running"}, {"migration.restore", "running"}, {"account.provision", "running"}} {
		id := exec("INSERT INTO jobs(type,status,payload) VALUES (?,?,'{}')", busy[0], busy[1])
		if got := next(); got != 0 {
			t.Errorf("beside a %s %s job %d runs, want none", busy[1], busy[0], got)
		}
		exec("UPDATE jobs SET status='completed' WHERE id=?", id)
	}
	restore := exec("INSERT INTO jobs(type,status,payload) VALUES ('migration.restore','queued','{}')")
	if got := next(); got != restore {
		t.Errorf("job %d runs, want the queued restore %d before the next fetch", got, restore)
	}
	// Archives are unpacked one at a time; a direct copy waits for none of them.
	exec("UPDATE jobs SET status='completed' WHERE type='backup.fetch'")
	unpacking := exec("INSERT INTO jobs(type,status,payload) VALUES ('migration.restore','running','{}')")
	if got := next(); got != 0 {
		t.Errorf("beside an archive being unpacked job %d runs, want none", got)
	}
	direct := exec(`INSERT INTO jobs(type,status,payload) VALUES ('migration.restore','queued','{"remote":{"host":"x"}}')`)
	if got := next(); got != direct {
		t.Errorf("beside an archive being unpacked job %d runs, want the direct copy %d", got, direct)
	}
	exec(`UPDATE jobs SET payload='{"remote":{"host":"x"}}' WHERE id=?`, unpacking)
	if got := next(); got != restore {
		t.Errorf("beside a direct copy job %d runs, want the restore %d", got, restore)
	}
	// An account's later jobs do not overtake its waiting archive, and each server unpacks its own.
	exec("UPDATE jobs SET status='completed'")
	exec("INSERT INTO jobs(type,status,payload) VALUES ('migration.restore','running',JSON_OBJECT('accountId',?))", one)
	held = exec("INSERT INTO jobs(type,status,payload) VALUES ('migration.restore','queued',JSON_OBJECT('accountId',?))", two)
	exec("INSERT INTO jobs(type,status,payload) VALUES ('account.package','queued',JSON_OBJECT('accountId',?))", two)
	if got := next(); got != 0 {
		t.Errorf("job %d runs, want none before the archive %d of its account", got, held)
	}
	exec("UPDATE accounts SET node_id=? WHERE id=?", exec("INSERT INTO nodes(name,hostname,endpoint) VALUES ('zzq','zzq.example','tls://zzq.example:9443')"), two)
	if got := next(); got != held {
		t.Errorf("beside an archive on another server job %d runs, want %d", got, held)
	}
}
