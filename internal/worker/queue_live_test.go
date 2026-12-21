package worker

import (
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"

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
}
