package worker

import (
	"os"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestRequeueInterruptedLive: after a restart an import goes back to the queue until it begins to
// write, and no job starts a fourth time. It needs a scratch database (name starts with zz).
func TestRequeueInterruptedLive(t *testing.T) {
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
	w := &Worker{Store: st}
	want := map[int64]string{}
	add := func(kind, status, payload string, attempts int, after string) int64 {
		t.Helper()
		res, err := st.DB.Exec("INSERT INTO jobs(type,status,payload,attempts) VALUES (?,?,?,?)", kind, status, payload, attempts)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		want[id] = after
		return id
	}
	add("migration.transfer", "running", `{"migrationId":1,"password":"sealed"}`, 1, "queued")
	add("migration.restore", "running", `{"migrationId":2}`, 2, "queued")
	add("migration.restore", "running", `{"migrationId":2}`, 3, "running")
	add("migration.restore", "completed", `{"migrationId":2}`, 1, "completed")
	add("site.apply", "running", `{"siteId":1}`, 1, "queued")
	add("backup.create", "running", `{"backupId":1}`, 1, "running")
	writing := add("migration.restore", "running", `{"migrationId":3}`, 1, "running")
	if err := (&job{worker: w, id: writing}).writes(); err != nil {
		t.Fatal(err)
	}
	w.requeueInterrupted()
	for id, status := range want {
		var got, payload string
		if err := st.DB.QueryRow("SELECT status,payload FROM jobs WHERE id=?", id).Scan(&got, &payload); err != nil || got != status {
			t.Errorf("job %d %s: %s, want %s (%v)", id, payload, got, status, err)
		}
	}
}

// TestClaimSiteAppliesLive: on OpenLiteSpeed the site.apply jobs right behind one run with it, also
// those of its account; nothing overtakes another kind of job, and a site or a busy account waits. It
// needs an empty scratch database (name starts with zz).
func TestClaimSiteAppliesLive(t *testing.T) {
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
	account := func(name string) int64 {
		user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,'x','account','active')", name, name+"@outside.example")
		return exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),?,?,?,'active'", user, name+".test", name, "/home/"+name)
	}
	site := func(account int64, domain string) int64 {
		return exec("INSERT INTO sites(account_id,node_id,domain,document_root) SELECT ?,(SELECT MIN(id) FROM nodes),?,'/home/x/public_html'", account, domain)
	}
	queue := func(kind, status string, site int64) int64 {
		return exec("INSERT INTO jobs(type,status,payload) VALUES (?,?,JSON_OBJECT('siteId',?))", kind, status, site)
	}
	one, busy := account("zzcone"), account("zzcbusy")
	a, b, c, d := site(one, "a.zzcone.test"), site(one, "b.zzcone.test"), site(one, "c.zzcone.test"), site(busy, "d.zzcbusy.test")
	exec("DELETE FROM jobs")
	first := &job{id: queue("site.apply", "running", a)}
	first.payload.SiteID = a
	exec("INSERT INTO jobs(type,status,payload) VALUES ('backup.create','running',JSON_OBJECT('accountId',?))", busy)
	queue("site.apply", "queued", a) // the first one's own site again
	wantB := queue("site.apply", "queued", b)
	queue("site.apply", "queued", b) // twice
	queue("site.apply", "queued", d) // its account has a running job
	exec("INSERT INTO jobs(type,status,payload) VALUES ('php.install','queued','{}')")
	queue("site.apply", "queued", c) // behind another kind of job
	w := &Worker{Store: st}
	if got := w.claimSiteApplies(first); len(got) != 0 {
		t.Errorf("claimed %d jobs on another web server", len(got))
	}
	if err := st.SetSetting("web.stack", "openlitespeed"); err != nil {
		t.Fatal(err)
	}
	got := w.claimSiteApplies(first)
	if len(got) != 1 || got[0].id != wantB || got[0].payload.SiteID != b {
		t.Fatalf("claimed %d jobs, want only job %d", len(got), wantB)
	}
	var running int
	if err := st.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='site.apply' AND status='running'").Scan(&running); err != nil || running != 2 {
		t.Errorf("%d running, want 2 (%v)", running, err)
	}
}
