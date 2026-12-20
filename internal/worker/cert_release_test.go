package worker

import (
	"os"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestPendingCertificateReleasedLive: a certificate left pending without a job (a panel
// restart during the issue) is released, one whose job waits is not. It needs an empty
// scratch database whose name starts with zz.
func TestPendingCertificateReleasedLive(t *testing.T) {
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
	user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzcert','zzcert@outside.example','x','account','active')")
	account := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),'zzcert.test','zzcert','/home/zzcert','active'", user)
	cert := func(domain, age string) int64 {
		return exec("INSERT INTO certificates(account_id,domain,kind,status,created_at) VALUES (?,?,'acme','pending',UTC_TIMESTAMP(3) - INTERVAL "+age+")", account, domain)
	}
	lost, fresh, waiting := cert("lost.zzcert.test", "10 MINUTE"), cert("fresh.zzcert.test", "5 SECOND"), cert("waiting.zzcert.test", "10 MINUTE")
	exec("INSERT INTO jobs(type,status,payload) VALUES ('ssl.issue','queued',JSON_OBJECT('certificateId',?))", waiting)

	(&Worker{Store: st}).releaseHomeBackups()

	for id, want := range map[int64]string{lost: "failed", fresh: "pending", waiting: "pending"} {
		var status string
		if err := st.DB.QueryRow("SELECT status FROM certificates WHERE id=?", id).Scan(&status); err != nil || status != want {
			t.Errorf("certificate %d: status %q (%v), want %q", id, status, err, want)
		}
	}
}
