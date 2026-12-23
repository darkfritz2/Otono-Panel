package metricssched

import (
	"os"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestBandwidthLive: an account over its bandwidth is suspended only when the administrator chose so,
// and only such an account comes back by itself. It needs a scratch database (name starts with zz).
func TestBandwidthLive(t *testing.T) {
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
	user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzband','zzband@outside.example','x','account','active')")
	id := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),'zzband.test','zzband','/home/zzband','active'", user)
	check := func(step string, over bool, wantStatus string, wantJobs int) {
		t.Helper()
		if err := applyBandwidth(st.DB, id, over); err != nil {
			t.Fatal(step, err)
		}
		var status string
		var jobs int
		if err := st.DB.QueryRow("SELECT status,(SELECT COUNT(*) FROM jobs WHERE type IN ('account.suspend','account.unsuspend')) FROM accounts WHERE id=?", id).Scan(&status, &jobs); err != nil || status != wantStatus || jobs != wantJobs {
			t.Errorf("%s: %s with %d jobs, want %s with %d (%v)", step, status, jobs, wantStatus, wantJobs, err)
		}
	}
	check("over, setting off", true, "active", 0)
	if err := st.SetSetting("tweak.accounts.suspend_over_bandwidth", true); err != nil {
		t.Fatal(err)
	}
	check("over", true, "suspending", 1)
	check("over again while the job waits", true, "suspending", 1)
	exec("UPDATE accounts SET status='suspended' WHERE id=?", id)
	check("still over", true, "suspended", 1)
	check("below again", false, "unsuspending", 2)
	exec("UPDATE accounts SET status='suspended' WHERE id=?", id)
	check("the unsuspend failed", false, "unsuspending", 3)
	exec("UPDATE accounts SET status='suspended',suspend_reason='Unpaid' WHERE id=?", id)
	check("suspended for another reason", false, "suspended", 3)
}
