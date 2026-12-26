package worker

import (
	"os"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestLiveWAFFollowsRules: a new account leaves its firewall to the server (wafAuto), already for its
// first site; a choice of its own goes along instead.
func TestLiveWAFFollowsRules(t *testing.T) {
	dsn := os.Getenv("OTONO_TEST_DSN")
	if dsn == "" {
		t.Skip("OTONO_TEST_DSN is not set")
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
	user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzwaf','zzwaf@outside.example','x','account','active')")
	account := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),'zzwaf.test','zzwaf','/home/zzwaf','active'", user)
	site := exec("INSERT INTO sites(account_id,node_id,domain,document_root) SELECT id,node_id,domain,'/home/zzwaf/public_html' FROM accounts WHERE id=?", account)
	w := &Worker{Store: st}
	check := func(what string, auto, on bool, mode string) {
		t.Helper()
		_, call, _, err := w.sitePayload(site)
		if err != nil {
			t.Fatal(err)
		}
		p, err := w.provisionPayload(account)
		if err != nil {
			t.Fatal(err)
		}
		first, _ := p.agent["site"].(map[string]any)
		for _, got := range []map[string]any{call, first} {
			if got["wafAuto"] != auto || got["wafEnabled"] != on || got["wafMode"] != mode {
				t.Errorf("%s: %v %v %v", what, got["wafAuto"], got["wafEnabled"], got["wafMode"])
			}
		}
	}
	check("no choice", true, false, "on")
	exec("UPDATE accounts SET waf_enabled=1,waf_mode='detection'")
	check("detection only", false, true, "detection")
	exec("UPDATE accounts SET waf_enabled=0,waf_mode='on'")
	check("off", false, false, "on")

	exec("DELETE FROM jobs")
	queued := func(node int64) (n int) {
		t.Helper()
		if err := QueueWAFSites(st, node); err != nil {
			t.Fatal(err)
		}
		_ = st.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='site.apply'").Scan(&n)
		return n
	}
	if queued(0) != 0 {
		t.Error("a site of an account with its own choice is written again")
	}
	exec("UPDATE accounts SET waf_enabled=NULL")
	if queued(999) != 0 {
		t.Error("a site of another server is written again")
	}
	if queued(0) != 1 || queued(0) != 1 {
		t.Error("the site must be queued once")
	}
}
