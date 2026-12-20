package worker

import (
	"os"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestLSCachePayloadLive: site.apply carries the switch and the shared folder's name, also for an
// alias. It needs a scratch database (name starts with zz).
func TestLSCachePayloadLive(t *testing.T) {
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
	user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzlsc','zzlsc@outside.example','x','account','active')")
	account := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),'zzlsc.test','zzlsc','/home/zzlsc','active'", user)
	add := func(domain, root, kind string, on bool) int64 {
		return exec("INSERT INTO sites(account_id,node_id,domain,document_root,site_type,lscache) SELECT id,node_id,?,?,?,? FROM accounts WHERE id=?", domain, root, kind, on, account)
	}
	w := &Worker{Store: st}
	for id, want := range map[int64]struct {
		on   bool
		site string
	}{
		add("zzlsc.test", "/home/zzlsc/public_html", "main", true):      {true, "zzlsc.test"},
		add("zz-alias.test", "/home/zzlsc/public_html", "alias", false): {true, "zzlsc.test"},
		add("zz-off.test", "/home/zzlsc/off", "addon", false):           {false, "zz-off.test"},
	} {
		_, call, skip, err := w.sitePayload(id)
		if err != nil || skip || call["lscache"] != want.on || call["lscacheSite"] != want.site {
			t.Errorf("site %d: %v %v, want %v (skip %v, %v)", id, call["lscache"], call["lscacheSite"], want, skip, err)
		}
	}
}

func TestWordpressPluginActive(t *testing.T) {
	info := func(active bool) map[string]any {
		return map[string]any{"info": map[string]any{"plugins": []any{
			map[string]any{"slug": "other", "active": true},
			map[string]any{"slug": lscachePlugin, "active": active},
		}}}
	}
	if !wordpressPluginActive(info(true), lscachePlugin) || wordpressPluginActive(info(false), lscachePlugin) {
		t.Error("active state not read")
	}
	if wordpressPluginActive(info(true), "missing") || wordpressPluginActive(nil, lscachePlugin) {
		t.Error("a missing plugin counts as active")
	}
}
