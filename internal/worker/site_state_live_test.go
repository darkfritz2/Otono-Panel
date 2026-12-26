package worker

import (
	"os"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

func TestEngineOn(t *testing.T) {
	for _, c := range [][4]string{
		{"nginx_apache", "nginx", "apache", "nginx"}, {"nginx_apache", "", "apache", "apache"}, {"nginx_apache", "lsws", "apache", "apache"},
		{"apache", "nginx", "apache", "apache"}, {"lsws", "nginx", "lsws", "lsws"}, {"", "nginx", "apache", "apache"},
	} {
		if got := engineOn(c[0], c[1], c[2]); got != c[3] {
			t.Errorf("%v: %s", c, got)
		}
	}
}

// TestRestoreSiteStateLive: a restore gives sites their engine back, leaves a suspended one suspended and
// makes mail domains without a site, but not those of another account or from an uploaded archive. It
// needs an empty scratch database whose name starts with zz.
func TestRestoreSiteStateLive(t *testing.T) {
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
	one := func(query string, args ...any) string {
		t.Helper()
		var out string
		if err := st.DB.QueryRow(query, args...).Scan(&out); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return out
	}
	node := exec("INSERT INTO nodes(name,hostname,role,endpoint,status,web_stack) VALUES ('zz-web','web.example','all','unix:///nowhere','online','nginx_apache')")
	account := func(name string) int64 {
		user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,'x','account','active')", name, name+"@outside.example")
		id := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status,ip_address) SELECT ?,(SELECT MIN(id) FROM packages),?,?,?,?,'active','192.0.2.1'", user, node, name+".test", name, "/home/"+name)
		exec("INSERT INTO sites(account_id,node_id,domain,document_root,engine,status) VALUES (?,?,?,?,'apache','active')", id, node, name+".test", "/home/"+name+"/public_html")
		return id
	}
	mine, theirs := account("zzmine"), account("zztheirs")
	exec("UPDATE packages SET max_domains=0")
	exec("INSERT INTO mail_domains(account_id,domain,status) VALUES (?,'zztaken.test','active')", theirs)
	w := &Worker{Store: st}
	account("wp_zzshared")
	for _, c := range []struct {
		id        int64
		user, db  string
		want      bool
		situation string
	}{
		{mine, "zzmine", "wp_zzmine_c05d1a", true, "WordPress"},
		{mine, "zzmine", "wpstg_zzmine_582ea7", true, "a test copy"},
		{mine, "zzmine", "app_zzmine_00ff00", true, "the app catalog"},
		{mine, "zzmine", "wp_zztheirs_c05d1a", false, "another account's app"},
		{mine, "zzmine", "wp_zzmine_shop", false, "a name nobody gives"},
		{mine, "zzmine", "mysql", false, "a system database"},
		{theirs, "zzshared", "wp_zzshared_c05d1a", false, "the account wp_zzshared could own it"},
	} {
		if got, err := w.appDatabase(c.id, c.user, c.db); err != nil || got != c.want {
			t.Errorf("%s (%s): %v, %v", c.db, c.situation, got, err)
		}
	}
	// Only a site suspended by itself is saved as such, not one that was with its account.
	exec("INSERT INTO sites(account_id,node_id,domain,type,site_type,document_root,engine,status) VALUES (?,?,'zzold.test','addon','addon','/home/zztheirs/old','nginx','suspended')", theirs, node)
	saves := func() any {
		t.Helper()
		panel, _ := w.backupPanelRecords(theirs, "unix:///nowhere") // the catch-alls cannot be read here
		sites, _ := panel["sites"].([]any)
		if len(sites) != 1 || sites[0].(map[string]any)["engine"] != "nginx" || panel["mainEngine"] != "apache" {
			t.Fatalf("saved: %v", panel)
		}
		return sites[0].(map[string]any)["siteSuspended"]
	}
	if got := saves(); got != true {
		t.Errorf("a site suspended by itself: %v", got)
	}
	exec("UPDATE accounts SET status='terminating',suspended_at=UTC_TIMESTAMP(3) WHERE id=?", theirs)
	if got := saves(); got != false {
		t.Errorf("a site of a suspended account on its way out: %v", got)
	}
	exec("UPDATE accounts SET status='active',suspended_at=NULL WHERE id=?", theirs)
	w.importCPanelParts("unix:///nowhere", mine, "zzmine.test", map[string]any{"mainEngine": "nginx", "sites": []any{
		map[string]any{"domain": "zzfast.test", "type": "addon", "documentRoot": "/home/zzmine/fast", "engine": "nginx"},
		map[string]any{"domain": "zzoff.test", "type": "addon", "documentRoot": "/home/zzmine/off", "engine": "apache", "siteSuspended": true},
	}})
	if got := one("SELECT GROUP_CONCAT(domain,'=',engine,'/',status ORDER BY domain) FROM sites WHERE account_id=?", mine); got != "zzfast.test=nginx/pending,zzmine.test=nginx/active,zzoff.test=apache/suspended" {
		t.Errorf("sites: %s", got)
	}
	if got := one("SELECT COUNT(*) FROM jobs j JOIN sites s ON s.id=JSON_VALUE(j.payload,'$.siteId') WHERE j.type='site.apply' AND s.domain='zzoff.test'"); got != "0" {
		t.Errorf("%s site.apply jobs for the suspended site", got)
	}
	// www.<domain> as a site of its own: the site of <domain> gives the name up and is applied again.
	base := func() any {
		t.Helper()
		var id int64
		if err := st.DB.QueryRow("SELECT id FROM sites WHERE domain='zzmine.test'").Scan(&id); err != nil {
			t.Fatal(err)
		}
		_, call, _, err := w.sitePayload(id)
		if err != nil {
			t.Fatal(err)
		}
		return call["noWww"]
	}
	if got := base(); got != false {
		t.Errorf("noWww without a www. site: %v", got)
	}
	exec("INSERT INTO sites(account_id,node_id,domain,document_root,engine,status) VALUES (?,?,'www.zzmine.test','/home/zzmine/www','apache','active')", mine, node)
	if got := base(); got != true {
		t.Errorf("noWww with a www. site: %v", got)
	}
	queued := "SELECT COUNT(*) FROM jobs j JOIN sites s ON s.id=JSON_VALUE(j.payload,'$.siteId') WHERE j.type='site.apply' AND s.domain='zzmine.test'"
	before := one(queued)
	w.queueWWWOwner("zzfast.test")
	if got := one(queued); got != before {
		t.Errorf("queued for another name: %s, before %s", got, before)
	}
	w.queueWWWOwner("www.zzmine.test")
	if got := one(queued); got == before {
		t.Error("the site of the domain was not queued")
	}
	exec("DELETE FROM sites WHERE domain='www.zzmine.test'")
	saved := []any{"zzmine.test", "zzmail.test", "zztaken.test", "sub.zztheirs.test", "bad domain"}
	if notes := w.restoreMailDomains(mine, saved, true); len(notes) != 4 {
		t.Errorf("from an uploaded archive: %q", notes)
	}
	if notes := w.restoreMailDomains(mine, saved, false); len(notes) != 3 {
		t.Errorf("notes: %q", notes)
	}
	if got := one("SELECT GROUP_CONCAT(domain ORDER BY domain) FROM mail_domains WHERE account_id=?", mine); got != "zzfast.test,zzmail.test,zzmine.test,zzoff.test" {
		t.Errorf("mail domains: %s", got)
	}
	if got := one("SELECT COUNT(*) FROM jobs WHERE type='mail.domain' AND JSON_VALUE(payload,'$.domain')='zzmail.test'"); got != "1" {
		t.Errorf("%s jobs for the mail domain", got)
	}
	// www.<domain> in another account: a new setup of the domain leaves the name alone, and the site is
	// applied again once that account is gone.
	exec("INSERT INTO sites(account_id,node_id,domain,document_root,engine,status) VALUES (?,?,'www.zzmine.test','/home/zztheirs/www','apache','active')", theirs, node)
	p, err := w.provisionPayload(mine)
	if err != nil {
		t.Fatal(err)
	}
	if site, _ := p.agent["site"].(map[string]any); site["domain"] != "zzmine.test" || site["noWww"] != true {
		t.Errorf("provision: %v", site)
	}
	before = one(queued)
	if err := w.deleteAccountRecords(theirs); err != nil {
		t.Fatal(err)
	}
	if got := one(queued); got == before {
		t.Error("not applied again after the other account went")
	}
}
