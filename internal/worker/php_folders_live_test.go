package worker

import (
	"os"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestImportPHPFoldersLive: an import stores the folders a site's PHP needs, before its site.apply, and
// keeps a choice made in the panel. It needs a scratch database (name starts with zz).
func TestImportPHPFoldersLive(t *testing.T) {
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
	user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzphp','zzphp@outside.example','x','account','active')")
	account := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),'zzphp.test','zzphp','/home/zzphp','active'", user)
	site := exec("INSERT INTO sites(account_id,node_id,domain,type,document_root,php_version,engine,status) SELECT ?,(SELECT MIN(id) FROM nodes),'zzphp.test','main','/home/zzphp/public_html','8.3','apache','active'", account)
	w := &Worker{Store: st}
	setting := func(domain string) (value string) {
		_ = st.DB.QueryRow("SELECT COALESCE(JSON_VALUE(p.settings,'$.open_basedir'),'') FROM site_php_settings p JOIN sites s ON s.id=p.site_id WHERE s.domain=?", domain).Scan(&value)
		return value
	}
	run := func() []string {
		return w.importCPanelParts("unix:///nowhere", account, "zzphp.test", map[string]any{
			"sites":      []any{map[string]any{"domain": "zzaddon.test", "type": "addon", "documentRoot": "/home/zzphp/shop/public"}},
			"phpFolders": map[string]any{"zzphp.test": []any{"/home/zzphp/laravel", "/home/zzphp/lib"}, "zzaddon.test": []any{"/home/zzphp/shop"}},
		})
	}
	if notes := strings.Join(run(), "; "); strings.Contains(notes, "PHP to") {
		t.Errorf("not allowed: %s", notes)
	}
	if a, b := setting("zzphp.test"), setting("zzaddon.test"); a != "/home/zzphp/laravel:/home/zzphp/lib" || b != "/home/zzphp/shop" {
		t.Errorf("stored %q and %q", a, b)
	}
	var jobs int
	if err := st.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='site.apply' AND JSON_VALUE(payload,'$.siteId')=?", site).Scan(&jobs); err != nil || jobs != 1 {
		t.Errorf("%d site.apply jobs for the main site: %v", jobs, err)
	}
	exec(`UPDATE site_php_settings SET settings='{"open_basedir":"/home/zzphp/mine","file_uploads":"Off"}' WHERE site_id=?`, site)
	exec("DELETE FROM site_php_settings WHERE site_id<>?", site) // the addon site as a restore over the account finds it
	notes := strings.Join(run(), "; ")
	if got := setting("zzphp.test"); got != "/home/zzphp/mine" || !strings.Contains(notes, "open_basedir of its own") {
		t.Errorf("the panel's own choice became %q: %s", got, notes)
	}
	if got := setting("zzaddon.test"); got != "/home/zzphp/shop" {
		t.Errorf("a site that was here already got %q", got)
	}
}
