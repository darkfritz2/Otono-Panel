package api

import (
	"slices"
	"testing"

	"otonopanel/v3/internal/store"
)

// TestLiveLSCache runs the LiteSpeed Cache API (docs/LITESPEED.md) against a scratch database.
// No agent answers here, so the sizes are unknown and the jobs stay queued.
func TestLiveLSCache(t *testing.T) {
	l := newLive(t)
	account, _ := l.account("zzcache")
	other, _ := l.account("zzother")
	site := int64(l.count("SELECT id FROM sites WHERE account_id=?", account))
	foreign := int64(l.count("SELECT id FROM sites WHERE account_id=?", other))
	add := func(domain, root, kind string) int64 {
		return l.exec("INSERT INTO sites(account_id,node_id,domain,document_root,site_type) SELECT id,node_id,?,?,? FROM accounts WHERE id=?", domain, root, kind, account)
	}
	alias := add("zz-alias.test", "/home/zzcache/public_html", "alias")
	redirect := add("zz-redirect.test", "/home/zzcache/public_html", "redirect")
	appSite := add("zz-app.test", "/home/zzcache/app", "addon")
	l.exec("INSERT INTO app_services(account_id,name,runtime,port,app_root,status,domain) VALUES (?,'zzapp','node',31999,'apps/x','running','zz-app.test')", account)
	wp := l.exec("INSERT INTO app_services(account_id,name,runtime,app_root,status,domain) VALUES (?,'zzwp','wordpress','public_html','active','zzcache.test')", account)
	foreignWP := l.exec("INSERT INTO app_services(account_id,name,runtime,app_root,status,domain) VALUES (?,'zzwp','wordpress','public_html','active','zzother.test')", other)
	owner := l.signedIn("zzcache", testPassword)
	admin := l.browser()
	admin.userPort = false
	if status := admin.login("admin", testPassword); status != 200 {
		t.Fatalf("sign-in of admin: status %d", status)
	}
	const mine, server = "/api/account/lscache", "/api/server/lscache"
	on := func(ids ...int64) map[string]any { return map[string]any{"sites": ids, "enabled": true} }

	// Without LiteSpeed: the customer gets the reason, the administrator also what there is instead.
	if err := l.s.Store.SetSetting("web.stack", "apache"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{mine, mine + "/purge", mine + "/plugin"} {
		method := map[bool]string{true: "GET", false: "POST"}[path == mine]
		if out := owner.want(409, method, path, map[string]any{}); errorCode(out) != "not_available" {
			t.Errorf("%s: %v", path, out)
		}
	}
	if out := admin.want(200, "GET", server, nil); out["available"] != false || out["instead"] == "" {
		t.Errorf("on apache: %v", out)
	}
	admin.want(409, "PATCH", server, on(site))

	if err := l.s.Store.SetSetting("web.stack", "openlitespeed"); err != nil {
		t.Fatal(err)
	}
	list := owner.want(200, "GET", mine, nil)
	if sites := list["sites"].([]any); len(sites) != 2 || list["statusError"] == nil || list["root"] != nil {
		t.Errorf("own list (the site and the app): %v", list)
	}
	if n := len(admin.want(200, "GET", server, nil)["sites"].([]any)); n != 3 {
		t.Errorf("%d sites for the administrator, want 3", n)
	}

	// Only own sites, no alias or redirect by itself, no app.
	for _, id := range []int64{foreign, alias, redirect} {
		owner.want(404, "PATCH", mine, on(id))
		owner.want(404, "POST", mine+"/purge", map[string]any{"sites": []int64{id}})
	}
	owner.want(409, "PATCH", mine, on(appSite))
	owner.want(400, "PATCH", mine, on())
	owner.want(403, "GET", server, nil)
	if n := l.count("SELECT COUNT(*) FROM jobs"); n != 0 {
		t.Fatalf("%d jobs after refusals", n)
	}

	// On for the site and its alias, not for the redirect; a new alias follows by itself.
	owner.want(200, "PATCH", mine, on(site))
	if n := l.count("SELECT SUM(lscache) FROM sites WHERE id IN (?,?)", site, alias); n != 2 {
		t.Errorf("site and alias: %d on", n)
	}
	if n := l.count("SELECT COUNT(*) FROM sites WHERE lscache=1"); n != 2 {
		t.Errorf("%d sites on, want 2", n)
	}
	if n := l.count("SELECT COUNT(*) FROM jobs WHERE type='site.apply' AND JSON_VALUE(payload,'$.siteId') IN (?,?)", site, alias); n != 2 || l.count("SELECT COUNT(*) FROM jobs") != 2 {
		t.Errorf("%d site.apply jobs, want 2", n)
	}
	late := add("zz-late.test", "/home/zzcache/public_html", "alias")
	var enabled bool
	var folder string
	if err := l.s.Store.DB.QueryRow("SELECT "+store.LSCacheOnSQL+","+store.LSCacheSiteSQL+" FROM sites s WHERE s.id=?", late).Scan(&enabled, &folder); err != nil || !enabled || folder != "zzcache.test" {
		t.Errorf("late alias: %v %q %v", enabled, folder, err)
	}

	// Emptying: one job at a time for the account, the whole server for the administrator.
	owner.want(202, "POST", mine+"/purge", map[string]any{"all": true})
	owner.want(409, "POST", mine+"/purge", map[string]any{"all": true})
	admin.want(202, "POST", server+"/purge", map[string]any{"all": true})
	if n := l.count("SELECT COUNT(*) FROM jobs WHERE type='lscache.purge' AND JSON_VALUE(payload,'$.all') IS NULL"); n != 1 {
		t.Errorf("%d own purge jobs, want 1: a customer's \"all\" must not be the server's", n)
	}

	// The plugin: own WordPress sites only, one job per account, a busy account is named.
	owner.want(404, "POST", mine+"/plugin", map[string]any{"apps": []int64{wp, foreignWP}, "enable": true})
	owner.want(202, "POST", mine+"/plugin", map[string]any{"apps": []int64{wp}, "enable": true})
	out := admin.want(202, "POST", server+"/plugin", map[string]any{"apps": []int64{wp, foreignWP}, "enable": true})
	if busy := out["busy"].([]any); !slices.Contains(busy, any("zzcache")) || out["queued"] != float64(1) {
		t.Errorf("plugin on both: %v", out)
	}
	if n := l.count("SELECT COUNT(*) FROM jobs WHERE type='wordpress.lscache'"); n != 2 {
		t.Errorf("%d plugin jobs, want 2", n)
	}

	// An extra user with "websites" only: may turn the cache off, not on, and sees no WordPress.
	l.exec("UPDATE sites SET lscache=0")
	token := owner.want(201, "POST", "/api/account/tokens", map[string]any{"currentPassword": testPassword, "name": "web", "areas": []string{"websites"}, "days": 1})
	limited := l.bearer(token["token"].(string))
	if out := limited.want(200, "GET", mine, nil); out["wordpress"] != false {
		t.Errorf("limited user sees WordPress: %v", out)
	}
	limited.want(403, "PATCH", mine, on(site))
	limited.want(403, "POST", mine+"/plugin", map[string]any{"apps": []int64{wp}, "enable": false})

	// The feature switched off for the account.
	l.exec("UPDATE feature_items SET enabled=0 WHERE feature_key='lscache'")
	owner.want(403, "GET", mine, nil)
}
