package api

import (
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/metricssched"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
	"otonopanel/v3/internal/worker"
)

// ownValuesLive: a server with its own value of a setting keeps it when the common one changes
// and when it comes back, and follows the common one again when told to. Run by
// TestLiveNodeRouting.
func ownValuesLive(t *testing.T, l *liveTest, admin *person, own, other *limitsAgent, second int64) {
	forget := func() { own.took("", ""); other.took("", "") }
	node := "?node=" + security.Itoa(second)
	settings := "/api/nodes/" + security.Itoa(second) + "/settings"
	state := func(name string) string {
		t.Helper()
		for _, v := range admin.want(200, "GET", "/api/nodes/settings", nil)["items"].([]any) {
			item := v.(map[string]any)
			if item["name"] == name && item["server"] == "zz-two" {
				if item["own"] == true {
					return "own " + item["state"].(string)
				}
				return item["state"].(string)
			}
		}
		return "none"
	}
	logs := func(rotate int) map[string]any {
		return map[string]any{"period": "daily", "rotate": rotate, "compress": true}
	}
	const path = "/api/server/log-retention"

	admin.want(200, "PUT", path, logs(11))
	if got := state("logs.retention"); got != "applied" {
		t.Errorf("a setting the server took shows as %q", got)
	}
	forget()
	admin.want(200, "PUT", path+node, logs(3))
	if own.took("logs.retention", "") != 0 || other.took("logs.retention", `"rotate":3`) != 1 {
		t.Error("a server's own value did not go to that server only")
	}
	if got := state("logs.retention"); got != "own applied" {
		t.Errorf("its own value shows as %q", got)
	}
	admin.want(200, "PUT", path, logs(12))
	if own.took("logs.retention", `"rotate":12`) != 1 || other.took("logs.retention", "") != 0 {
		t.Error("the common value overwrote a server's own")
	}
	worker.ReplaySettings(l.s.Store, l.s.Agent, second)
	if other.took("logs.retention", `"rotate":3`) != 1 || other.took("logs.retention", `"rotate":12`) != 0 {
		t.Error("a server that came back did not get its own value")
	}
	forget()
	admin.want(200, "DELETE", settings+"?name=logs.retention", nil)
	if other.took("logs.retention", `"rotate":12`) != 1 || state("logs.retention") != "applied" {
		t.Error("a server that follows again did not get the common value")
	}
	admin.want(404, "DELETE", settings+"?name=logs.retention", nil)

	// A server that refuses is shown, also by "send again".
	other.broken = true
	admin.want(200, "PUT", path, logs(13))
	if got := state("logs.retention"); got != "failed" {
		t.Errorf("a refused setting shows as %q", got)
	}
	other.broken = false
	worker.ReplaySettings(l.s.Store, l.s.Agent, second)
	if got := state("logs.retention"); got != "applied" {
		t.Errorf("after sending it again: %q", got)
	}
	forget()
	admin.want(202, "POST", settings, nil)
	for range 200 { // it runs in the background: the next checks start after it
		if other.took("logs.retention", "") > 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
		worker.ReplaySettings(l.s.Store, l.s.Agent, second)
	}

	// Postfix is kept by key: only the one the server has of its own is left out.
	postfix := func(set map[string]string) map[string]any { return map[string]any{"settings": set} }
	admin.want(200, "PATCH", "/api/server/config/postfix"+node, postfix(map[string]string{"message_size_limit": "1000"}))
	forget()
	admin.want(200, "PATCH", "/api/server/config/postfix", postfix(map[string]string{"message_size_limit": "2000", "mailbox_size_limit": "0"}))
	if other.took("config.postfix", "message_size_limit") != 0 || own.took("config.postfix", `"message_size_limit":"2000"`) != 1 {
		t.Error("a common Postfix value overwrote the server's own, or missed the panel's server")
	}
	if state("config.postfix:mailbox_size_limit") != "applied" || state("config.postfix:message_size_limit") != "own applied" {
		t.Errorf("Postfix states: %q and %q", state("config.postfix:mailbox_size_limit"), state("config.postfix:message_size_limit"))
	}
	admin.want(200, "DELETE", settings+"?name=config.postfix:message_size_limit", nil)

	// A relay's password is not stored in clear, and not shown.
	admin.want(200, "PUT", "/api/mail/relay"+node, map[string]any{"enabled": true, "host": "smtp.example.com", "port": 587, "username": "u", "password": "zz-own-secret"})
	if l.count("SELECT COUNT(*) FROM node_setting_servers WHERE payload LIKE '%zz-own-secret%'") != 0 || strings.Contains(toText(admin.want(200, "GET", "/api/nodes/settings", nil)), "zz-own") {
		t.Error("the password of a server's own relay is readable")
	}
	admin.want(200, "DELETE", settings+"?name=mail.relay", nil)

	// A scanner of one server.
	l.exec("DELETE FROM jobs WHERE type='mail.scanners'")
	admin.want(202, "POST", "/api/mail/scanners"+node, map[string]any{"spam": true})
	if l.count("SELECT COUNT(*) FROM jobs WHERE type='mail.scanners' AND JSON_VALUE(payload,'$.nodeId')=?", second) != 1 {
		t.Error("the scanner job does not name the server")
	}
	l.exec("DELETE FROM jobs WHERE type='mail.scanners'")

	// Security settings: one key at a time is kept whole, and closing the homes is not repeated.
	admin.want(200, "POST", "/api/security/isolation", map[string]any{"hidepid": true, "homes": true})
	admin.want(200, "POST", "/api/security/isolation", map[string]any{"tmp": true})
	forget()
	worker.ReplaySettings(l.s.Store, l.s.Agent, second)
	if other.took("security.isolation", `{"hidepid":true,"tmp":true}`) != 1 {
		t.Error("a server that came back did not get the isolation as it was set")
	}
	forget()
	admin.want(200, "POST", "/api/security/center/smtp", map[string]any{"check": true, "enable": true})
	if own.took("security.smtp", "") != 1 || other.took("security.smtp", "") != 0 || state("security.smtp") != "none" {
		t.Error("a check of the SMTP restriction was sent on or kept")
	}
	admin.want(200, "POST", "/api/security/center/process-killer-run", map[string]any{})
	if own.took("security.prockill", "") != 1 || other.took("security.prockill", "") != 1 {
		t.Error("the process killer did not run on both servers")
	}

	// Closing the homes is done once: no own value, and servers with one are not left out.
	homes := map[string]any{"homes": true}
	admin.want(200, "POST", "/api/security/isolation"+node, homes)
	if l.count("SELECT COUNT(*) FROM node_setting_servers WHERE name='security.isolation' AND payload<>''") != 0 {
		t.Error("closing the homes of one server gave it a value of its own")
	}
	admin.want(200, "POST", "/api/security/isolation"+node, map[string]any{"tmp": false})
	forget()
	admin.want(200, "POST", "/api/security/isolation", homes)
	if own.took("security.isolation", `"homes":true`) != 1 || other.took("security.isolation", `"homes":true`) != 1 {
		t.Error("the homes were not closed on every server")
	}
	l.exec("DELETE FROM node_setting_servers WHERE name='security.isolation'")
	admin.want(409, "POST", "/api/security/center/process-killer"+node, map[string]any{"enable": true, "names": []string{"xmrig"}})
	admin.want(200, "GET", "/api/mail/tls"+node, nil)
	if own.took("mail.tls", "") != 0 || other.took("mail.tls", "") != 1 {
		t.Error("the mail certificates of the chosen server were not the ones shown")
	}

	// New accounts start with the same files on every server; the watchdog is one server's.
	forget()
	long := "public_html/" + strings.Repeat("a", 150)
	for _, path := range []string{"public_html/index.html", long} {
		admin.want(200, "POST", "/api/server/skeleton", map[string]any{"action": "write", "path": path, "content": "zz"})
	}
	if own.took("server.skeleton", "") != 2 || other.took("server.skeleton", "") != 2 {
		t.Error("the skeleton files did not reach both servers")
	}
	admin.want(200, "PATCH", "/api/server/watchdog"+node, map[string]any{"service": "httpd", "monitor": false})
	if own.took("watchdog", "") != 0 || other.took("watchdog", `"set"`) != 1 {
		t.Error("the watchdog of the chosen server was not the one changed")
	}
	admin.want(200, "PATCH", "/api/server/time", map[string]any{"timezone": "Europe/Berlin", "syncNow": true})
	admin.want(200, "PATCH", "/api/server/time", map[string]any{"servers": []string{"ntp1.example.net"}})
	forget()
	worker.ReplaySettings(l.s.Store, l.s.Agent, second)
	if other.took("server.time.set", `{"servers":["ntp1.example.net"],"timezone":"Europe/Berlin"}`) != 1 {
		t.Error("a server that came back did not get the clock as it was set")
	}

	oneServerLive(t, l, admin, own, other, second)
	exceptionsLive(t, l, admin, own, other, second)
	addressesLive(t, l, admin, own, other, second)

	// The rule set goes to every server with Apache, or to the chosen one.
	l.exec("UPDATE nodes SET web_stack='apache' WHERE id=?", second)
	before := l.s.webStack()
	if err := l.s.Store.SetSetting("web.stack", "apache"); err != nil {
		t.Fatal(err)
	}
	installed := map[string]map[string]any{"waf.crs": {"installed": true, "enabled": true, "version": "4.0.0"}}
	own.results, other.results = installed, installed
	l.exec("DELETE FROM jobs WHERE type='site.apply'")
	follows, _ := l.account("zzwafauto")
	chose, _ := l.account("zzwafown")
	l.exec("UPDATE accounts SET waf_enabled=1,waf_mode='detection' WHERE id=?", chose)
	applies := func(account int64) int {
		return l.count("SELECT COUNT(*) FROM jobs j JOIN sites s ON s.id=JSON_VALUE(j.payload,'$.siteId') WHERE j.type='site.apply' AND j.status='queued' AND s.account_id=?", account)
	}
	crs := map[string]any{"action": "install", "confirm": true}
	admin.want(200, "POST", "/api/security/crs", crs)
	if own.took("waf.crs", `"install"`) != 1 || other.took("waf.crs", `"install"`) != 1 {
		t.Error("the rule set was not installed on both servers")
	}
	// The firewall of an account follows the rules; a choice of its own stays.
	if applies(follows) != 1 || applies(chose) != 0 {
		t.Errorf("%d and %d sites written again after the rules came, want 1 and 0", applies(follows), applies(chose))
	}
	wafPath := "/api/accounts/" + security.Itoa(follows) + "/waf"
	forgetWAFStatus()
	if out := admin.want(200, "GET", wafPath, nil); out["automatic"] != true || out["enabled"] != true || out["mode"] != "on" {
		t.Errorf("an account without a choice: %v", out)
	}
	admin.want(200, "PATCH", wafPath, map[string]any{"enabled": false})
	if out := admin.want(200, "GET", wafPath, nil); out["automatic"] != false || out["enabled"] != false {
		t.Errorf("an account that turned it off: %v", out)
	}
	admin.want(200, "PATCH", wafPath, map[string]any{"automatic": true, "enabled": false, "mode": "detection"})
	if out := admin.want(200, "GET", wafPath, nil); out["automatic"] != true || out["enabled"] != true || out["mode"] != "on" {
		t.Errorf("an account back on automatic: %v", out)
	}
	if on, _ := l.s.Store.Setting(store.CommonCRSKey, false).(bool); !on {
		t.Error("a server that joins would not get the rule set")
	}
	l.exec("DELETE FROM jobs WHERE type='site.apply'")
	admin.want(200, "POST", "/api/security/crs"+node, map[string]any{"action": "disable", "confirm": true})
	if n := l.count("SELECT COUNT(*) FROM jobs j JOIN sites s ON s.id=JSON_VALUE(j.payload,'$.siteId') WHERE j.type='site.apply' AND s.node_id<>?", second); n != 0 {
		t.Errorf("%d sites of other servers written again", n)
	}
	if on, _ := l.s.Store.Setting(store.CommonCRSKey, false).(bool); !on || own.took("waf.crs", `"disable"`) != 0 || other.took("waf.crs", `"disable"`) != 1 {
		t.Error("the rules were not switched off on the chosen server only")
	}
	admin.want(200, "POST", "/api/security/crs", crs)
	if own.took("waf.crs", `"install"`) != 1 || other.took("waf.crs", `"install"`) != 0 {
		t.Error("a change for all servers reached the one where the rules were turned off")
	}
	admin.want(409, "POST", "/api/security/crs"+node, map[string]any{"action": "settings", "channel": "lts", "auto": true})
	admin.want(200, "POST", "/api/security/crs"+node, map[string]any{"action": "enable", "confirm": true})
	forget()
	admin.want(200, "POST", "/api/security/crs", crs)
	if other.took("waf.crs", `"install"`) != 1 {
		t.Error("a server whose rules are on again does not follow the others")
	}
	other.results = map[string]map[string]any{"waf.crs": {"installed": false}}
	forgetWAFStatus()
	first, _ := l.s.Store.ControlNodeID()
	if l.s.wafOff(first) != "" || l.s.wafOff(second) == "" {
		t.Errorf("the WAF switch of an account: %q on the first server, %q on the second", l.s.wafOff(first), l.s.wafOff(second))
	}
	own.results, other.results = nil, nil
	if err := l.s.Store.SetSetting("web.stack", before); err != nil {
		t.Fatal(err)
	}

	// The first server has its own value: the common one goes to the next, or is refused.
	local, _ := l.s.Store.ControlNodeID()
	if err := worker.SaveOwn(l.s.Store, local, "logs.retention", "logs.retention", logs(1)); err != nil {
		t.Fatal(err)
	}
	forget()
	admin.want(200, "PUT", path, logs(14))
	if own.took("logs.retention", "") != 0 || other.took("logs.retention", `"rotate":14`) != 1 {
		t.Error("the common value did not pass over the first server's own")
	}
	admin.want(200, "PUT", path+node, logs(2))
	if code, out := admin.call("PUT", path, logs(15)); code != 409 || errorCode(out) != "all_own" {
		t.Errorf("a common value nobody follows: %d %v", code, out)
	}
	admin.want(200, "GET", path, nil)
	l.exec("DELETE FROM node_setting_servers")
	forget()
}

// oneServerLive: what acts on one machine acts on the chosen one, and what covers all of them does.
func oneServerLive(t *testing.T, l *liveTest, admin *person, own, other *limitsAgent, second int64) {
	t.Helper()
	node := "?node=" + security.Itoa(second)
	forget := func() { own.took("", ""); other.took("", "") }
	var panel, name string
	if err := l.s.Store.DB.QueryRow("SELECT (SELECT name FROM nodes WHERE is_local=1),(SELECT name FROM nodes WHERE id=?)", second).Scan(&panel, &name); err != nil {
		t.Fatal(err)
	}
	// A reboot asks for the name of the server it restarts.
	forget()
	reboot := func(confirm string) map[string]any { return map[string]any{"action": "reboot", "confirm": confirm} }
	admin.want(400, "POST", "/api/server/os-updates"+node, reboot(panel))
	admin.want(400, "POST", "/api/server/os-updates", reboot(name))
	if n := own.took("os.reboot", "") + other.took("os.reboot", ""); n != 0 {
		t.Errorf("%d servers restarted with the name of another one", n)
	}
	admin.want(202, "POST", "/api/server/os-updates"+node, reboot(name))
	if own.took("os.reboot", "") != 0 || other.took("os.reboot", "") != 1 {
		t.Error("the restart did not go to the chosen server only")
	}

	// phpMyAdmin as administrator: on the chosen server, and never with a token.
	if out := admin.want(200, "POST", "/api/databases/phpmyadmin/sso"+node, map[string]any{}); !strings.Contains(out["url"].(string), "two.example") {
		t.Errorf("phpMyAdmin of the chosen server opens %v", out["url"])
	}
	if own.took("pma.sso", "") != 0 || other.took("pma.sso", `"all":true`) != 1 {
		t.Error("the sign-on was not made on the chosen server")
	}

	// A backup destination is tested from every server; one that cannot reach it is named.
	id := l.exec("INSERT INTO backup_destinations(name,type,config,secret) VALUES ('zz-every','local','{\"path\":\"/backup\"}','{}')")
	test := "/api/backup-destinations/" + security.Itoa(id) + "/test"
	if out := admin.want(200, "POST", test, nil); out["ok"] != true || own.took("backup.destination", "") != 1 || other.took("backup.destination", "") != 1 {
		t.Errorf("a destination was not tested from both servers: %v", out)
	}
	other.broken = true
	if out := admin.want(200, "POST", test, nil); out["ok"] != false || !strings.Contains(toText(out), name) {
		t.Errorf("a destination one server cannot reach: %v", out)
	}
	other.broken = false
	l.exec("UPDATE backup_destinations SET enabled=0 WHERE id=?", id)

	// One alert while a server is away, closed when it is back.
	open := func() int {
		return l.count("SELECT COUNT(*) FROM monitor_events WHERE kind='offline' AND resolved_at IS NULL AND node_id=?", second)
	}
	metricssched.Offline(l.s.Store.DB, second, true)
	metricssched.Offline(l.s.Store.DB, second, true)
	if open() != 1 {
		t.Errorf("%d alerts are open for a server that is away", open())
	}
	metricssched.Offline(l.s.Store.DB, second, false)
	if open() != 0 {
		t.Error("the alert stays open after the server is back")
	}

	if got := webmailURL(httptest.NewRequest("GET", "https://panel.example:2083/", nil), "two.example"); got != "https://two.example/webmail/" {
		t.Errorf("webmail of a mailbox on another server: %s", got)
	}
	forget()
}

// webServersLive: one web server for all servers for accounts, one after the other; the panel's
// own server, which has no sites, is left out. Run by panelOnlyLive.
func webServersLive(t *testing.T, l *liveTest, admin *person, own, other *limitsAgent, local, second int64) {
	t.Helper()
	l.exec("DELETE FROM jobs WHERE type='web.stack'")
	l.exec("UPDATE nodes SET status='online',web_stack='apache' WHERE id=?", second)
	third := l.exec("INSERT INTO nodes(name,hostname,role,endpoint,status,web_stack) VALUES ('zz-ols','ols.example','edge',?,'online','apache')", other.endpoint)
	defer l.exec("DELETE FROM nodes WHERE id=?", third)
	const path = "/api/server/webstacks"
	ids := func() (list []int64) {
		for _, v := range admin.want(200, "GET", path, nil)["servers"].([]any) {
			list = append(list, int64(v.(map[string]any)["id"].(float64)))
		}
		return list
	}
	if got := ids(); slices.Contains(got, local) || !slices.Contains(got, second) || !slices.Contains(got, third) {
		t.Errorf("servers whose web server counts: %v", got)
	}
	// The panel's own may only go back to Apache.
	if code, out := admin.call("POST", "/api/server/webstack", map[string]any{"stack": "openlitespeed"}); code != 409 || errorCode(out) != "no_hosting" {
		t.Errorf("another web server for the panel only: %d %v", code, out)
	}
	for _, body := range []map[string]any{
		{"stack": "lsws", "nodes": []int64{second}},
		{"stack": "openlitespeed", "nodes": []int64{}},
		{"stack": "openlitespeed", "nodes": []int64{second, local}},
	} {
		admin.want(400, "POST", path, body)
	}
	l.exec("UPDATE nodes SET status='offline' WHERE id=?", third)
	admin.want(409, "POST", path, map[string]any{"stack": "openlitespeed", "nodes": []int64{second, third}})
	l.exec("UPDATE nodes SET status='online' WHERE id=?", third)
	if v, _ := l.s.Store.Setting(store.CommonStackKey, "").(string); v != "" {
		t.Errorf("a refused choice was kept: %q", v)
	}
	admin.want(202, "POST", path, map[string]any{"stack": "openlitespeed", "nodes": []int64{second, third}})
	if v, _ := l.s.Store.Setting(store.CommonStackKey, "").(string); v != "" {
		t.Errorf("the choice was kept before any server had it: %q", v)
	}
	var payload string
	if err := l.s.Store.DB.QueryRow("SELECT payload FROM jobs WHERE type='web.stack' AND status='queued'").Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ReplaceAll(payload, " ", ""), `"nextNodes":[`+security.Itoa(third)+`],"nodeId":`+security.Itoa(second)) {
		t.Errorf("the switch of two servers: %s", payload)
	}
	if l.count("SELECT COUNT(*) FROM jobs WHERE type='web.stack'") != 1 {
		t.Error("the servers are not switched one after the other")
	}
	// The switch of the panel's own server takes the others along when asked.
	l.exec("DELETE FROM jobs WHERE type='web.stack'")
	one := "/api/server/webstack"
	admin.want(400, "POST", one, map[string]any{"stack": "apache", "nodes": []int64{local}})
	admin.want(400, "POST", one, map[string]any{"stack": "apache", "nodes": []int64{999999}})
	admin.want(400, "POST", one+"?node="+security.Itoa(second), map[string]any{"stack": "lsws", "nodes": []int64{third}})
	l.exec("UPDATE nodes SET status='offline' WHERE id=?", third)
	admin.want(409, "POST", one, map[string]any{"stack": "apache", "nodes": []int64{third}})
	l.exec("UPDATE nodes SET status='online',web_stack='openlitespeed' WHERE id=?", third)
	if n := l.count("SELECT COUNT(*) FROM jobs WHERE type='web.stack'"); n != 0 {
		t.Errorf("a refused switch queued %d jobs", n)
	}
	admin.want(202, "POST", one, map[string]any{"stack": "apache", "nodes": []int64{second, third}})
	if err := l.s.Store.DB.QueryRow("SELECT payload FROM jobs WHERE type='web.stack' AND status='queued'").Scan(&payload); err != nil {
		t.Fatal(err)
	}
	// second runs Apache already: only third follows, and every server has it then.
	for _, part := range []string{`"nextNodes":[` + security.Itoa(third) + `]`, `"nodeId":` + security.Itoa(local), `"forAll":true`} {
		if !strings.Contains(strings.ReplaceAll(payload, " ", ""), part) {
			t.Errorf("no %s in the switch of the panel's server and another: %s", part, payload)
		}
	}
	l.exec("UPDATE nodes SET web_stack='apache' WHERE id=?", third)
	if code, _ := admin.call("POST", path, map[string]any{"stack": "apache", "nodes": []int64{second}}); code != 409 {
		t.Errorf("a second switch meanwhile: %d", code)
	}
	l.exec("DELETE FROM jobs WHERE type='web.stack'")

	// The cache page is about the chosen server.
	l.exec("UPDATE nodes SET web_stack='openlitespeed' WHERE id=?", second)
	out := admin.want(200, "GET", "/api/server/lscache?node="+security.Itoa(second), nil)
	if out["available"] != true || len(out["sites"].([]any)) == 0 {
		t.Errorf("the cache page of a server with OpenLiteSpeed: %v", out)
	}
	if out := admin.want(200, "GET", "/api/server/lscache?node="+security.Itoa(third), nil); out["available"] != false {
		t.Errorf("the cache page of a server with Apache: %v", out)
	}
	l.exec("UPDATE nodes SET web_stack='apache' WHERE id=?", second)
	l.exec("DELETE FROM settings WHERE setting_key=?", store.CommonStackKey)
	own.took("", "")
	other.took("", "")
}

// addressesLive: an address goes on the card of the chosen server only, never one that another
// server or its accounts have, and stays while something uses it.
func addressesLive(t *testing.T, l *liveTest, admin *person, own, other *limitsAgent, second int64) {
	t.Helper()
	const path = "/api/server/addresses"
	node := "?node=" + security.Itoa(second)
	local, err := l.s.Store.ControlNodeID()
	if err != nil {
		t.Fatal(err)
	}
	var address, endpoint, serverIP = "", "", l.s.serverIP()
	if err := l.s.Store.DB.QueryRow("SELECT address,endpoint FROM nodes WHERE id=?", second).Scan(&address, &endpoint); err != nil {
		t.Fatal(err)
	}
	l.exec("UPDATE nodes SET address='198.51.100.2' WHERE id=?", second)
	if err := l.s.Store.SetSetting("server.ip", "198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		l.exec("UPDATE nodes SET address=? WHERE id=?", address, second)
		_ = l.s.Store.SetSetting("server.ip", serverIP)
		own.results, other.results = nil, nil
	}()
	answer := func(ip string, more map[string]any) map[string]map[string]any {
		out := map[string]any{"cards": []any{
			map[string]any{"address": ip, "interface": "eth0", "saved": true},
			map[string]any{"address": "198.51.100.20", "interface": "eth0", "saved": false},
		}, "added": []any{"198.51.100.21"}}
		for k, v := range more {
			out[k] = v
		}
		return map[string]map[string]any{"network.move": out}
	}
	own.results, other.results = answer("198.51.100.1", nil), answer("198.51.100.2", nil)
	own.took("", "")
	other.took("", "")

	row := func(at, ip string) map[string]any {
		t.Helper()
		for _, v := range admin.want(200, "GET", path+at, nil)["items"].([]any) {
			if item := v.(map[string]any); item["address"] == ip {
				return item
			}
		}
		return map[string]any{}
	}
	if m := row(node, "198.51.100.2"); m["main"] != true || m["interface"] != "eth0" || m["saved"] != true {
		t.Errorf("the main address of the other server: %v", m)
	}
	if m := row(node, "198.51.100.1"); len(m) != 0 {
		t.Errorf("the panel's address shows on the other server: %v", m)
	}
	if m := row(node, "198.51.100.20"); m["saved"] != false {
		t.Errorf("an address that a reboot takes away: %v", m)
	}
	own.took("", "")
	other.took("", "")

	// Adding.
	add := func(ip string) map[string]any { return map[string]any{"address": ip, "interface": "eth0"} }
	for _, bad := range []string{"", "x", "127.0.0.2", "192.0.2.10/24", "192.0.2.0/28", "224.0.0.1", "fe80::1", "10.0.0.1-90"} {
		admin.want(400, "POST", path+node, add(bad))
	}
	admin.want(409, "POST", path+node, add("198.51.100.1")) // the panel's
	admin.want(409, "POST", path, add("198.51.100.2"))      // the other server's
	account, _ := l.account("zzaddr")
	defer l.exec("UPDATE accounts SET ip_address='',node_id=? WHERE id=?", local, account)
	l.exec("UPDATE accounts SET ip_address='198.51.100.20',node_id=? WHERE id=?", local, account)
	admin.want(409, "POST", path+node, add("198.51.100.20")) // an account of another server has it
	if own.took("network.move", "") != 0 || other.took("network.move", "") != 0 {
		t.Error("a refused address reached a server")
	}
	l.exec("UPDATE accounts SET ip_address='198.51.100.1' WHERE id=?", account)
	if out := admin.want(409, "POST", path+node, add("198.51.100.20")); !strings.Contains(toText(out), "it is on the server") {
		t.Errorf("an address on the card of another server: %v", out)
	}
	other.took("", "")
	admin.want(201, "POST", path+node, add("198.51.100.21-22"))
	if own.took("network.move", `"attach"`) != 0 || other.took("network.move", `"attach"`) != 1 {
		t.Error("the address did not go to the chosen server only")
	}
	other.results = answer("198.51.100.2", map[string]any{"added": []any{}, "inUse": []any{"198.51.100.21"}})
	if out := admin.want(409, "POST", path+node, add("198.51.100.21")); !strings.Contains(toText(out), "address_in_use") {
		t.Errorf("an address of a machine in the network: %v", out)
	}
	other.took("", "")

	// The warning of an address the account's server does not have.
	action := "/api/accounts/" + security.Itoa(account) + "/action"
	change := func(ip string) string {
		t.Helper()
		out := admin.want(202, "POST", action, map[string]any{"action": "change_ip", "ipAddress": ip})
		l.exec("DELETE FROM jobs WHERE type='account.ip'")
		text, _ := out["warning"].(string)
		return text
	}
	if w := change("198.51.100.77"); !strings.Contains(w, "is not on the server") {
		t.Errorf("an address the server does not have: %q", w)
	}
	if w := change("198.51.100.1"); strings.Contains(w, "is not on the server") {
		t.Errorf("an address the server has: %q", w)
	}
	own.took("", "")

	admin.want(409, "PUT", path, map[string]any{"address": "198.51.100.2", "reserved": true})

	// Removing.
	remove := path + node + "&address="
	admin.want(400, "DELETE", remove+"x", nil)
	admin.want(409, "DELETE", remove+"198.51.100.2", nil)
	l.exec("UPDATE accounts SET ip_address='198.51.100.20',node_id=? WHERE id=?", second, account)
	admin.want(409, "DELETE", remove+"198.51.100.20", nil)
	l.exec("UPDATE accounts SET ip_address='198.51.100.2' WHERE id=?", account)
	job := l.exec("INSERT INTO jobs(type,status,payload) VALUES ('account.ip','queued',?)", `{"accountId":`+security.Itoa(account)+`,"ipAddress":"198.51.100.20"}`)
	admin.want(409, "DELETE", remove+"198.51.100.20", nil)
	l.exec("DELETE FROM jobs WHERE id=?", job)
	zone := l.exec("INSERT INTO dns_zones(account_id,node_id,domain,primary_ns,admin_email,serial) VALUES (?,?,'zz-addr.test','ns1.zz-addr.test','a@zz-addr.test',1)", account, second)
	defer l.exec("DELETE FROM dns_zones WHERE id=?", zone)
	l.exec("INSERT INTO dns_records(zone_id,name,type,content,ttl) VALUES (?,'shop','A','198.51.100.20',3600)", zone)
	if out := admin.want(409, "DELETE", remove+"198.51.100.20", nil); !strings.Contains(toText(out), "shop.zz-addr.test") {
		t.Errorf("a DNS record that names it: %v", out)
	}
	if other.took("network.move", `"detach"`) != 0 {
		t.Error("an address in use was removed")
	}
	admin.want(200, "DELETE", remove+"198.51.100.20&force=1", nil)
	if own.took("network.move", `"detach"`) != 0 || other.took("network.move", `"detach"`) != 1 {
		t.Error("the address was not removed from the chosen server only")
	}
}

// exceptionsLive: FTP, php.ini, extensions and host access rules of one server alone.
func exceptionsLive(t *testing.T, l *liveTest, admin *person, own, other *limitsAgent, second int64) {
	node := "?node=" + security.Itoa(second)
	queued := func(kind, text string) int {
		return l.count("SELECT COUNT(*) FROM jobs WHERE type=? AND status='queued' AND JSON_VALUE(payload,'$.nodeId')=? AND payload LIKE ?", kind, second, "%"+text+"%")
	}
	ftp := map[string]any{"maxClients": 7, "maxPerIP": 2, "passiveMin": 30000, "passiveMax": 30010, "banner": "zz"}
	before := toText(admin.want(200, "GET", "/api/ftp/settings", nil))
	admin.want(202, "PATCH", "/api/ftp/settings"+node, ftp)
	if queued("ftp.settings", `"maxClients":7`) != 1 || toText(admin.want(200, "GET", "/api/ftp/settings", nil)) != before {
		t.Error("one server's FTP settings changed the common ones, or its job does not name it")
	}
	if err := worker.SaveOwn(l.s.Store, second, "ftp.settings", "ftp.settings", map[string]any{"maxClients": "7", "maxPerIP": "2", "passiveMin": "30000", "passiveMax": "30010", "banner": "zz", "tls": "optional"}); err != nil {
		t.Fatal(err)
	}
	if out := admin.want(200, "GET", "/api/ftp/settings"+node, nil); out["maxClients"] != float64(7) || out["requireTls"] != false {
		t.Errorf("the server's own FTP settings show as %v", out)
	}

	l.exec("UPDATE nodes SET php_runtimes='8.3/fpm' WHERE id=?", second)
	ini := map[string]any{"ini": map[string]any{"memory_limit": "333M"}}
	admin.want(202, "PATCH", "/api/php/versions/8.3"+node, ini)
	admin.want(202, "POST", "/api/php/extensions"+node, map[string]any{"version": "8.3", "extension": "intl", "enabled": true})
	admin.want(409, "POST", "/api/php/extensions"+node, map[string]any{"version": "8.4", "extension": "intl", "enabled": true})
	if queued("php.configure", "333M") != 1 || queued("php.extension", "intl") != 1 || l.count("SELECT COUNT(*) FROM php_versions WHERE ini LIKE '%333M%'") != 0 {
		t.Error("one server's PHP settings changed the common ones, or their jobs do not name it")
	}
	if err := worker.SaveOwn(l.s.Store, second, "php.configure:8.3/fpm", "php.configure", map[string]any{"version": "8.3", "handler": "fpm", "ini": ini["ini"]}); err != nil {
		t.Fatal(err)
	}
	if got := toText(admin.want(200, "GET", "/api/php/versions"+node, nil)); !strings.Contains(got, "333M") {
		t.Errorf("the server's own php.ini shows as %s", got)
	}
	if strings.Contains(toText(admin.want(200, "GET", "/api/php/versions", nil)), "333M") {
		t.Error("one server's php.ini shows as the common one")
	}

	own.took("", "")
	other.took("", "")
	rules := map[string]any{"rules": []any{map[string]any{"service": "ftp", "address": "192.0.2.9", "action": "deny", "comment": "zz why"}}}
	admin.want(200, "PUT", "/api/security/host-access"+node, rules)
	if own.took("security.hostaccess", "") != 0 || other.took("security.hostaccess", "192.0.2.9") != 1 {
		t.Error("one server's host access rules did not go to it alone")
	}
	if strings.Contains(toText(admin.want(200, "GET", "/api/security/host-access", nil)), "192.0.2.9") ||
		!strings.Contains(toText(admin.want(200, "GET", "/api/security/host-access"+node, nil)), "zz why") {
		t.Error("one server's host access rules show in the wrong place, or lost their comment")
	}
	l.exec("DELETE FROM jobs WHERE status='queued'")
	l.exec("DELETE FROM node_setting_servers WHERE node_id=? AND payload<>'' AND (name LIKE 'php.%' OR name IN ('ftp.settings','security.hostaccess'))", second)
	own.took("", "")
	other.took("", "")
}
