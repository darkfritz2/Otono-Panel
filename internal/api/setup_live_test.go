package api

import (
	"strings"
	"testing"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
	"otonopanel/v3/internal/worker"
)

// The setup wizard: who sees it, what it refuses, and that a panel that is set up never opens it.
func TestLiveSetup(t *testing.T) {
	l := newLive(t)
	keys := []string{store.SetupKey, store.PlannedAccountsKey, store.PlannedDNSKey, settingAdminAddresses, worker.PublicHostKey}
	clean := func() {
		for _, key := range keys {
			l.exec("DELETE FROM settings WHERE setting_key=?", key)
		}
		l.exec("DELETE FROM jobs")
		l.exec("DELETE FROM nodes WHERE is_local=0")
	}
	clean()
	t.Cleanup(clean)
	l.agent().results = map[string]map[string]any{"network.info": {"fqdn": "srv.example.com"}}
	l.exec("UPDATE nodes SET role='edge',new_accounts=1 WHERE is_local=1")
	admin := l.browser()
	admin.userPort = false
	if admin.login("admin", testPassword) != 200 {
		t.Fatal("sign-in of the administrator")
	}
	answers := func(change ...any) map[string]any {
		out := map[string]any{"mode": "panel", "accountServers": []string{"10.0.0.7", " 198.51.100.7 "}, "dns": "separate", "dnsServers": []string{"198.51.100.20", "198.51.100.21"},
			"hostname": "Panel.Example.com", "email": "me@outside.example", "addresses": []string{}}
		for i := 0; i < len(change); i += 2 {
			out[change[i].(string)] = change[i+1]
		}
		return out
	}

	// An installed panel, such as every one from before the wizard.
	if out := admin.want(200, "GET", "/api/me", nil); out["setup"] != false {
		t.Errorf("a panel that is set up opens the wizard: %v", out["setup"])
	}
	if out := admin.want(200, "GET", "/api/setup", nil); out["status"] != "done" {
		t.Errorf("status %v", out["status"])
	}
	admin.want(409, "POST", "/api/setup", answers())

	// A new one.
	l.exec("UPDATE nodes SET role='panel',new_accounts=0 WHERE is_local=1")
	if err := l.s.Store.SetSetting(store.SetupKey, store.Setup{Status: store.SetupOpen}); err != nil {
		t.Fatal(err)
	}
	if out := admin.want(200, "GET", "/api/me", nil); out["setup"] != true {
		t.Error("a new panel does not open the wizard")
	}
	if out := admin.want(200, "GET", "/api/setup", nil); out["status"] != "open" || out["hostname"] != "srv.example.com" || out["hosting"] != false {
		t.Errorf("the first page: %v", out)
	}
	hash, _ := security.HashPassword(testPassword)
	l.exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzseller','zzseller@outside.example',?,'reseller','active')", hash)
	seller := l.browser()
	seller.userPort = false
	if status, out := seller.call("POST", "/api/auth/login", map[string]any{"username": "zzseller", "password": testPassword}); status != 200 || out["setup"] != false {
		t.Errorf("a reseller: %d %v", status, out["setup"])
	}
	seller.want(403, "GET", "/api/setup", nil)
	seller.csrf = ""
	text := "otono_" + security.RandomToken(32)
	l.exec("INSERT INTO api_tokens(user_id,name,token_hash,scopes,ip_allowlist) SELECT id,'zz',?,'admin','' FROM users WHERE username='admin'", security.HashToken(text))
	bot := l.browser()
	bot.token, bot.userPort = text, false
	bot.want(403, "POST", "/api/setup", answers())

	for _, bad := range [][]any{
		{"mode", ""}, {"mode", "both"}, {"dns", "nowhere"}, {"dnsServers", []string{}}, {"dnsServers", []string{"10.0.0.8"}}, {"dnsServers", []string{"ns1.example.com"}},
		{"dnsServers", []string{"198.51.100.7"}}, {"accountServers", []string{"127.0.0.1"}}, {"accountServers", []string{"::1"}}, {"accountServers", []string{"fe80::1%eth0"}},
		{"accountServers", []string{"224.0.0.1"}}, {"hostname", "panel"}, {"hostname", "a.example.com\nx"}, {"hostname", "a.example.com;id"}, {"email", "nobody"}, {"addresses", []string{"office"}},
	} {
		if status, out := admin.call("POST", "/api/setup", answers(bad...)); status != 400 {
			t.Errorf("%v: status %d %v", bad, status, out)
		}
	}
	if out := admin.want(409, "POST", "/api/setup", answers("addresses", []string{"203.0.113.0/24"})); errorCode(out) != "lockout" {
		t.Errorf("a list without the own address: %v", out)
	}
	if n := l.count("SELECT COUNT(*) FROM jobs") + l.count("SELECT COUNT(*) FROM settings WHERE setting_key IN (?,?)", store.PlannedDNSKey, settingAdminAddresses); n != 0 {
		t.Errorf("a refused answer left %d rows", n)
	}

	admin.want(202, "POST", "/api/setup", answers())
	admin.want(409, "POST", "/api/setup", answers())
	if n := l.count("SELECT COUNT(*) FROM jobs WHERE type='panel.setup' AND status='queued'"); n != 1 {
		t.Errorf("%d jobs", n)
	}
	if l.count("SELECT COUNT(*) FROM users WHERE username='admin' AND email='me@outside.example'") != 1 {
		t.Error("the administrator's address was not kept")
	}
	setup, err := l.s.Store.LoadSetup()
	if err != nil || setup.Status != "running" || setup.Choices.Hostname != "panel.example.com" || strings.Join(setup.Choices.AccountServers, " ") != "10.0.0.7 198.51.100.7" {
		t.Errorf("kept: %+v (%v)", setup, err)
	}
	nodes := admin.want(200, "GET", "/api/nodes", nil)
	if got := toText(nodes["plannedAccounts"]) + toText(nodes["plannedDns"]); got != `["10.0.0.7","198.51.100.7"]["198.51.100.20","198.51.100.21"]` {
		t.Errorf("planned: %s", got)
	}

	// The panel was restarted: the job is gone, and the answers may be sent again.
	l.exec("UPDATE jobs SET status='failed'")
	if out := admin.want(200, "GET", "/api/setup", nil); out["status"] != "failed" || toText(out["choices"]) == "{}" {
		t.Errorf("after a restart: %v", out)
	}
	l.exec("UPDATE nodes SET role='edge' WHERE is_local=1")
	admin.want(409, "POST", "/api/setup", answers()) // the services are there: no way back to the panel only
	l.exec("UPDATE nodes SET role='panel' WHERE is_local=1")
	admin.want(202, "POST", "/api/setup", answers())

	setup.Status = store.SetupDone
	_ = l.s.Store.SetSetting(store.SetupKey, setup)
	if out := admin.want(200, "GET", "/api/me", nil); out["setup"] != false {
		t.Error("the wizard opens again after it is done")
	}
	admin.want(200, "DELETE", "/api/nodes/planned-dns?address=10.0.0.7", nil)
	if got := toText(l.s.waitingAccounts()); got != `["198.51.100.7"]` {
		t.Errorf("after Remove: %s", got)
	}

	// Later: the other services on the panel's own server.
	local := toText(l.count("SELECT id FROM nodes WHERE is_local=1"))
	admin.want(409, "POST", "/api/nodes/"+local+"/hosting", map[string]any{}) // the setup job is still queued
	l.exec("DELETE FROM jobs")
	admin.want(202, "POST", "/api/nodes/"+local+"/hosting", map[string]any{})
	admin.want(409, "POST", "/api/nodes/"+local+"/hosting", map[string]any{})
	l.exec("DELETE FROM jobs")
	l.exec("UPDATE nodes SET role='edge' WHERE is_local=1")
	admin.want(409, "POST", "/api/nodes/"+local+"/hosting", map[string]any{})

	// Links use the name that has a certificate, unless OTONO_PUBLIC_URL holds a name of its own.
	_ = l.s.Store.SetSetting(worker.PublicHostKey, "panel.example.com")
	if got := l.s.panelHost(); got != "panel.test" {
		t.Errorf("own name: %s", got)
	}
	l.s.Cfg.PublicURL = "https://192.0.2.1:2087"
	if got := l.s.resetLink("x"); got != "https://panel.example.com:2083/#/reset/x" {
		t.Errorf("link: %s", got)
	}
}
