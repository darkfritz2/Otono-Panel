package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/worker"
)

// serverPagesLive is the part of TestLiveNodeRouting about the server pages: each one asks the
// server of ?node= and no other, a setting reaches every server, and a site gets an engine
// and a PHP version of its own server. second is on Apache while the panel runs another stack.
func serverPagesLive(t *testing.T, l *liveTest, admin *person, own, other *limitsAgent, second, accountID int64) {
	// With a key file, as on every installed panel: without one no password is kept.
	key := filepath.Join(t.TempDir(), "totp.key")
	if err := os.WriteFile(key, []byte(strings.Repeat("a", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := security.LoadTOTPKey(key); err != nil {
		t.Fatal(err)
	}
	forget := func() { own.took("", ""); other.took("", "") }
	node := "node=" + security.Itoa(second)
	pages := []struct {
		method, path, op string
		body             any
	}{
		{"GET", "/api/server/services", "system.services", nil},
		{"POST", "/api/server/services", "system.service", map[string]any{"name": "httpd", "action": "restart"}},
		{"GET", "/api/server/processes", "system.processes", nil},
		{"POST", "/api/server/processes", "system.kill", map[string]any{"pid": 4242, "signal": "TERM"}},
		{"GET", "/api/server/logs?source=mail", "server.logs", nil},
		{"GET", "/api/server/mariadb-upgrade", "mariadb.upgrade.info", nil},
		{"DELETE", "/api/server/mariadb-upgrade/copies", "mariadb.upgrade.clean", nil},
		{"GET", "/api/server/software", "software.packages", nil},
		{"GET", "/api/server/mariadb", "mariadb.tuning", nil},
		{"GET", "/api/server/security-advisor", "security.advisor", nil},
		{"GET", "/api/server/waf", "waf.hits", nil},
		{"POST", "/api/server/waf", "waf.rule", map[string]any{"action": "off", "rule": 942100, "reason": "x"}},
		{"GET", "/api/server/waf/rules", "waf.rules", nil},
		{"POST", "/api/server/waf/rules", "waf.own", map[string]any{"action": "delete", "old": 1001}},
		{"GET", "/api/server/redis", "redis.server", nil},
		{"GET", "/api/server/webstack", "web.stack", nil},
		{"GET", "/api/php/stack", "php.stack", nil},
		{"GET", "/api/firewall", "firewall.status", nil},
		{"POST", "/api/firewall/action", "firewall.port", map[string]any{"port": "8080/tcp", "action": "open"}},
		{"GET", "/api/firewall/fail2ban", "fail2ban", nil},
		{"GET", "/api/firewall/csf", "csf", nil},
		{"POST", "/api/firewall/csf", "csf", map[string]any{"action": "update"}},
		{"GET", "/api/databases/queries", "database.queries", nil},
		{"GET", "/api/mail/queue", "mail.queue", nil},
		{"GET", "/api/mail/tracking", "mail.tracking", nil},
		{"GET", "/api/mail/mailscanner", "mail.mailscanner", nil},
		{"GET", "/api/mailfilter/config", "mail.scan", nil},
		{"GET", "/api/mailfilter/stats", "mail.scan", nil},
		{"GET", "/api/mailfilter/snapshots", "mail.scan", nil},
		{"GET", "/api/mailfilter/bans", "mail.scan", nil},
	}
	joining := l.exec("INSERT INTO nodes(name,hostname,role,endpoint,status) VALUES ('zz-three','three.example','all',?,'joining')", other.endpoint)
	for _, p := range pages {
		choice := p.path + "?"
		if strings.Contains(p.path, "?") {
			choice = p.path + "&"
		}
		forget()
		admin.call(p.method, choice+node, p.body)
		if there, here := other.took(p.op, ""), own.took("", ""); there == 0 || here != 0 {
			t.Errorf("%s %s of the other server: %d calls there, %d on the panel's", p.method, p.path, there, here)
		}
		forget()
		admin.call(p.method, p.path, p.body)
		if there, here := other.took("", ""), own.took(p.op, ""); there != 0 || here == 0 {
			t.Errorf("%s %s without a choice: %d calls on the other server, %d on the panel's", p.method, p.path, there, here)
		}
		for _, bad := range []string{"999999", "x", security.Itoa(joining)} {
			forget()
			code, _ := admin.call(p.method, choice+"node="+bad, p.body)
			if there, here := other.took("", ""), own.took("", ""); code < 400 || code >= 500 || there+here != 0 {
				t.Errorf("%s %s with node=%s: answer %d and %d calls, want a refusal and none", p.method, p.path, bad, code, there+here)
			}
		}
	}
	// All servers together: newest first across time zones, each row with its server.
	ownResults := own.results
	own.results = map[string]map[string]any{"mail.tracking": {"entries": []any{map[string]any{"queueId": "OLD", "time": "2026-12-26T02:30:00+02:00"}}}}
	other.results = map[string]map[string]any{"mail.tracking": {"entries": []any{map[string]any{"queueId": "NEW", "time": "2026-12-26T01:00:00Z"}}}}
	merged, _ := admin.want(200, "GET", "/api/mail/tracking?node=all", nil)["entries"].([]any)
	if len(merged) != 2 || merged[0].(map[string]any)["queueId"] != "NEW" || merged[0].(map[string]any)["server"] == merged[1].(map[string]any)["server"] || merged[1].(map[string]any)["server"] == nil {
		t.Errorf("delivery tracking of all servers: %v", merged)
	}
	// The same for the ModSecurity lists. The second server has fewer pages than were asked for.
	answer := func(id int, page int) map[string]map[string]any {
		return map[string]map[string]any{
			"waf.hits":  {"hits": []any{map[string]any{"time": "2026-12-26T01:00:00Z"}}, "off": []any{map[string]any{"rule": id}}, "note": ""},
			"waf.rules": {"rules": []any{map[string]any{"id": id}}, "vendors": []any{"OWASP"}, "total": 60, "page": page, "pages": page, "note": ""},
		}
	}
	own.results, other.results = answer(942100, 2), answer(941100, 1)
	hits := admin.want(200, "GET", "/api/server/waf?node=all", nil)
	if list, _ := hits["hits"].([]any); len(list) != 2 || list[0].(map[string]any)["node"] == list[1].(map[string]any)["node"] {
		t.Errorf("hits of all servers: %v", hits)
	}
	if list, _ := hits["off"].([]any); len(list) != 2 {
		t.Errorf("rules switched off on all servers: %v", hits)
	}
	ruleList := admin.want(200, "GET", "/api/server/waf/rules?page=2&node=all", nil)
	if list, _ := ruleList["rules"].([]any); len(list) != 1 || list[0].(map[string]any)["id"] != float64(942100) || ruleList["total"] != float64(120) || ruleList["pages"] != float64(2) {
		t.Errorf("rules of all servers: %v", ruleList)
	}
	admin.want(404, "POST", "/api/server/waf?node=all", map[string]any{"action": "off", "rule": 942100})
	own.results = ownResults
	if l.count("SELECT COUNT(*) FROM audit_logs WHERE action='security.waf.rule_off' AND metadata LIKE ?", `%"node"%`) != 1 {
		t.Error("the audit log does not say on which server a rule was switched off")
	}

	// LiteSpeed Enterprise is queued for the chosen server.
	other.results = map[string]map[string]any{"lsws": {"installed": true, "licensed": true}}
	forget()
	admin.want(202, "POST", "/api/server/webstack?"+node, map[string]any{"stack": "lsws"})
	if l.count("SELECT COUNT(*) FROM jobs WHERE type='web.stack' AND JSON_VALUE(payload,'$.stack')='lsws' AND JSON_VALUE(payload,'$.nodeId')=?", second) != 1 || own.took("lsws", "") != 0 {
		t.Error("the switch to LiteSpeed Enterprise is not for the chosen server alone")
	}
	l.exec("DELETE FROM jobs WHERE type='web.stack'")

	// What would cut the other server off from the panel.
	forget()
	for _, c := range []struct {
		path string
		body any
	}{
		{"/api/firewall/action", map[string]any{"ip": "127.0.0.1", "action": "deny"}},
	} {
		if code, _ := admin.call("POST", c.path+"?"+node, c.body); code != 409 {
			t.Errorf("%s on another server answered %d, want 409", c.path, code)
		}
	}
	if other.took("firewall.ip", "") != 0 {
		t.Error("a refused firewall change reached the other server")
	}

	// A setting for every server: sent to both, kept, and sent again when one comes back.
	admin.want(200, "PUT", "/api/server/log-retention", map[string]any{"period": "weekly", "rotate": 7, "compress": true})
	if own.took("logs.retention", `"rotate":7`) != 1 || other.took("logs.retention", `"rotate":7`) != 1 {
		t.Error("the log retention did not reach both servers")
	}
	relay := map[string]any{"enabled": true, "host": "smtp.example.com", "port": 587, "username": "u", "password": "zz-relay-secret"}
	admin.want(200, "PUT", "/api/mail/relay", relay)
	relay["password"], relay["port"] = "", 25
	forget()
	admin.want(200, "PUT", "/api/mail/relay", relay)
	if other.took("mail.relay", "zz-relay-secret") != 1 {
		t.Error("a relay saved without its password reached the other server without one")
	}
	if security.TOTPKeyLoaded() && l.count("SELECT COUNT(*) FROM node_settings WHERE payload LIKE '%zz-relay-secret%'") != 0 {
		t.Error("the relay's password is stored in clear")
	}
	// The other settings for every server.
	l.exec("UPDATE nodes SET web_stack='nginx_apache', php_runtimes='8.3/fpm' WHERE id=?", second)
	if err := l.s.Store.SetSetting("web.stack", "nginx_apache"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		method, path, op, text string
		body                   any
	}{
		{"PUT", "/api/mail/smtp-checks", "mail.smtpchecks", `"srs":true`, map[string]any{"greylisting": true, "rbls": []string{}, "srs": true}},
		{"PUT", "/api/mail/smtp-checks", "mail.smtpchecks", `"maxRecipients":50`, map[string]any{"greylisting": true, "rbls": []string{}, "maxRecipients": 50}},
		{"PUT", "/api/mail/country-filter", "mail.country", `"refuse":["KP"]`, map[string]any{"refuse": []string{"KP"}, "junk": []string{}, "allow": []string{}}},
		{"PATCH", "/api/server/config/postfix", "config.postfix", `"message_size_limit":"20971520"`, map[string]any{"settings": map[string]string{"message_size_limit": "20971520"}}},
		{"PUT", "/api/php/fpm-global", "php.fpm.global", `"process.max":"300"`, map[string]any{"version": "8.3", "settings": map[string]string{"process.max": "300"}}},
		{"PUT", "/api/server/nginx", "nginx.settings", `"serverTokens":true`, map[string]any{"values": map[string]any{}, "serverTokens": true}},
		{"PUT", "/api/security/host-access", "security.hostaccess", "203.0.113.77", map[string]any{"rules": []map[string]any{{"service": "ssh", "address": "203.0.113.77", "action": "allow"}}}},
	} {
		forget()
		admin.want(200, c.method, c.path, c.body)
		there := other.took(c.op, c.text)
		if here := own.took(c.op, c.text); here != 1 || there != 1 {
			t.Errorf("%s: %d calls on the panel's server, %d on the other, want 1 and 1", c.op, here, there)
		}
	}
	if l.count(`SELECT COUNT(*) FROM node_settings WHERE name='mail.smtpchecks'`) != 1 {
		t.Error("the SMTP checks are not kept")
	}
	forget()
	l.exec("UPDATE backup_settings SET engine='restic' WHERE id=1")
	worker.ReplaySettings(l.s.Store, l.s.Agent, second)
	if other.took("mail.smtpchecks", `"srs":true`) != 1 {
		t.Error("a value left out of the last save is lost for a server that comes back")
	}
	worker.ReplaySettings(l.s.Store, l.s.Agent, second)
	if other.took("backup.engine", "restic") != 1 {
		t.Error("a server that joined was not given the backup engine")
	}
	forget()
	admin.want(200, "POST", "/api/backup-destinations/ssh-key", map[string]any{})
	if other.took("backup.sshkey", "") != 1 || own.took("backup.sshkey", "") != 1 {
		t.Error("the page does not show the SSH key of every server")
	}
	// A server without NGINX or that PHP version is left out.
	l.exec("UPDATE nodes SET web_stack='apache', php_runtimes='8.4/fpm' WHERE id=?", second)
	forget()
	admin.want(200, "PUT", "/api/server/nginx", map[string]any{"values": map[string]any{}, "serverTokens": false})
	if other.took("nginx.settings", "") != 0 {
		t.Error("NGINX settings went to a server without NGINX")
	}

	other.broken = true
	out := admin.want(200, "PUT", "/api/server/log-retention", map[string]any{"period": "daily", "rotate": 9, "compress": true})
	other.broken = false
	if said, _ := out["otherServers"].([]any); len(said) != 1 || !strings.HasPrefix(said[0].(string), "zz-two: ") {
		t.Errorf("a server that refused a setting is not named: %v", out["otherServers"])
	}
	forget()
	worker.ReplaySettings(l.s.Store, l.s.Agent, second)
	if n := other.took("logs.retention", ""); n != 1 {
		t.Errorf("a server that came back got the log retention %d times, want once, the last value", n)
	}
	worker.ReplaySettings(l.s.Store, l.s.Agent, second)
	if other.took("logs.retention", `"rotate":9`) != 1 {
		t.Error("a server that came back got an old value")
	}
	if own.took("logs.retention", "") != 0 {
		t.Error("the replay went to the panel's own server too")
	}

	// The same through the minute's check.
	l.exec("UPDATE nodes SET status='offline' WHERE id=?", second)
	if code, _ := admin.call("GET", "/api/server/services?"+node, nil); code != 503 || other.took("", "") != 0 {
		t.Errorf("a page of a server that is away answered %d, want 503 at once", code)
	}
	l.s.checkNodes(map[int64]int{})
	replayed := 0
	for range 50 {
		if replayed = other.took("logs.retention", `"rotate":9`); replayed > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if replayed != 1 {
		t.Errorf("the check of the servers sent the settings %d times to one that came back, want once", replayed)
	}

	// The first time a server answers, it gets the panel's PHP versions.
	l.exec("DELETE FROM jobs WHERE type='node.php'")
	l.exec("UPDATE nodes SET status='unknown' WHERE id=?", second)
	l.s.checkNodes(map[int64]int{})
	queued := func() int {
		return l.count("SELECT COUNT(*) FROM jobs WHERE type='node.php' AND JSON_EXTRACT(payload,'$.nodeId')=?", second)
	}
	for range 50 {
		if queued() > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if queued() == 0 {
		t.Error("a new server was not given the panel's PHP versions")
	}
	// Also one whose port was closed at first, so that it went to offline before it ever answered.
	l.exec("DELETE FROM jobs WHERE type='node.php'")
	l.exec("UPDATE nodes SET status='offline', join_step='Certificate issued; waiting for the server to answer' WHERE id=?", second)
	l.s.nodeOnline(second, other.endpoint)
	if queued() != 1 {
		t.Error("a new server that was offline first was not given the panel's PHP versions")
	}
	// Its keys cannot be replaced from here: the server would not get them.
	l.exec("UPDATE nodes SET joined_at=UTC_TIMESTAMP(3) WHERE id=?", second)
	admin.want(409, "POST", "/api/nodes/"+security.Itoa(second)+"/enroll", nil)

	// Engine and PHP version follow the account's server.
	if err := l.s.Store.SetSetting("web.stack", "openlitespeed"); err != nil {
		t.Fatal(err)
	}
	l.exec("UPDATE nodes SET web_stack='apache', php_runtimes='8.3/fpm' WHERE id=?", second)
	if e := l.s.defaultEngine(second); e != "apache" {
		t.Errorf("a site on an Apache server gets the engine %q", e)
	}
	if e := l.s.defaultEngine(0); e != "openlitespeed" {
		t.Errorf("a site on the panel's server gets the engine %q", e)
	}
	if code, _ := admin.call("POST", "/api/sites", map[string]any{"accountId": accountID, "domain": "ols.zzroute.test", "engine": "openlitespeed"}); code != 400 {
		t.Errorf("an engine the account's server does not run was answered with %d, want 400", code)
	}
	if has, known := l.s.nodeHasPHP(second, "8.3", "fpm"); !has || !known {
		t.Error("PHP 8.3 is not seen on the other server")
	}
	if has, known := l.s.nodeHasPHP(second, "7.4", "fpm"); has || !known {
		t.Error("PHP 7.4 is seen on a server without it")
	}
	// A server that was never asked must not have every version refused.
	l.exec("UPDATE nodes SET php_runtimes='' WHERE id=?", second)
	if _, known := l.s.nodeHasPHP(second, "8.3", "fpm"); known {
		t.Error("a server whose PHP versions are not known counts as one without any")
	}
}
