package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"otonopanel/v3/internal/security"
)

// TestLiveAuditFixes runs the refusals added after the audit of 2026-12-20 (see
// docs/AUDIT-2026-12-20.md) against a scratch database.
func TestLiveAuditFixes(t *testing.T) {
	l := newLive(t)
	accountID, _ := l.account("zzone")
	owner := l.signedIn("zzone", testPassword)

	// The main site stays; a site with aliases stays until they are gone.
	mainSite := l.count("SELECT id FROM sites WHERE account_id=? AND domain='zzone.test'", accountID)
	owner.want(409, "DELETE", "/api/account/domains/"+security.Itoa(int64(mainSite)), nil)
	addon := l.exec("INSERT INTO sites(account_id,node_id,domain,document_root,site_type) SELECT id,node_id,'zz-addon.test','/home/zzone/addon','addon' FROM accounts WHERE id=?", accountID)
	alias := l.exec("INSERT INTO sites(account_id,node_id,domain,document_root,site_type,parent_id) SELECT id,node_id,'zz-alias.test','/home/zzone/addon','alias',? FROM accounts WHERE id=?", addon, accountID)
	owner.want(409, "DELETE", "/api/account/domains/"+security.Itoa(addon), nil)
	for range 2 { // asked twice: one job
		owner.want(202, "DELETE", "/api/account/domains/"+security.Itoa(alias), nil)
	}
	if n := l.count("SELECT COUNT(*) FROM jobs WHERE type='site.delete'"); n != 1 {
		t.Errorf("%d site.delete jobs, want 1", n)
	}
	// A site an administrator added carries site_type's default 'main': it can still go.
	other := l.exec("INSERT INTO sites(account_id,node_id,domain,document_root) SELECT id,node_id,'zz-other.test','/home/zzone/other' FROM accounts WHERE id=?", accountID)
	owner.want(202, "DELETE", "/api/account/domains/"+security.Itoa(other), nil)

	// One account cannot take every app port.
	for i := range maxAppsPerAccount {
		l.exec("INSERT INTO app_services(account_id,name,runtime,port,app_root,status) VALUES (?,?,'node',?,'apps/x','running')", accountID, "app"+security.Itoa(int64(i)), 30000+i)
	}
	if out := owner.want(409, "POST", "/api/account/apps", map[string]any{"name": "onemore", "runtime": "node", "port": 31000}); !strings.Contains(toText(out), "limit_reached") {
		t.Errorf("app over the limit: %v", out)
	}

	// An administrator's token limited to databases gets no phpMyAdmin as root.
	token := "otono_zz-audit-token"
	l.exec("INSERT INTO api_tokens(user_id,name,token_hash,scopes) SELECT id,'zz',?,'databases.write' FROM users WHERE username='admin'", security.HashToken(token))
	bot := l.bearer(token)
	bot.userPort = false
	bot.want(403, "POST", "/api/databases/phpmyadmin/sso", map[string]any{})

	// A user name longer than the failure table's column is counted, also when the cut falls
	// inside a character.
	l.exec("DELETE FROM login_failures")
	if status := l.browser().login(strings.Repeat("a", 63)+"é"+strings.Repeat("b", 40), "x"); status != 401 {
		t.Errorf("sign-in with a long name: status %d", status)
	}
	if n := l.count("SELECT COUNT(*) FROM login_failures"); n != 1 {
		t.Errorf("%d failures recorded, want 1", n)
	}

	// A wrong current password is counted like a failed sign-in.
	l.exec("DELETE FROM login_failures")
	owner.want(400, "POST", "/api/account/password", map[string]any{"current": "wrong", "password": "Zz-other-password-2"})
	if n := l.count("SELECT COUNT(*) FROM login_failures WHERE username='zzone'"); n != 1 {
		t.Errorf("%d failures after a wrong current password, want 1", n)
	}

	// A sign-in that works leaves no failure behind. Eight wrong passwords from elsewhere lock
	// the name for a new address, not for the address the user has signed in from.
	l.exec("DELETE FROM login_failures")
	if status := l.browser().login("zzone", testPassword); status != 200 {
		t.Fatalf("sign-in: status %d", status)
	}
	if n := l.count("SELECT COUNT(*) FROM login_failures"); n != 0 {
		t.Errorf("%d failures after a good sign-in, want 0", n)
	}
	for range 8 {
		l.exec("INSERT INTO login_failures(username,ip,service) VALUES ('zzone','203.0.113.9','panel')")
	}
	if got := l.s.loginBlocked("198.51.100.7", "zzone"); got != "account_locked" {
		t.Errorf("new address after 8 failures: %q, want account_locked", got)
	}
	if status := l.browser().login("zzone", testPassword); status != 200 {
		t.Errorf("the user's own address is locked out: status %d", status)
	}
	l.exec("DELETE FROM login_failures")
}

// TestLiveOpenFindings runs what was left open by that audit: a disabled reseller, 2FA without the
// password, changes without an audit entry, and secrets stored in clear.
func TestLiveOpenFindings(t *testing.T) {
	l := newLive(t)
	l.exec("DELETE FROM audit_logs")
	keyFile := filepath.Join(t.TempDir(), "totp.key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("c", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := security.LoadTOTPKey(keyFile); err != nil {
		t.Fatal(err)
	}

	hash, _ := security.HashPassword(testPassword)
	reseller := l.exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzseller','zzseller@outside.example',?,'reseller','active')", hash)
	row := l.exec("INSERT INTO resellers(user_id,privileges) VALUES (?,'[]')", reseller)
	seller := l.signedIn("zzseller", testPassword)
	seller.want(200, "GET", "/api/me", nil)
	admin := l.browser()
	admin.userPort = false
	if status := admin.login("admin", testPassword); status != 200 {
		t.Fatalf("admin sign-in: %d", status)
	}
	l.exec("INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at,parent_hash) SELECT REPEAT('a',64),1,'x',expires_at,token_hash FROM sessions WHERE user_id=?", reseller)
	// What the pages read: a list of addresses, also an empty one, and no date where there is none.
	for _, out := range []any{seller.want(200, "GET", "/api/reseller/overview", nil), admin.want(200, "GET", "/api/resellers", nil)} {
		if !strings.Contains(toText(out), `"ips":[]`) {
			t.Errorf("a reseller without addresses: %v", out)
		}
	}
	l.exec("INSERT INTO api_tokens(user_id,name,token_hash) VALUES (1,'zztoken',REPEAT('b',64))")
	if out := toText(admin.want(200, "GET", "/api/tokens", nil)); !strings.Contains(out, `"revokedAt":null`) || !strings.Contains(out, `"expiresAt":null`) {
		t.Errorf("a token in use: %s", out)
	}
	admin.want(200, "PATCH", "/api/resellers/"+security.Itoa(row), map[string]any{"status": "disabled"})
	if n := l.count("SELECT COUNT(*) FROM sessions WHERE user_id=? OR token_hash=REPEAT('a',64)", reseller); n != 0 {
		t.Errorf("%d sessions of the disabled reseller are left", n)
	}
	seller.want(401, "GET", "/api/me", nil)
	if status := l.browser().login("zzseller", testPassword); status != 401 {
		t.Errorf("a disabled reseller signed in: %d", status)
	}
	admin.want(200, "PATCH", "/api/resellers/"+security.Itoa(row), map[string]any{"status": "active"})
	if status := l.browser().login("zzseller", testPassword); status != 200 {
		t.Errorf("a reseller switched on again: %d", status)
	}

	accountID, _ := l.account("zzone")
	owner := l.signedIn("zzone", testPassword)
	owner.want(400, "POST", "/api/2fa/setup", map[string]any{"password": "wrong"})
	owner.want(200, "POST", "/api/2fa/setup", map[string]any{"password": testPassword})

	zone := l.exec("INSERT INTO dns_zones(account_id,node_id,domain,primary_ns,admin_email) SELECT id,node_id,domain,'ns1.zzone.test','a@zzone.test' FROM accounts WHERE id=?", accountID)
	path := "/api/dns/zones/" + security.Itoa(zone) + "/records"
	owner.want(400, "POST", path, map[string]any{"name": "bad", "type": "A", "content": "not an address"})
	record := owner.want(201, "POST", path, map[string]any{"name": "www", "type": "TXT", "content": "a-verification-value"})
	owner.want(200, "DELETE", "/api/dns/records/"+idOf(record), nil)
	audited := func(want int, query string, args ...any) {
		t.Helper()
		if n := l.count("SELECT COUNT(*) FROM audit_logs WHERE "+query, args...); n != want {
			t.Errorf("%d audit entries for %s, want %d", n, query, want)
		}
	}
	audited(1, "action='dns.record.create' AND actor_name='zzone' AND target_id=? AND metadata LIKE '%www%'", security.Itoa(zone))
	audited(1, "action='dns.record.delete' AND metadata LIKE '%www%' AND metadata LIKE '%TXT%'")
	audited(0, "metadata LIKE '%a-verification-value%' OR metadata LIKE '%\"bad\"%'")
	audited(2, "action='reseller.update'")

	made := admin.want(201, "POST", "/api/backup-destinations", map[string]any{"name": "zzftp", "type": "ftp", "config": map[string]any{"host": "ftp.test"}, "secret": map[string]any{"password": "zz-secret-1"}})
	if n := l.count("SELECT COUNT(*) FROM backup_destinations WHERE id=? AND secret LIKE '%enc:v1:%' AND secret NOT LIKE '%zz-secret-1%'", idOf(made)); n != 1 {
		t.Error("the destination's login is stored in clear")
	}
	if out := admin.want(200, "GET", "/api/backup-destinations", nil); !strings.Contains(toText(out), `"secretKeys":["password"]`) {
		t.Errorf("list: %v", out)
	}
	audited(1, "action='backup.destination.create' AND metadata LIKE '%zzftp%'")
	audited(0, "metadata LIKE '%zz-secret-1%'")

	admin.want(202, "POST", "/api/migrations/transfer", map[string]any{"host": "old.test", "cpanelUser": "zzold", "password": "zz-secret-2", "insecure": true})
	var payload []byte
	if err := l.s.Store.DB.QueryRow("SELECT payload FROM jobs WHERE type='migration.transfer'").Scan(&payload); err != nil || strings.Contains(string(payload), "zz-secret-2") {
		t.Fatalf("job %s: %v", payload, err)
	}
	if opened, err := security.OpenJobPayload(payload); err != nil || !strings.Contains(string(opened), "zz-secret-2") {
		t.Errorf("the worker would read %s: %v", opened, err)
	}
}
