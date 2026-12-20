package api

import (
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
}
