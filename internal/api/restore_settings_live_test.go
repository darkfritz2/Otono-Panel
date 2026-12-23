package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"otonopanel/v3/internal/worker"
)

// TestLiveRestoreSettings saves an account's settings as a backup does, puts them on another account
// and compares what a backup of that one would save (docs/BACKUPS.md).
func TestLiveRestoreSettings(t *testing.T) {
	l := newLive(t)
	blocked := ""
	l.exec("UPDATE nodes SET endpoint=?", fakeAgent(t, func(op string, p map[string]any) (map[string]any, error) {
		if op == blocked {
			return nil, errors.New("refused by the agent")
		}
		return map[string]any{"on": p["on"], "off": p["off"], "active": true, "protected": true, "enabled": true}, nil
	}))
	if err := l.s.Store.SetSetting("web.stack", "nginx_apache"); err != nil {
		t.Fatal(err)
	}
	saved := func(account int64) map[string]any {
		t.Helper()
		out := worker.AccountSettings(account, func(q string, args ...any) *sql.Rows {
			rows, err := l.s.Store.DB.Query(q, args...)
			if err != nil {
				t.Fatalf("%s: %v", q, err)
			}
			return rows
		}, func(err error) {
			if err != nil {
				t.Fatal(err)
			}
		})
		raw, err := json.Marshal(out) // as panel.json holds it
		if err != nil {
			t.Fatal(err)
		}
		back := map[string]any{}
		_ = json.Unmarshal(raw, &back)
		return back
	}
	account := func(name string) int64 {
		id, _ := l.account(name)
		l.exec("UPDATE sites SET engine='apache' WHERE account_id=?", id)
		domain := l.exec("INSERT INTO mail_domains(account_id,domain) VALUES (?,'"+name+".test')", id)
		l.exec("INSERT INTO mailboxes(domain_id,local_part,email) VALUES (?,'info',?)", domain, "info@"+name+".test")
		return id
	}
	from := account("zzfrom")
	if got := saved(from); len(got) != 0 {
		t.Fatalf("an account with the defaults saves %v", got)
	}
	const site = "(SELECT id FROM sites WHERE account_id=?)"
	l.exec("INSERT INTO site_php_settings(site_id,settings,extensions) VALUES ("+site+`,'{"allow_url_fopen":"off"}','{"on":["redis"],"off":["xdebug"]}')`, from)
	l.exec(`UPDATE sites SET mime_types='[{"ext":"foo","type":"text/foo"}]',handlers='[{"ext":"shtml","handler":"server-parsed"}]',compression='on',compression_types='["text/html"]' WHERE account_id=?`, from)
	l.exec("UPDATE accounts SET nginx_cache=1,nginx_cache_ttl=900,waf_enabled=1,waf_mode='detection' WHERE id=?", from)
	l.exec("INSERT INTO ip_blocks(account_id,cidr,note) VALUES (?,'192.0.2.0/24','zz'),(?,'198.51.100.7','')", from, from)
	l.exec("INSERT INTO leech_protection(account_id,path,max_logins,notify_email) VALUES (?,'public_html/secret',6,'zz@example.com')", from)
	l.exec("INSERT INTO git_deployments(account_id,site_id,repo_url,branch,path,status) VALUES (?,"+site+",'https://example.com/r.git','dev','apps/r','active')", from, from)
	const box = "(SELECT b.id FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=?)"
	l.exec("INSERT INTO mail_filters(mailbox_id,name,field,operator,value,action,action_value) VALUES ("+box+",'zz','subject','contains','offer','fileinto','Junk')", from)
	l.exec("INSERT INTO mail_autoresponders(mailbox_id,subject,body) VALUES ("+box+",'Away','Back\nsoon')", from)
	l.exec("UPDATE mail_domains SET routing='remote' WHERE account_id=?", from)
	l.exec("INSERT INTO mail_security(domain_id,boxtrapper) VALUES ((SELECT id FROM mail_domains WHERE account_id=?),1)", from)
	want := saved(from)
	if len(want) != 7 {
		t.Fatalf("saved: %v", want)
	}

	rename := func(settings map[string]any, name string) map[string]any {
		raw, _ := json.Marshal(settings)
		out := map[string]any{}
		_ = json.Unmarshal([]byte(strings.ReplaceAll(string(raw), "zzfrom.test", name+".test")), &out)
		return out
	}
	to := account("zzto")
	want = rename(want, "zzto")
	if notes := l.s.RestoreSettings(to, rename(want, "zzto")); len(notes) > 0 {
		t.Errorf("not restored: %q", notes)
	}
	if got := saved(to); !reflect.DeepEqual(got, want) {
		t.Errorf("restored\n%v\nwant\n%v", got, want)
	}
	if n := l.count("SELECT COUNT(*) FROM jobs WHERE type='git.deploy'"); n != 0 {
		t.Errorf("%d Git deployments ran: they would replace the restored files", n)
	}

	// An archive the account changed: another account's names, bad values and a list without end.
	foreign := l.count("SELECT COUNT(*) FROM mail_filters")
	evil := account("zzevil")
	many := []any{}
	for i := 0; i < restoreSettingsMax+1; i++ {
		many = append(many, map[string]any{"cidr": "not an address"})
	}
	notes := l.s.RestoreSettings(evil, map[string]any{
		"sites":    []any{map[string]any{"domain": "zzto.test", "compression": map[string]any{"mode": "off"}}, map[string]any{"domain": "zzevil.test", "php": map[string]any{"settings": map[string]string{"extension_dir": "/tmp"}}}, 7},
		"cache":    map[string]any{"enabled": true, "ttl": 1},
		"ipBlocks": many,
		"git":      []any{map[string]any{"repoUrl": "ext::sh -c id", "path": "x"}, map[string]any{"repoUrl": "https://example.com/r", "path": "../../etc"}},
		"mail":     map[string]any{"filters": []any{map[string]any{"mailbox": "info@zzto.test", "name": "x", "field": "any", "operator": "contains", "value": "a", "action": "redirect", "actionValue": "thief@example.com"}}},
	})
	if len(notes) != 7 {
		t.Errorf("%d notes, want 7: %q", len(notes), notes)
	}
	if got := saved(evil); len(got) != 0 {
		t.Errorf("taken from a changed archive: %v", got)
	}
	if n := l.count("SELECT COUNT(*) FROM mail_filters"); n != foreign || !reflect.DeepEqual(saved(to), want) {
		t.Error("another account's settings changed")
	}

	// A feature that is off refuses, with a few lines only; so does an agent that fails.
	l.exec("UPDATE feature_items SET enabled=0 WHERE feature_key='ip_blocker'")
	few := []any{}
	for i := 0; i < 20; i++ {
		few = append(few, map[string]any{"cidr": fmt.Sprintf("192.0.2.%d", i)})
	}
	if notes = l.s.RestoreSettings(evil, map[string]any{"ipBlocks": few}); len(notes) != 6 || !strings.Contains(notes[5], "15 more") {
		t.Errorf("feature off: %q", notes)
	}
	blocked = "php.site"
	if notes = l.s.RestoreSettings(evil, map[string]any{"sites": []any{map[string]any{"domain": "zzevil.test", "php": map[string]any{"on": []any{"redis"}}}}}); len(notes) != 1 || !strings.Contains(notes[0], "refused by the agent") {
		t.Errorf("agent refuses: %q", notes)
	}

	// One target repeated queues its work once, and one mailbox takes a limited number of filters.
	repeated, filters := []any{}, []any{}
	for i := 0; i < 150; i++ {
		repeated = append(repeated, map[string]any{"domain": "zzevil.test", "routing": "remote"}, map[string]any{"domain": "ZZevil.test", "routing": "remote"})
		filters = append(filters, map[string]any{"mailbox": "info@zzevil.test", "name": fmt.Sprint(i), "field": "any", "operator": "contains", "value": "a", "action": "discard"})
	}
	l.exec("DELETE FROM jobs")
	notes = l.s.RestoreSettings(evil, map[string]any{"mail": map[string]any{"domains": repeated, "filters": filters}})
	if n := l.count("SELECT COUNT(*) FROM jobs WHERE type='mail.routing'"); n != 1 {
		t.Errorf("%d routing jobs for one domain", n)
	}
	if n := l.count("SELECT COUNT(*) FROM jobs WHERE type='mail.sieve'"); n != restoreFiltersMax || len(notes) != 1 {
		t.Errorf("%d filter jobs, notes %q", n, notes)
	}

	// The login in a repository's address does not travel in a backup, and a foreign site is refused.
	l.exec("INSERT INTO git_deployments(account_id,repo_url,branch,path,status) VALUES (?,'https://zztoken@example.com/r.git','main','apps/x','active')", evil)
	if raw, _ := json.Marshal(saved(evil)["git"]); strings.Contains(string(raw), "zztoken") || !strings.Contains(string(raw), `"login":true`) {
		t.Errorf("Git address in the backup: %s", raw)
	}

	// The zone of another site of the account is made; a domain that is no site of it is not, and one
	// another account has is not handed over.
	l.exec("INSERT INTO sites(account_id,node_id,domain,document_root) SELECT id,node_id,'zz-addon.test','/home/zzto/addon' FROM accounts WHERE id=?", to)
	if err := l.s.RestoreZone(to, "zz-addon.test"); err != nil || l.count("SELECT COUNT(*) FROM dns_zones WHERE domain='zz-addon.test' AND account_id=?", to) != 1 {
		t.Errorf("zone of a further site: %v", err)
	}
	// Without a site (it was removed, the zone stayed) it comes back while nobody else has the domain.
	if err := l.s.RestoreZone(to, "zz-nobody.test"); err != nil || l.count("SELECT COUNT(*) FROM dns_zones WHERE domain='zz-nobody.test' AND account_id=?", to) != 1 {
		t.Errorf("zone of a domain without a site: %v", err)
	}
	for _, theirs := range []string{"zzevil.test", "shop.zzevil.test", "test", "2.0.192.in-addr.arpa", "zz-nobody.test' OR '1"} {
		if err := l.s.RestoreZone(to, theirs); err == nil {
			t.Errorf("the zone %s was made", theirs)
		}
	}
	l.exec("INSERT INTO sites(account_id,node_id,domain,document_root) SELECT id,node_id,'shop.zz-later.test','/home/zzevil/shop' FROM accounts WHERE id=?", evil)
	if err := l.s.RestoreZone(to, "zz-later.test"); err == nil {
		t.Error("a zone above another account's site")
	}
}
