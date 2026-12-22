package api

import (
	"testing"
	"time"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/selfupdate"
)

// With an account on a second server, what belongs to the account is asked of that server's
// agent and not of the panel's own.
func TestLiveNodeRouting(t *testing.T) {
	l := newLive(t)
	own := l.agent() // every node row so far
	other := l.agent()
	l.exec("UPDATE nodes SET endpoint=? WHERE is_local=1", own.endpoint)
	second := l.exec("INSERT INTO nodes(name,hostname,role,endpoint,status,address) VALUES ('zz-two','two.example','all',?,'online','198.51.100.7')", other.endpoint)
	accountID, ownerID := l.account("zzroute")
	l.exec("UPDATE accounts SET node_id=? WHERE id=?", second, accountID)
	both := func(what, op, text string) {
		t.Helper()
		there, here := other.took(op, text), own.took(op, text)
		if there != 1 || here != 0 {
			t.Errorf("%s: %d calls on the account's server, %d on the panel's, want 1 and 0", what, there, here)
		}
	}

	owner := l.signedIn("zzroute", testPassword)
	owner.want(200, "GET", "/api/account/mail/tracking", nil)
	both("mail tracking", "mail.tracking", "zzroute.test")

	l.exec("INSERT INTO account_databases(account_id,name,username,engine,status) VALUES (?,'zzroute_db','zzroute_db','mariadb','active')", accountID)
	other.results = map[string]map[string]any{"pma.sso": {"token": "t"}}
	out := owner.want(200, "POST", "/api/databases/phpmyadmin/sso", map[string]any{})
	if out["url"] != "https://two.example/phpmyadmin/otono-sso.php?t=t" {
		t.Errorf("phpMyAdmin of an account on another server opens %v", out["url"])
	}
	both("phpMyAdmin", "pma.sso", "zzroute_db")
	// Closed on every server: the user may have opened one on each.
	if !l.s.endPMA(ownerID) || other.took("pma.sso.end", "u"+security.Itoa(ownerID)) != 1 || own.took("pma.sso.end", "u"+security.Itoa(ownerID)) != 1 {
		t.Error("phpMyAdmin was not closed on both servers")
	}

	// A backup stays on the server it was made on, also when its account is gone.
	backup := l.exec("INSERT INTO backups(type,status,path,username,node_id) VALUES ('account','completed','/var/backups/otono/snapshots/zzroute/1','zzroute',?)", second)
	other.results = map[string]map[string]any{"backup.archive": {"path": "/var/backups/otono/archives/zzroute/a.tar.gz"}}
	admin := l.browser()
	admin.userPort = false
	if admin.login("admin", testPassword) != 200 {
		t.Fatal("the administrator could not sign in")
	}
	admin.call("POST", "/api/backups/"+security.Itoa(backup)+"/archive", map[string]any{})
	both("backup archive", "backup.archive", "snapshots/zzroute/1")

	// The DNS peers go to every server.
	admin.want(201, "POST", "/api/server/dns-clusters", map[string]any{"name": "ns2", "peer": "203.0.113.5"})
	if other.took("dns.cluster.apply", "203.0.113.5") != 1 || own.took("dns.cluster.apply", "203.0.113.5") != 1 {
		t.Error("the DNS peers did not reach both servers")
	}
	// A server that answers again after it was away gets them once more.
	l.exec("UPDATE nodes SET status='offline' WHERE id=?", second)
	l.s.checkNodes(map[int64]int{})
	if other.took("dns.cluster.apply", "203.0.113.5") != 1 {
		t.Error("a server that came back did not get the DNS peers")
	}
	l.s.checkNodes(map[int64]int{})
	if other.took("dns.cluster.apply", "") != 0 {
		t.Error("a server that stayed online got the DNS peers again")
	}

	// A server with an older agent is told to install the panel's version, once an hour.
	old := selfupdate.Version
	selfupdate.Version = "9.9.9"
	t.Cleanup(func() { selfupdate.Version = old })
	other.results = map[string]map[string]any{"panel.update.status": {"version": "9.9.8"}}
	asked := func() int {
		for range 50 {
			if n := other.took("node.update", `"version":"9.9.9"`); n > 0 {
				return n
			}
			time.Sleep(20 * time.Millisecond)
		}
		return 0
	}
	l.s.checkNodes(map[int64]int{})
	if asked() != 1 {
		t.Error("a server with an older agent was not asked to update")
	}
	l.s.checkNodes(map[int64]int{})
	time.Sleep(200 * time.Millisecond)
	if other.took("node.update", "") != 0 {
		t.Error("the server was asked to update twice within the hour")
	}
	other.results = nil

	// A site is on its account's server, whatever the request names.
	var local int64
	_ = l.s.Store.DB.QueryRow("SELECT id FROM nodes WHERE is_local=1").Scan(&local)
	admin.call("POST", "/api/sites", map[string]any{"accountId": accountID, "nodeId": local, "domain": "sub.zzroute.test"})
	if l.count("SELECT COUNT(*) FROM sites WHERE domain='sub.zzroute.test' AND node_id=?", second) != 1 {
		t.Error("a site was placed on another server than its account")
	}

	// What a join ended with stays visible until the server answers.
	l.exec("UPDATE nodes SET status='unknown', join_step='Stopped: the panel cannot reach this server' WHERE id=?", second)
	shown := func() string {
		for _, n := range admin.want(200, "GET", "/api/nodes", nil)["items"].([]any) {
			if n.(map[string]any)["name"] == "zz-two" {
				step, _ := n.(map[string]any)["joinStep"].(string)
				return step
			}
		}
		return "?"
	}
	if shown() == "" {
		t.Error("the reason a join stopped is not shown after the certificate")
	}
	l.s.checkNodes(map[int64]int{})
	if shown() != "" {
		t.Error("the reason is still shown for a server that answers")
	}

	serverPagesLive(t, l, admin, own, other, second, accountID)
}
