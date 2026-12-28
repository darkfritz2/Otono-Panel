package api

import (
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/metricssched"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/selfupdate"
	"otonopanel/v3/internal/store"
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
	// Monitoring asks it first and must leave the mark to checkNodes, or nothing is sent again.
	if err := metricssched.Collect(l.s.Store.DB); err != nil {
		t.Fatal(err)
	}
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
	ownValuesLive(t, l, admin, own, other, second)
	mailNamesLive(t, l, admin, own, other, second, accountID)
	newAccountsLive(t, l, admin, second)
	importsLive(t, l, admin, own, other, second)
	panelOnlyLive(t, l, admin, own, other, second)
	dnsOnlyLive(t, l, admin, own, other)
}

// dnsOnlyLive: a server that only answers DNS gets no account and no setting of web, mail or
// databases; it copies the zones, and new zones name it.
func dnsOnlyLive(t *testing.T, l *liveTest, admin *person, own, other *limitsAgent) {
	var local, second int64
	if err := l.s.Store.DB.QueryRow("SELECT (SELECT id FROM nodes WHERE is_local=1),(SELECT id FROM nodes WHERE name='zz-two')").Scan(&local, &second); err != nil {
		t.Fatal(err)
	}
	third := l.agent() // it takes every row
	l.exec("UPDATE nodes SET endpoint=IF(id=?,?,?)", local, own.endpoint, other.endpoint)
	if err := l.s.Store.SetSetting(store.PlannedDNSKey, []string{"198.51.100.20", "198.51.100.21"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.exec("DELETE FROM settings WHERE setting_key=?", store.PlannedDNSKey) })
	waiting := func() string { return toText(admin.want(200, "GET", "/api/nodes", nil)["plannedDns"]) }
	if got := waiting(); got != `["198.51.100.20","198.51.100.21"]` {
		t.Errorf("planned DNS servers: %s", got)
	}
	id := l.exec("INSERT INTO nodes(name,hostname,role,endpoint,status,address,new_accounts) VALUES ('zz-dns','dns.example','dns',?,'online','198.51.100.20',0)", third.endpoint)
	path := "/api/nodes/" + security.Itoa(id)
	if got := waiting(); got != `["198.51.100.21"]` {
		t.Errorf("planned after one joined: %s", got)
	}
	if code, out := admin.call("PUT", path+"/new-accounts", map[string]any{"enabled": true}); code != 409 || errorCode(out) != "no_hosting" {
		t.Errorf("accounts on a DNS server: %d %v", code, out)
	}
	admin.want(200, "PATCH", path, map[string]any{"name": "zz-dns", "role": "edge", "endpoint": third.endpoint})
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND role='dns'", id) != 1 {
		t.Error("an edit made a DNS server one for accounts")
	}
	if endpoints, err := l.s.Store.NodeEndpoints(); err != nil || slices.Contains(endpoints, third.endpoint) {
		t.Errorf("the servers for accounts: %v %v", endpoints, err)
	}
	third.took("", "")
	country := map[string]any{"refuse": []string{}, "junk": []string{}, "allow": []string{}}
	admin.want(200, "PUT", "/api/mail/country-filter", country)
	if n := third.took("mail.country", ""); n != 0 {
		t.Error("a mail setting went to the DNS server")
	}
	// Coming online opens the name servers, and only the DNS server has nobody copying it.
	public := map[string]any{"public": true}
	own.results = map[string]map[string]any{"dns.cluster.info": public, "dns.cluster.apply": {"catalog": "one.otono-cluster", "secret": "s1"}}
	other.results = map[string]map[string]any{"dns.cluster.info": public, "dns.cluster.apply": {"catalog": "two.otono-cluster", "secret": "s2"}}
	l.exec("UPDATE nodes SET address='203.0.113.9' WHERE id=?", second)
	if err := l.s.Store.SetSetting("server.ip", "203.0.113.8"); err != nil {
		t.Fatal(err)
	}
	l.s.nodeDNS(third.endpoint)
	third.mu.Lock()
	calls := strings.Join(third.calls, "\n")
	third.mu.Unlock()
	if !strings.Contains(calls, "dns.public ") || !strings.Contains(calls, "two.otono-cluster") || strings.Contains(calls, "dns.cluster.apply ") {
		t.Errorf("the DNS server was not opened, does not copy the zones, or was asked for zones of its own:\n%s", calls)
	}
	records := l.s.newZoneRecords("new.test", "203.0.113.5", l.s.zoneNameservers("new.test", "", ""))
	for _, want := range []zoneRecord{{Name: "ns1", Type: "A", Content: "198.51.100.20", TTL: store.DefaultDNSTTL}, {Name: "ns2", Type: "A", Content: "198.51.100.21", TTL: store.DefaultDNSTTL}, {Name: "@", Type: "A", Content: "203.0.113.5", TTL: store.DefaultDNSTTL}} {
		if !slices.Contains(records, want) {
			t.Errorf("a new zone lacks %v: %v", want, records)
		}
	}
	if err := l.s.replacePlannedDNS("198.51.100.20", "198.51.100.30"); err != nil {
		t.Fatal(err)
	}
	if got := toText(l.s.plannedDNS()); got != `["198.51.100.30","198.51.100.21"]` {
		t.Errorf("a planned server that joined from another address: %s", got)
	}
	if err := l.s.replacePlannedDNS("198.51.100.30", "198.51.100.20"); err != nil {
		t.Fatal(err)
	}
	admin.want(200, "DELETE", "/api/nodes/planned-dns?address=198.51.100.21", nil)
	if got := waiting(); got != "[]" {
		t.Errorf("planned after it was removed: %s", got)
	}
	admin.want(200, "DELETE", path, nil)
	if left := l.s.dnsOnlyAddresses(); len(left) != 0 {
		t.Errorf("a removed DNS server is still named: %v", left)
	}
}

// panelOnlyLive: a panel's server without mailboxes, DNS and FTP takes no accounts, and settings
// of those services are read from and saved to the first other server, once.
func panelOnlyLive(t *testing.T, l *liveTest, admin *person, own, other *limitsAgent, second int64) {
	local, _ := l.s.Store.ControlNodeID()
	l.exec("UPDATE nodes SET role='panel',new_accounts=0 WHERE id=?", local)
	if code, out := admin.call("PUT", "/api/nodes/"+security.Itoa(local)+"/new-accounts", map[string]any{"enabled": true}); code != 409 || errorCode(out) != "no_hosting" {
		t.Errorf("accounts on a server for the panel only: %d %v", code, out)
	}
	country := map[string]any{"refuse": []string{}, "junk": []string{}, "allow": []string{}}
	once := func(op string, ownCalls, otherCalls int) {
		t.Helper()
		if a, b := own.took(op, ""), other.took(op, ""); a != ownCalls || b != otherCalls {
			t.Errorf("%s: %d calls on the panel's server, %d on the other, want %d and %d", op, a, b, ownCalls, otherCalls)
		}
	}
	own.took("", "") // forget earlier calls
	other.took("", "")
	admin.want(200, "GET", "/api/mail/country-filter", nil)
	once("mail.country", 0, 1)
	admin.want(200, "PUT", "/api/mail/country-filter", country)
	once("mail.country", 0, 1)
	// The first server refuses: the value kept before it was asked is taken back, with its time.
	const keptAt = "SELECT CAST(UNIX_TIMESTAMP(MAX(updated_at))*1000 AS UNSIGNED) FROM node_settings WHERE op='mail.country'"
	before := l.count(keptAt)
	other.broken = true
	admin.want(502, "PUT", "/api/mail/country-filter", map[string]any{"refuse": []string{"ZZ"}, "junk": []string{}, "allow": []string{}})
	other.broken = false
	if before == 0 || l.count(keptAt) != before || l.count("SELECT COUNT(*) FROM node_settings WHERE op='mail.country'") != 1 {
		t.Error("a save the first server refused changed the kept setting")
	}
	other.took("", "")
	// A card and its button are about the same server.
	other.results = map[string]map[string]any{"mail.tls": {"hostname": "two.example", "hostnamePublic": true, "main": map[string]any{"automatic": true, "coversHostname": true}}}
	if out := admin.want(200, "GET", "/api/mail/tls", nil); out["hostname"] != "two.example" {
		t.Errorf("mail TLS shows %v", out)
	}
	if out := admin.want(200, "POST", "/api/mail/tls/hostname", nil); out["queued"] != false || out["hostname"] != "two.example" {
		t.Errorf("the certificate button: %v", out)
	}
	l.exec("UPDATE jobs SET status='completed' WHERE type='ssl.hostname'")            // an earlier test's
	admin.want(202, "POST", "/api/mail/tls/hostname?node="+security.Itoa(local), nil) // the panel's own card
	if l.count("SELECT COUNT(*) FROM jobs WHERE type='ssl.hostname' AND status='queued' AND JSON_VALUE(payload,'$.nodeId')=0") != 1 {
		t.Error("no job for the certificate of the panel's own server")
	}
	own.took("", "")
	other.took("", "")
	admin.want(200, "GET", "/api/mail/mailscanner", nil)
	once("mail.mailscanner", 0, 1)
	webServersLive(t, l, admin, own, other, local, second)
	// The role stays, and the server that serves the reverse zones too.
	var name, endpoint string
	if err := l.s.Store.DB.QueryRow("SELECT name,endpoint FROM nodes WHERE id=?", local).Scan(&name, &endpoint); err != nil {
		t.Fatal(err)
	}
	admin.want(200, "PATCH", "/api/nodes/"+security.Itoa(local), map[string]any{"name": name, "role": "edge", "endpoint": endpoint})
	if !l.s.Store.PanelOnly() {
		t.Error("an edit made the panel's server one that hosts accounts")
	}
	zone := l.exec("INSERT INTO reverse_zones(network,zone,primary_ns,admin_email) VALUES ('192.0.2.0/24','2.0.192.in-addr.arpa','ns1.two.example','a@two.example')")
	first := l.count("SELECT MIN(id) FROM nodes WHERE is_local=0 AND status<>'joining'")
	if code, out := admin.call("DELETE", "/api/nodes/"+security.Itoa(int64(first)), nil); code != 409 || !strings.Contains(toText(out), "reverse DNS") {
		t.Errorf("the server of the reverse zones is removed: %d %v", code, out)
	}
	l.exec("DELETE FROM reverse_zones WHERE id=?", zone)
	l.exec("UPDATE nodes SET status='joining' WHERE id=?", second)
	if code, out := admin.call("PUT", "/api/mail/country-filter", country); code != 409 || errorCode(out) != "no_server" {
		t.Errorf("mail settings without any mail server: %d %v", code, out)
	}
	l.exec("UPDATE nodes SET status='online' WHERE id=?", second)
	l.exec("UPDATE nodes SET role='edge',new_accounts=1 WHERE id=?", local)
}

// newAccountsLive: a server that is switched off takes no new account by any way.
func newAccountsLive(t *testing.T, l *liveTest, admin *person, second int64) {
	l.exec("UPDATE nodes SET status='online',new_accounts=1,address='198.51.100.7' WHERE id=?", second)
	l.exec("UPDATE nodes SET status='joining' WHERE is_local=0 AND id<>?", second)
	local, err := l.s.Store.ControlNodeID()
	if err != nil {
		t.Fatal(err)
	}
	set := func(node int64, on bool) {
		t.Helper()
		admin.want(200, "PUT", "/api/nodes/"+security.Itoa(node)+"/new-accounts", map[string]any{"enabled": on})
	}
	admin.want(400, "PUT", "/api/nodes/"+security.Itoa(local)+"/new-accounts", map[string]any{})
	admin.want(404, "PUT", "/api/nodes/999999/new-accounts", map[string]any{"enabled": true})
	pkg := l.count("SELECT MIN(id) FROM packages")
	form := func(name string, node int64) map[string]any {
		return map[string]any{"domain": name + ".test", "username": name, "email": name + "@outside.example", "password": testPassword, "packageId": pkg, "nodeId": node}
	}
	whmcs := func(name string) map[string]any {
		return admin.want(200, "POST", "/api/whmcs", map[string]any{"action": "createaccount", "domain": name + ".test", "username": name, "email": name + "@outside.example", "password": testPassword})
	}
	placed := func(name string, node int64, address string) {
		t.Helper()
		if l.count("SELECT COUNT(*) FROM accounts WHERE username=? AND node_id=? AND ip_address=?", name, node, address) != 1 {
			t.Errorf("%s is not on server %d with the address %s", name, node, address)
		}
	}

	// Without a server in the request: the one with the most room by the last hour's figures.
	sample := "INSERT INTO metric_samples(node_id,cpu_pct,memory_used_mb,memory_total_mb,disk_free_mb,created_at) VALUES (?,20,100,1000,?,DATE_SUB(UTC_TIMESTAMP(3),INTERVAL ? MINUTE))"
	l.exec(sample, second, 900000, 90) // too old to count
	l.exec(sample, second, 6000, 5)
	l.exec(sample, local, 900000, 5)
	whmcs("zzwhmone")
	placed("zzwhmone", local, l.s.serverIP())
	l.exec(sample, local, 1000, 1)
	admin.want(201, "POST", "/api/accounts", form("zzroomy", 0))
	placed("zzroomy", second, "198.51.100.7")
	l.exec("DELETE FROM metric_samples")
	set(local, false)
	if code, out := admin.call("POST", "/api/accounts", form("zzclosed", local)); code != 409 || errorCode(out) != "node_closed" {
		t.Errorf("an account on a server that takes none: %d %v", code, out)
	}
	admin.want(201, "POST", "/api/accounts", form("zzopen", second))
	placed("zzopen", second, "198.51.100.7")
	whmcs("zzwhmtwo")
	placed("zzwhmtwo", second, "198.51.100.7")
	destination := l.exec("INSERT INTO backup_destinations(name,type,config,secret,enabled) VALUES ('zz-off','local','{}','{}',0)")
	imports := map[string]map[string]any{
		"/api/migrations/batch":    {"host": "source.example", "whmUser": "root", "password": "x", "sshSha256": "SHA256:" + strings.Repeat("A", 43), "accounts": []string{"zzmoved"}, "packageId": pkg},
		"/api/migrations/transfer": {"host": "source.example", "cpanelUser": "zzmoved", "password": "x"},
		"/api/backup-destinations/" + security.Itoa(destination) + "/restore-accounts": {"names": []string{"cpmove-zzgone-20261220T024100Z.tar"}},
	}
	refused := func(what string, node int64) {
		t.Helper()
		for path, body := range imports {
			body["nodeId"] = node
			if code, out := admin.call("POST", path, body); code != 409 || errorCode(out) != "node_closed" {
				t.Errorf("%s, %s: %d %v", path, what, code, out)
			}
		}
	}
	refused("the chosen server takes no accounts", local)
	set(second, false)
	refused("no server takes accounts", 0)
	if l.count("SELECT COUNT(*) FROM migrations WHERE status='queued'") != 0 {
		t.Error("a refused import left a row")
	}
	if out := whmcs("zzwhmthree"); out["result"] == "success" {
		t.Error("WHMCS made an account while no server takes any")
	}
	if l.count("SELECT COUNT(*) FROM users WHERE username IN ('zzclosed','zzwhmthree')") != 0 {
		t.Error("a refused account left its user")
	}
	set(local, true)
	set(second, true)
	if l.count("SELECT COUNT(*) FROM audit_logs WHERE action='node.new_accounts'") != 4 {
		t.Error("the switch is not in the audit log")
	}
}

// importsLive: imported accounts go to the least used server or the chosen one, wherever their
// archive is, and get that server's address.
func importsLive(t *testing.T, l *liveTest, admin *person, own, other *limitsAgent, second int64) {
	local, _ := l.s.Store.ControlNodeID()
	pkg := l.count("SELECT MIN(id) FROM packages")
	accounts := func(node int64) int {
		return l.count("SELECT COUNT(*) FROM accounts WHERE node_id=? AND status<>'terminated'", node)
	}
	on := func(node int64) int {
		return l.count("SELECT COUNT(*) FROM migrations WHERE kind='transfer' AND status='queued' AND node_id=?", node)
	}
	users := []string{}
	for i := 0; i < 20; i++ {
		users = append(users, "zzmany"+strconv.Itoa(i))
	}
	batch := map[string]any{"host": "source.example", "whmUser": "root", "password": "x", "sshSha256": "SHA256:" + strings.Repeat("A", 43), "accounts": users, "packageId": pkg}
	// A direct copy without a confirmed SSH key is refused before any job is made.
	admin.want(400, "POST", "/api/migrations/batch", map[string]any{"host": "source.example", "whmUser": "root", "password": "x", "accounts": users, "packageId": pkg})
	admin.want(202, "POST", "/api/migrations/batch", batch)
	if a, b := accounts(local)+on(local), accounts(second)+on(second); a-b > 1 || b-a > 1 || on(local)+on(second) != 20 {
		t.Errorf("20 transfers are not spread: %d and %d accounts", a, b)
	}
	admin.want(200, "POST", "/api/migrations/cancel", map[string]any{})
	batch["nodeId"] = second
	admin.want(202, "POST", "/api/migrations/batch", batch)
	if on(second) != 20 {
		t.Errorf("%d of 20 transfers are on the chosen server", on(second))
	}
	admin.want(200, "POST", "/api/migrations/cancel", map[string]any{})

	// An archive on the panel's server, for an account on the other one; and the other way round.
	archive := func(user string) map[string]map[string]any {
		return map[string]map[string]any{"migration.inspect": {"username": user, "format": "cpanel", "domain": user + ".test"},
			"migration.archives": {"items": []any{map[string]any{"path": "/home/backups/" + user + ".tar.gz"}}, "problems": []any{}}}
	}
	placed := func(user string, node, archiveNode int64, address string) {
		t.Helper()
		if l.count("SELECT COUNT(*) FROM accounts a JOIN migrations m ON m.account_id=a.id JOIN sites s ON s.account_id=a.id JOIN dns_zones z ON z.account_id=a.id JOIN dns_records r ON r.zone_id=z.id AND r.type='A' AND r.name='@' WHERE a.username=? AND a.node_id=? AND s.node_id=? AND z.node_id=? AND m.node_id=? AND a.ip_address=? AND r.content=?", user, node, node, node, archiveNode, address, address) != 1 {
			t.Errorf("%s is not on server %d with its archive on %d and the address %s", user, node, archiveNode, address)
		}
	}
	own.results, other.results = archive("zzarcone"), archive("zzarctwo")
	list := admin.want(200, "GET", "/api/migrations/archives", nil)["items"].([]any)
	if len(list) != 2 || list[1].(map[string]any)["server"] != "zz-two" {
		t.Errorf("the archives of both servers: %v", list)
	}
	admin.want(202, "POST", "/api/migrations/restore", map[string]any{"archivePath": "/home/backups/zzarcone.tar.gz", "nodeId": second})
	placed("zzarcone", second, local, "198.51.100.7")
	admin.want(202, "POST", "/api/migrations/restore", map[string]any{"archivePath": "/home/backups/zzarctwo.tar.gz", "archiveNodeId": second, "nodeId": local})
	placed("zzarctwo", local, second, l.s.serverIP())
	// Without a choice an archive stays on its server.
	other.results = archive("zzarcstay")
	admin.want(202, "POST", "/api/migrations/restore", map[string]any{"archivePath": "/home/backups/zzarcstay.tar.gz", "archiveNodeId": second})
	placed("zzarcstay", second, second, "198.51.100.7")
	// Over an account on the other server.
	id := l.count("SELECT id FROM accounts WHERE username='zzarcone'")
	own.results = archive("zzarcone")
	admin.want(202, "POST", "/api/migrations/restore", map[string]any{"archivePath": "/home/backups/zzarcone.tar.gz", "accountId": id})
	if l.count("SELECT COUNT(*) FROM jobs j JOIN migrations m ON m.id=JSON_VALUE(j.payload,'$.migrationId') WHERE j.type='migration.restore' AND JSON_VALUE(j.payload,'$.accountId')=? AND m.node_id=?", id, local) != 2 {
		t.Error("want two restores of the account, both from the panel's server")
	}
	// The worker's call after a transfer.
	other.results = archive("zzarcbatch")
	admins := l.count("SELECT MIN(id) FROM users WHERE role='admin'")
	if _, err := l.s.RestoreTransferred(int64(admins), "/var/backups/otono/migrations/zzarcbatch.tar.gz", second, int64(pkg), second, nil); err != nil {
		t.Error(err)
	}
	placed("zzarcbatch", second, second, "198.51.100.7")
}

// mailNamesLive: mail programs are told the name of the server the domain is on, and the
// button for a server's own certificate says at once what is missing.
func mailNamesLive(t *testing.T, l *liveTest, admin *person, own, other *limitsAgent, second, accountID int64) {
	l.exec("INSERT IGNORE INTO mail_domains(account_id,domain) VALUES (?,'zzroute.test')", accountID)
	here, _ := l.account("zzhere")
	l.exec("INSERT IGNORE INTO mail_domains(account_id,domain) VALUES (?,'zzhere.test')", here)
	l.exec("DELETE FROM settings WHERE setting_key='mail.hostname'")
	tls := func(host string) map[string]map[string]any {
		return map[string]map[string]any{"mail.tls": {"hostname": host, "hostnamePublic": true, "main": map[string]any{"path": "/x.crt", "automatic": true, "coversHostname": true}}}
	}
	config := func(domain string) string {
		w := httptest.NewRecorder()
		l.s.mailAutoconfig(w, httptest.NewRequest("GET", "/mail/config-v1.1.xml?emailaddress=a@"+domain, nil))
		if w.Code != 200 {
			return strconv.Itoa(w.Code)
		}
		return w.Body.String()
	}
	mailTLSCache.Clear()
	own.results, other.results = tls("panel.example"), nil
	if got := config("zzroute.test"); got != "404" {
		t.Errorf("a domain on a server without mail TLS got settings: %s", got)
	}
	mailTLSCache.Clear()
	other.results = tls("two.example")
	if got := config("zzroute.test"); !strings.Contains(got, "<hostname>two.example<") || strings.Contains(got, "panel.example") {
		t.Errorf("a domain on the other server is told: %s", got)
	}
	if got := config("zzhere.test"); !strings.Contains(got, "<hostname>panel.example<") {
		t.Errorf("a domain on the panel's server is told: %s", got)
	}

	path := "/api/mail/tls/hostname?node=" + security.Itoa(second)
	jobs := "SELECT COUNT(*) FROM jobs WHERE type='ssl.hostname'"
	if out := admin.want(200, "POST", path, nil); out["queued"] != false || l.count(jobs) != 0 {
		t.Errorf("a server with a valid certificate: %v", out)
	}
	other.results = map[string]map[string]any{"mail.tls": {"hostname": "localhost.localdomain", "hostnamePublic": false}}
	if out := admin.want(409, "POST", path, nil); !strings.Contains(toText(out), "hostnamectl") || l.count(jobs) != 0 {
		t.Errorf("a server without a name: %v", out)
	}
	admin.want(202, "POST", "/api/mail/tls/hostname", nil)
	admin.want(409, "POST", "/api/mail/tls/hostname", nil)
	if l.count(jobs) != 1 {
		t.Error("want one job for the panel's own certificate")
	}
}
