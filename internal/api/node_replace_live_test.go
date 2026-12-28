package api

import (
	"crypto/tls"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/metricssched"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/worker"
)

// TestReplaceNodeLive: a server that is gone is replaced by another one, only by an administrator who
// types the password, and only while it is silent. Database as in access_live_test.go.
func TestReplaceNodeLive(t *testing.T) {
	l := newLive(t)
	own, dead, target := l.agent(), l.agent(), l.agent()
	l.exec("UPDATE nodes SET endpoint=?,role='panel' WHERE is_local=1", own.endpoint)
	node := func(name, address, endpoint string) int64 {
		return l.exec("INSERT INTO nodes(name,hostname,role,endpoint,status,address,web_stack,joined_at) VALUES (?,?,'all',?,'online',?,'apache',UTC_TIMESTAMP(3))", name, name+".example", endpoint, address)
	}
	lost, second := node("zz-dead", "8.8.4.4", dead.endpoint), node("zz-new", "8.8.8.8", target.endpoint)
	good, _ := l.account("zzgood")
	paused, _ := l.account("zzpaused")
	bare, _ := l.account("zzbare")
	sealed, _ := l.account("zzsealed")
	l.exec("UPDATE accounts SET node_id=?,ip_address='8.8.4.4'", lost)
	l.exec("UPDATE accounts SET status='suspended' WHERE id=?", paused)
	l.exec("UPDATE sites SET node_id=?", lost)
	l.exec("UPDATE dns_zones SET node_id=?", lost)
	place := l.exec("INSERT INTO backup_destinations(name,type,config,secret,enabled) VALUES ('zznfs','local','{}','{}',1)")
	backup := func(account int64, file string) {
		id := l.exec("INSERT INTO backups(account_id,type,status,path,node_id) VALUES (?,'account','completed','/x',?)", account, lost)
		l.exec("INSERT INTO backup_uploads(backup_id,destination_id,status,remote_path) VALUES (?,?,'completed',?)", id, place, "dest:/x/"+file)
	}
	backup(good, "cpmove-zzgood-20261220T024100Z.tar.gz")
	backup(paused, "cpmove-zzpaused-20261220T024100Z.tar.gz")
	backup(sealed, "cpmove-zzsealed-20261220T024100Z.tar.gz.enc")
	zone := l.exec("INSERT INTO dns_zones(account_id,node_id,domain,primary_ns,admin_email,serial,dnssec_enabled) VALUES (?,?,'zzsigned.test','ns1.zz.test','a@zz.test',5,1)", good, lost)

	admin := l.browser()
	admin.userPort = false
	if admin.login("admin", testPassword) != 200 {
		t.Fatal("the administrator could not sign in")
	}
	path := "/api/nodes/" + security.Itoa(lost)
	body := map[string]any{"nodeId": second, "password": testPassword}
	again := map[string]any{"id": lost, "password": testPassword}
	mine := map[string]any{"password": testPassword}
	// A server that answers is not given up, whatever the panel noted last.
	admin.want(409, "POST", path+"/replace", body)
	l.exec("UPDATE nodes SET status='offline' WHERE id=?", lost)
	admin.want(409, "GET", path+"/replace", nil)
	admin.want(409, "POST", path+"/replace", body)
	admin.want(409, "DELETE", path+"?lost=1", mine)
	admin.want(409, "POST", "/api/nodes/join-command", again)
	dead.broken = true
	l.exec("INSERT INTO monitor_events(node_id,kind,severity,message) VALUES (?,'offline','critical','the server does not answer the panel')", lost)

	out := admin.want(200, "GET", path+"/replace", nil)
	text := toText(out)
	if !strings.Contains(text, "key that only the lost server had") || !strings.Contains(text, "No backup of it was uploaded") || !strings.Contains(text, "zzsigned.test") {
		t.Errorf("the preview: %s", text)
	}
	if servers := out["servers"].([]any); len(servers) != 1 || !strings.Contains(toText(servers[0]), "zz-new") {
		t.Errorf("servers to choose from: %v", servers)
	}
	owner := l.signedIn("zzgood", testPassword)
	for _, method := range []string{"GET", "POST"} {
		if status, _ := owner.call(method, path+"/replace", body); status != 403 && status != 404 {
			t.Errorf("an account owner, %s: %d", method, status)
		}
	}
	admin.want(400, "POST", path+"/replace", map[string]any{"nodeId": second, "password": "wrong"})
	admin.want(400, "POST", path+"/replace", map[string]any{"nodeId": lost, "password": testPassword})
	if l.count("SELECT COUNT(*) FROM nodes WHERE replaced_by IS NOT NULL")+l.count("SELECT COUNT(*) FROM account_transfers") != 0 {
		t.Fatal("a refused request changed something")
	}

	// The key of the lost server, typed in: its encrypted backup can come back. A second one replaces it.
	typed := map[string]any{"key": strings.Repeat("A", 43) + "=", "password": testPassword}
	admin.want(400, "POST", path+"/backup-key", map[string]any{"key": "short", "password": testPassword})
	admin.want(400, "POST", path+"/backup-key", map[string]any{"key": typed["key"], "password": "wrong"})
	if status, _ := owner.call("POST", path+"/backup-key", typed); status != 403 && status != 404 {
		t.Errorf("an account owner gave a backup key: %d", status)
	}
	if l.count("SELECT COUNT(*) FROM backup_keys WHERE typed=1") != 0 {
		t.Fatal("a refused key was kept")
	}
	if got := admin.want(200, "POST", path+"/backup-key", typed); got["uploads"] != float64(1) {
		t.Errorf("the typed key: %v", got)
	}
	admin.want(200, "POST", path+"/backup-key", map[string]any{"key": strings.Repeat("B", 43) + "=", "password": testPassword})
	if l.count("SELECT COUNT(*) FROM backup_keys WHERE typed=1") != 1 || l.count("SELECT COUNT(*) FROM audit_logs WHERE action='node.backup_key' AND metadata LIKE '%BBBB%'") != 0 {
		t.Error("a second typed key did not replace the first, or the key is in the audit log")
	}
	if strings.Contains(toText(admin.want(200, "GET", path+"/replace", nil)), "key that only the lost server had") {
		t.Error("the backup still counts as without a key")
	}
	l.exec("UPDATE backup_uploads SET key_id=NULL WHERE key_id IN (SELECT id FROM backup_keys WHERE typed=1)")
	l.exec("DELETE FROM backup_keys WHERE typed=1")

	// No account that can come back: the zones stay signed and where they are.
	l.exec("UPDATE backup_uploads SET status='failed'")
	admin.want(409, "POST", path+"/replace", body)
	l.exec("UPDATE backup_uploads SET status='completed'")
	if l.count("SELECT COUNT(*) FROM dns_zones WHERE id=? AND node_id=? AND dnssec_enabled=1", zone, lost) != 1 {
		t.Error("a replacement that brings nothing back changed the zones")
	}

	target.took("", "")
	out = admin.want(202, "POST", path+"/replace", body)
	if len(out["queued"].([]any)) != 2 || len(out["skipped"].([]any)) != 2 {
		t.Errorf("replaced: %v", out)
	}
	if l.count("SELECT COUNT(*) FROM account_transfers t JOIN jobs j ON j.type='account.transfer' AND JSON_VALUE(j.payload,'$.transferId')=t.id WHERE t.account_id IN (?,?) AND t.upload_id IS NOT NULL AND t.to_ip='8.8.8.8' AND t.from_ip='8.8.4.4' AND t.move_dns=1", good, paused) != 2 {
		t.Error("the two accounts with a backup were not queued")
	}
	if l.count("SELECT COUNT(*) FROM account_transfers WHERE account_id=? AND JSON_VALUE(undo_state,'$.status')='suspended'", paused) != 1 {
		t.Error("that an account was suspended is not kept")
	}
	if l.count("SELECT COUNT(*) FROM accounts WHERE id IN (?,?) AND status='active' AND node_id=?", bare, sealed, lost) != 2 {
		t.Error("an account that cannot come back was touched")
	}
	if l.count("SELECT COUNT(*) FROM dns_zones WHERE node_id=?", lost) != 0 || l.count("SELECT COUNT(*) FROM dns_zones WHERE id=? AND node_id=? AND dnssec_enabled=0", zone, second) != 1 {
		t.Error("the zones are not on the new server, unsigned")
	}
	if l.count("SELECT COUNT(*) FROM jobs WHERE type='dns.apply' AND JSON_VALUE(payload,'$.zoneId')=?", zone) != 1 {
		t.Error("the zone is not published again")
	}
	// The first server for settings is the other one now, though the lost one joined before it.
	var endpoint string
	if err := l.s.Store.SettingEndpoint("ftp.settings", nil, &endpoint); err != nil || endpoint != target.endpoint {
		t.Errorf("settings go to %s (%v)", endpoint, err)
	}
	for _, n := range l.s.otherNodes() {
		if n.name == "zz-dead" {
			t.Error("the name servers still ask the lost server")
		}
	}
	// Given up on purpose: Home no longer names it or counts it, and its open event is closed. The
	// pickers and the commands for all servers leave it out, though it is still in the list.
	if l.count("SELECT COUNT(*) FROM monitor_events WHERE node_id=? AND resolved_at IS NULL", lost) != 0 {
		t.Error("the open events of the replaced server stay open")
	}
	home := admin.want(200, "GET", "/api/server/problems", nil)
	if strings.Contains(toText(home["items"]), "zz-dead") || home["servers"] != float64(l.count("SELECT COUNT(*) FROM nodes WHERE status<>'joining'")-1) {
		t.Errorf("Home after the replacement: %v", home)
	}
	if strings.Contains(toText(admin.want(200, "GET", "/api/nodes?ready=1", nil)), "zz-dead") || !strings.Contains(toText(admin.want(200, "GET", "/api/nodes", nil)), "zz-dead") {
		t.Error("the replaced server is offered for accounts, or gone from the Servers page")
	}
	dead.took("", "")
	target.took("", "")
	schedule := admin.want(200, "GET", "/api/backups/settings", nil)
	schedule["engine"] = "restic"
	admin.want(200, "PATCH", "/api/backups/settings", schedule)
	if dead.took("backup.engine", "") != 0 || target.took("backup.engine", "") != 1 {
		t.Error("restic: the replaced server was asked, or the server in use was not")
	}
	admin.want(202, "POST", path+"/replace", body) // again: nothing is queued twice
	if l.count("SELECT COUNT(*) FROM account_transfers") != 2 {
		t.Error("a second request moved an account twice")
	}

	// It answers again and is taken back: the zone of an account that is still on it goes back too.
	bareZone := l.exec("INSERT INTO dns_zones(account_id,node_id,domain,primary_ns,admin_email,serial) VALUES (?,?,'zzback.test','ns1.zz.test','a@zz.test',5)", bare, second)
	on := map[string]any{"enabled": true}
	admin.want(409, "PUT", path+"/new-accounts", on) // still silent
	// It answers again: online, but held back. No settings, PHP or webmail are sent, the pages for all
	// servers leave it out, and its own copy of a zone that another server answers now goes.
	dead.broken = false
	dead.took("", "")
	// Monitoring asks first: it leaves the server alone, or nodeOnline would not see it come back and
	// its zone files would stay.
	if err := metricssched.Collect(l.s.Store.DB); err != nil {
		t.Fatal(err)
	}
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND status='offline'", lost) != 1 || dead.took("metrics.snapshot", "") != 0 {
		t.Error("monitoring asked the replaced server, or marked it online")
	}
	l.s.nodeOnline(lost, dead.endpoint)
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND status='online'", lost) != 1 {
		t.Error("the server that answers again is not shown as online")
	}
	// Chosen by its number, it takes no command either.
	admin.want(409, "GET", "/api/server/services?node="+security.Itoa(lost), nil)
	if dead.took("system.services", "") != 0 {
		t.Error("a command reached the server that is held back")
	}
	// Nor through a page that looks a server up itself: every call passes the guard (store.HeldBack).
	// The root terminal, its switch, a shell and a new certificate are refused; a ping is not.
	admin.call("POST", "/api/server/terminal", map[string]any{"nodeId": lost, "command": "id"})
	admin.call("GET", "/api/server/root-terminal?nodeId="+security.Itoa(lost), nil)
	admin.call("POST", "/api/server/root-terminal", map[string]any{"nodeId": lost, "action": "disable"})
	admin.want(409, "POST", path+"/renew", nil)
	if _, _, err := l.s.Agent.Stream(dead.endpoint, "pty.root", map[string]any{}); err == nil || !strings.Contains(err.Error(), "held back") {
		t.Errorf("a root shell on the server that is held back: %v", err)
	}
	l.s.renewDue(lost)
	if n := dead.took("", "") - dead.took("node.ping", "") - dead.took("dns.remove", ""); n != 0 {
		t.Errorf("%d commands reached the server that is held back", n)
	}
	if _, err := l.s.Agent.Call(dead.endpoint, "node.ping", map[string]any{}); err != nil {
		t.Errorf("the held back server is not asked whether it answers: %v", err)
	}
	// The server that replaced it cannot go while the old one still names it.
	if status, out := admin.call("DELETE", "/api/nodes/"+security.Itoa(second), nil); status != 409 || !strings.Contains(toText(out), "zz-dead") {
		t.Errorf("the replacement was removed, or for another reason: %d %v", status, out)
	}
	list, err := l.s.joinedServers("role<>'dns'")
	if err != nil || len(list) == 0 {
		t.Fatalf("the servers for the pages: %v (%v)", list, err)
	}
	for _, server := range list {
		if server.name == "zz-dead" {
			t.Error("the pages for all servers ask the replaced one")
		}
	}
	l.exec("INSERT INTO node_settings(name,op,payload) VALUES ('zz-kept','ftp.settings','{\"passivePorts\":\"zzmark\"}')")
	time.Sleep(time.Second) // the replay nodeOnline would have started on the old code
	worker.ReplaySettings(l.s.Store, l.s.Agent, lost)
	if dead.took("ftp.settings", "zzmark") != 0 {
		t.Error("a replaced server that answers again was sent the kept settings")
	}
	l.s.withdrawMovedZones(lost, dead.endpoint)
	if dead.took("dns.remove", "zzback.test") < 1 {
		t.Error("the returned server keeps its copy of a zone another server answers")
	}
	admin.want(200, "PUT", path+"/new-accounts", on)
	sent := 0
	for tries := 0; tries < 50 && sent == 0; tries++ { // the replay runs beside the answer
		time.Sleep(100 * time.Millisecond)
		worker.ReplaySettings(l.s.Store, l.s.Agent, lost)
		sent = dead.took("ftp.settings", "zzmark")
	}
	if sent == 0 {
		t.Error("the server that was taken back did not get the kept settings")
	}
	l.exec("DELETE FROM node_settings WHERE name='zz-kept'")
	if l.count("SELECT COUNT(*) FROM dns_zones z JOIN nodes n ON n.id=z.node_id WHERE z.id=? AND n.id=? AND n.replaced_by IS NULL AND n.new_accounts=1", bareZone, lost) != 1 || target.took("dns.remove", "zzback.test") != 1 {
		t.Error("the server that came back did not get its zone back")
	}
	dead.broken = true
	l.exec("DELETE FROM dns_zones WHERE id=?", bareZone)
	l.exec("UPDATE nodes SET status='offline',replaced_by=?,new_accounts=0 WHERE id=?", second, lost)

	// Installing the machine again was started and given up: the server can still be replaced, is still
	// asked, and stays replaced until the new installation has its certificate.
	crt, key, err := selfSignedPair(t.TempDir(), "panel.test")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	oldCert := panelCertFor
	panelCertFor = func(string) (*tls.Certificate, error) { return &pair, nil }
	t.Cleanup(func() { panelCertFor = oldCert })
	admin.want(200, "POST", "/api/nodes/join-command", again)
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND status='offline' AND replaced_by=? AND join_token_hash<>''", lost, second) != 1 {
		t.Error("after a command to install the machine again")
	}
	admin.want(200, "GET", path+"/replace", nil)

	// Removed only without accounts, with the password, and not while an account comes back.
	admin.want(409, "DELETE", path+"?lost=1", mine)
	l.exec("UPDATE accounts SET node_id=?,status='active'", second)
	l.exec("UPDATE sites SET node_id=?", second)
	if out := admin.want(409, "DELETE", path+"?lost=1", mine); !strings.Contains(toText(out), "being moved") {
		t.Errorf("removed while accounts are being restored: %v", out)
	}
	l.exec("UPDATE account_transfers SET status='moved',finished_at=UTC_TIMESTAMP(3)")
	admin.want(409, "DELETE", path, nil)
	l.exec("INSERT INTO backups(account_id,type,status,path,node_id) VALUES (?,'account','completed','/only-there',?)", bare, lost)
	uploads := l.count("SELECT COUNT(*) FROM backup_uploads")
	admin.want(400, "DELETE", path+"?lost=1", map[string]any{"password": "wrong"})
	if l.count("SELECT COUNT(*) FROM backups WHERE node_id=?", lost) != 4 || l.count("SELECT COUNT(*) FROM account_transfers WHERE status='forgotten'") != 0 {
		t.Error("a refused removal changed something")
	}
	admin.want(200, "DELETE", path+"?lost=1", mine)
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=?", lost)+l.count("SELECT COUNT(*) FROM backups WHERE path='/only-there'") != 0 {
		t.Error("the lost server or the backups on its disk are still listed")
	}
	if l.count("SELECT COUNT(*) FROM backup_uploads WHERE key_id=0") != 1 {
		t.Error("an archive whose key is lost can get the key of another server")
	}
	if uploads != 3 || l.count("SELECT COUNT(*) FROM backup_uploads u JOIN backups b ON b.id=u.backup_id WHERE b.node_id=?", second) != uploads {
		t.Error("the uploaded backups went with the server")
	}

	// The same machine, installed again: only with the password, and only while it is silent.
	l.exec("UPDATE nodes SET status='offline' WHERE id=?", second)
	target.broken = true
	again["id"] = second
	admin.want(409, "POST", "/api/nodes/join-command", map[string]any{"id": second})
	admin.want(400, "POST", "/api/nodes/join-command", map[string]any{"id": second, "password": "wrong"})
	if out := admin.want(200, "POST", "/api/nodes/join-command", again); !strings.Contains(toText(out), "join.sh") {
		t.Errorf("the command for a machine installed again: %v", out)
	}
	if l.count("SELECT COUNT(*) FROM accounts WHERE node_id=?", second) != 4 {
		t.Error("the accounts did not stay with the server")
	}
}
