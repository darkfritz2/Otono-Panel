package api

// A server joins by one command (node_join.go), against a real MariaDB and a stand-in for the
// panel's agent. See access_live_test.go for what it needs.

import (
	"archive/tar"
	"compress/gzip"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"otonopanel/v3/internal/security"
)

func TestLiveNodeJoin(t *testing.T) {
	l := newLive(t)
	agent := l.agent()
	l.exec("DELETE FROM nodes WHERE is_local=0")
	t.Cleanup(func() { l.exec("DELETE FROM nodes WHERE is_local=0") })
	crt, key, err := selfSignedPair(t.TempDir(), "panel.test")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	oldLookup := lookupHost
	lookupHost = func(host string) ([]string, error) {
		if host == "node2.example" {
			return []string{"198.51.100.7"}, nil
		}
		return []string{"203.0.113.99"}, nil
	}
	t.Cleanup(func() { lookupHost = oldLookup })
	oldCert, oldBins := panelCertFor, joinBins
	panelCertFor = func(string) (*tls.Certificate, error) { return &pair, nil }
	joinBins = t.TempDir()
	t.Cleanup(func() { panelCertFor, joinBins = oldCert, oldBins })
	if err := os.WriteFile(filepath.Join(joinBins, "otono-agent"), []byte("the agent"), 0755); err != nil {
		t.Fatal(err)
	}

	admin := l.browser()
	admin.userPort = false
	if admin.login("admin", testPassword) != 200 {
		t.Fatal("administrator sign-in")
	}
	out := admin.want(200, "POST", "/api/nodes/join-command", map[string]any{})
	command, _ := out["command"].(string)
	id := int64(out["id"].(float64))
	parts := regexp.MustCompile(`^curl -fsSk --pinnedpubkey '(sha256//[A-Za-z0-9+/=]{44})' 'https://panel\.test:2087/join/join\.sh' \| bash -s -- 'https://panel\.test:2087' '(sha256//[A-Za-z0-9+/=]{44})' '([0-9a-f]{64})'$`).FindStringSubmatch(command)
	if parts == nil || parts[1] != parts[2] {
		t.Fatalf("the command: %s", command)
	}
	token := parts[3]
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND status='joining' AND join_token_hash<>'' AND join_token_hash<>?", id, token) != 1 {
		t.Error("the node row is not waiting, or holds the token itself")
	}
	if got := l.count("SELECT COUNT(*) FROM nodes WHERE id IN (SELECT id FROM nodes) AND status<>'joining'"); got != 1 {
		t.Errorf("nodes that are not joining: %d", got)
	}
	// It cannot hold accounts yet.
	items, _ := admin.want(200, "GET", "/api/nodes?ready=1", nil)["items"].([]any)
	if len(items) != 1 {
		t.Errorf("servers offered for a new account: %d", len(items))
	}

	server := l.bearer(token)
	server.userPort, server.ip = false, "198.51.100.7"
	stranger := l.bearer(strings.Repeat("0", 64))
	stranger.userPort = false
	for _, path := range []string{"/join/bundle", "/join/status"} {
		stranger.want(401, "GET", path, nil)
		l.browser().want(404, "GET", path, nil) // the customers' port has no such route
	}
	stranger.want(401, "POST", "/join/csr", map[string]any{"csr": "x"})
	onUserPort := l.bearer(token)
	onUserPort.want(404, "GET", "/join/status", nil)
	if w := onUserPort.send("GET", "/join/join.sh", nil); w.Code != 404 {
		t.Errorf("join.sh on the customers' port: %d", w.Code)
	}
	if w := server.send("GET", "/join/join.sh", nil); w.Code != 200 || !strings.HasPrefix(w.Body.String(), "#!/usr/bin/env bash") {
		t.Errorf("join.sh: %d", w.Code)
	}

	// The bundle: the installer in its node mode and the agent of this panel.
	w := server.send("GET", "/join/bundle", nil)
	zip, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for files := tar.NewReader(zip); ; {
		header, err := files.Next()
		if err != nil {
			break
		}
		data, _ := io.ReadAll(files)
		found[header.Name] = string(data)
	}
	if found["bin/otono-agent"] != "the agent" || !strings.Contains(found["deploy/install.sh"], "OTONO_NODE") || found["deploy/otono-agent.service"] == "" || found["deploy/otono-tmpfiles.conf"] == "" {
		t.Errorf("the bundle holds %d files", len(found))
	}

	server.want(200, "POST", "/join/progress", map[string]any{"step": "Installing\n<b>"})
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND join_step='Installing <b>'", id) != 1 {
		t.Error("the step was not stored as one line")
	}
	if out := server.want(200, "GET", "/join/status", nil); out["status"] != "joining" {
		t.Errorf("status before the certificate: %v", out)
	}

	// The panel's agent refuses the request: nothing is used up.
	agent.broken = true
	server.want(400, "POST", "/join/csr", map[string]any{"csr": "request", "hostname": "node2.example"})
	agent.broken = false
	agent.results = map[string]map[string]any{"node.sign": {"caCert": "CA", "serverCert": "SERVER", "clientCert": "CLIENT", "clientKey": "KEY", "fingerprint": "sha256:ab", "expiresAt": "2030-01-02T03:04:05Z"}}
	agent.took("", "")
	out = server.want(200, "POST", "/join/csr", map[string]any{"csr": "request", "hostname": "Node2.Example."})
	if out["caCert"] != "CA" || out["serverCert"] != "SERVER" || out["clientKey"] != nil {
		t.Errorf("the answer to the server: %v", out)
	}
	// The certificate is for the address the request came from, whatever the server says.
	if agent.took("node.sign", `"ips":["198.51.100.7"]`) != 1 {
		t.Error("node.sign did not get the address of the connection")
	}
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND endpoint='tls://198.51.100.7:7443' AND address='198.51.100.7' AND hostname='node2.example' AND agent_client_key='KEY' AND status='unknown'", id) != 1 {
		t.Error("the node row after the certificate")
	}
	if l.count("SELECT COUNT(*) FROM audit_logs WHERE action='node.join' AND target_id=?", id) != 1 {
		t.Error("no audit entry for the join")
	}
	// Once only.
	server.want(409, "POST", "/join/csr", map[string]any{"csr": "request"})
	// The panel cannot reach 198.51.100.7: the server is told why, and stays as it is.
	if out := server.want(200, "GET", "/join/status", nil); out["status"] == "online" || out["problem"] == "" {
		t.Errorf("status of a server that does not answer: %v", out)
	}

	// Where the panel connects to is not changed by a token, nor for a server that has joined.
	path := "/api/nodes/" + security.Itoa(id)
	var name, endpoint string
	if err := l.s.Store.DB.QueryRow("SELECT name,endpoint FROM nodes WHERE id=?", id).Scan(&name, &endpoint); err != nil {
		t.Fatal(err)
	}
	moved := map[string]any{"name": name, "hostname": "node2.example", "role": "edge", "endpoint": "tls://203.0.113.66:7443"}
	made, _ := admin.want(201, "POST", "/api/tokens", map[string]any{"name": "zz", "scopes": []string{"admin"}})["token"].(string)
	script := l.bearer(made)
	script.userPort = false
	script.want(403, "PATCH", path, moved)
	script.want(403, "POST", path+"/renew", nil)
	script.want(403, "POST", path+"/hosting", nil)
	script.want(403, "POST", "/api/nodes", map[string]any{"name": "zz-x", "endpoint": "tls://203.0.113.66:7443"})
	admin.want(409, "PATCH", path, moved)
	local := security.Itoa(int64(l.count("SELECT id FROM nodes WHERE is_local=1")))
	admin.want(409, "PATCH", "/api/nodes/"+local, map[string]any{"name": "local", "endpoint": "tls://203.0.113.66:7443"})
	admin.want(400, "POST", "/api/nodes", map[string]any{"name": "zz-x", "endpoint": "https://203.0.113.66:7443/x"})
	admin.want(409, "POST", "/api/nodes", map[string]any{"name": "zz-x", "endpoint": endpoint})
	script.want(200, "PATCH", path, map[string]any{"name": name, "hostname": "node2.example", "role": "edge"})
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND endpoint=?", id, endpoint) != 1 {
		t.Error("the endpoint changed")
	}

	// A new name: the keys stay filed under the first one, which no other server gets.
	admin.want(200, "PATCH", path, map[string]any{"name": "Data 2"})
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND name='Data 2' AND key_name=? AND hostname='node2.example' AND endpoint=?", id, name, endpoint) != 1 {
		t.Error("after a rename: another host name, endpoint or name of the keys")
	}
	admin.want(409, "PATCH", "/api/nodes/"+local, map[string]any{"name": "data 2"})
	admin.want(409, "PATCH", "/api/nodes/"+local, map[string]any{"name": name})
	admin.want(409, "POST", "/api/nodes", map[string]any{"name": name, "endpoint": "tls://203.0.113.67:7443"})
	for _, bad := range []string{"a\nb", "<b>", "x'", strings.Repeat("x", 41)} {
		admin.want(400, "PATCH", path, map[string]any{"name": bad})
	}
	admin.want(200, "PATCH", path, map[string]any{"name": name})

	// Behind NAT visitors use another address. The panel goes on connecting to the one it joined from.
	for _, bad := range []string{"10.0.0.7", "100.64.0.1", "127.0.0.1", "node2.example", "8.8.4.4:80", "8.8.4.4'"} {
		admin.want(400, "PATCH", path, map[string]any{"address": bad})
	}
	script.want(403, "PATCH", path, map[string]any{"address": "8.8.4.4"})
	admin.want(409, "PATCH", "/api/nodes/"+local, map[string]any{"address": "8.8.4.4"})
	l.exec("UPDATE nodes SET hostname=address WHERE id=?", id)
	admin.want(200, "PATCH", path, map[string]any{"address": "8.8.4.4"})
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND address='8.8.4.4' AND hostname='8.8.4.4' AND endpoint=? AND name=?", id, endpoint, name) != 1 {
		t.Error("the public address was not kept, or something else changed")
	}
	if l.count("SELECT COUNT(*) FROM audit_logs WHERE action='node.update' AND target_id=? AND metadata LIKE '%8.8.4.4%'", id) == 0 {
		t.Error("no audit entry with the new address")
	}
	l.exec("INSERT INTO nodes(name,role,endpoint,address,status,is_local) VALUES ('zz-taken','edge','tls://198.51.100.99:7443','8.8.8.8','online',0)")
	admin.want(409, "PATCH", path, map[string]any{"address": "8.8.8.8"})
	admin.want(409, "PATCH", path, map[string]any{"address": "198.51.100.99"})
	l.exec("DELETE FROM nodes WHERE name='zz-taken'")

	// The Jobs page names the server.
	job := l.count("SELECT COALESCE(MAX(id),0)+1000 FROM jobs")
	l.exec("INSERT INTO jobs(id,type,status,payload) VALUES (?,'node.webmail','completed',JSON_OBJECT('nodeId',?))", job, id)
	if out := admin.want(200, "GET", "/api/jobs", nil); out["servers"].(float64) < 2 || out["items"].([]any)[0].(map[string]any)["server"] != name {
		t.Errorf("the newest job is not on %s: %v", name, out["items"].([]any)[0])
	}
	l.exec("DELETE FROM jobs WHERE id=?", job)

	// A server with accounts does not join again; an hour later the token is over.
	accountID, _ := l.account("zzjoin")
	l.exec("UPDATE accounts SET node_id=? WHERE id=?", id, accountID)
	admin.want(409, "POST", "/api/nodes/join-command", map[string]any{"id": id})
	admin.want(409, "DELETE", "/api/nodes/"+security.Itoa(id), nil)
	l.exec("UPDATE accounts SET node_id=(SELECT id FROM nodes WHERE is_local=1) WHERE id=?", accountID)
	l.exec("UPDATE sites SET node_id=(SELECT id FROM nodes WHERE is_local=1) WHERE account_id=?", accountID)
	again := admin.want(200, "POST", "/api/nodes/join-command", map[string]any{"id": id})
	if again["command"] == command {
		t.Error("the same token twice")
	}
	server.want(401, "GET", "/join/status", nil) // the old token
	l.exec("UPDATE nodes SET join_expires_at=DATE_SUB(UTC_TIMESTAMP(3), INTERVAL 1 MINUTE) WHERE id=?", id)
	newToken := regexp.MustCompile(`'([0-9a-f]{64})'$`).FindStringSubmatch(again["command"].(string))[1]
	late := l.bearer(newToken)
	late.userPort = false
	late.want(401, "GET", "/join/status", nil)

	// With accounts, at another address: not the same server, and the command is not used up.
	l.exec("UPDATE nodes SET join_expires_at=DATE_ADD(UTC_TIMESTAMP(3), INTERVAL 1 HOUR), address='198.51.100.7' WHERE id=?", id)
	l.exec("UPDATE accounts SET node_id=? WHERE id=?", id, accountID)
	late.ip = "198.51.100.8"
	if out := late.want(409, "POST", "/join/csr", map[string]any{"csr": "request"}); !strings.Contains(toText(out), "198.51.100.7") {
		t.Errorf("another machine for a server with accounts: %v", out)
	}
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND joined_at IS NULL", id) != 1 {
		t.Error("the refused machine used the command up")
	}
	l.exec("UPDATE accounts SET node_id=(SELECT id FROM nodes WHERE is_local=1) WHERE id=?", accountID)
	// Without accounts, from another internal address: behind the same router, so the public address stays.
	l.exec("UPDATE nodes SET address='8.8.4.4' WHERE id=?", id)
	late.ip = "10.0.0.9"
	late.want(200, "POST", "/join/csr", map[string]any{"csr": "request"})
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND address='8.8.4.4' AND endpoint='tls://10.0.0.9:7443'", id) != 1 {
		t.Error("the public address was lost with the new internal one")
	}
	l.exec("UPDATE nodes SET address='198.51.100.7',hostname='198.51.100.7',endpoint='tls://198.51.100.7:7443',joined_at=NULL WHERE id=?", id)

	// The same machine joins under a new command (it was installed again): it takes the
	// place of its old entry, so that one endpoint has one set of keys.
	l.exec("UPDATE nodes SET join_expires_at=NULL, join_token_hash='', status='offline' WHERE id=?", id)
	second := admin.want(200, "POST", "/api/nodes/join-command", map[string]any{})
	secondID := int64(second["id"].(float64))
	again2 := l.bearer(regexp.MustCompile(`'([0-9a-f]{64})'$`).FindStringSubmatch(second["command"].(string))[1])
	again2.userPort, again2.ip = false, "198.51.100.7"
	if out := again2.want(200, "GET", "/join/status", nil); out["certificate"] != false {
		t.Errorf("a new command says it has a certificate: %v", out)
	}
	// Not while the old entry holds accounts.
	l.exec("UPDATE accounts SET node_id=? WHERE id=?", id, accountID)
	if out := again2.want(409, "POST", "/join/csr", map[string]any{"csr": "request"}); !strings.Contains(toText(out), "holds 1 accounts") {
		t.Errorf("a machine whose entry holds accounts: %v", out)
	}
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND joined_at IS NULL AND endpoint LIKE 'joining://%'", secondID) != 1 {
		t.Error("the refused request used the command up")
	}
	l.exec("UPDATE accounts SET node_id=(SELECT id FROM nodes WHERE is_local=1) WHERE id=?", accountID)
	// Nor while backups are stored on it: nor may it be removed then.
	backupID := l.exec("INSERT INTO backups(account_id,type,status,node_id) VALUES (?,'account','completed',?)", accountID, id)
	again2.want(409, "POST", "/join/csr", map[string]any{"csr": "request"})
	if out := admin.want(409, "DELETE", "/api/nodes/"+security.Itoa(id), nil); !strings.Contains(toText(out), "1 backups") {
		t.Errorf("removing a server with backups: %v", out)
	}
	l.exec("DELETE FROM backups WHERE id=?", backupID)
	// A request the panel's agent refuses leaves the old entry in place.
	agent.broken = true
	again2.want(400, "POST", "/join/csr", map[string]any{"csr": "request"})
	agent.broken = false
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=?", id) != 1 {
		t.Error("a refused request removed the machine's old entry")
	}
	agent.took("", "")
	// The public address that was set for this machine stays (NAT).
	l.exec("UPDATE nodes SET address='8.8.4.4' WHERE id=?", id)
	// A host name that does not point at the server is not taken over.
	again2.want(200, "POST", "/join/csr", map[string]any{"csr": "request", "hostname": "panel.example"})
	if agent.took("node.forget", `"name":"node-`) != 1 {
		t.Error("the old entry's keys were not removed")
	}
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND hostname='8.8.4.4' AND address='8.8.4.4'", secondID) != 1 {
		t.Error("a host name that points elsewhere was stored, or the public address was lost")
	}
	l.exec("UPDATE nodes SET hostname='198.51.100.7',address='198.51.100.7' WHERE id=?", secondID)
	if l.count("SELECT COUNT(*) FROM nodes WHERE endpoint='tls://198.51.100.7:7443'") != 1 || l.count("SELECT COUNT(*) FROM nodes WHERE id=?", id) != 0 {
		t.Error("two entries for one machine")
	}
	if out := again2.want(200, "GET", "/join/status", nil); out["certificate"] != true || out["fingerprint"] != "sha256:ab" {
		t.Errorf("after the certificate: %v", out)
	}
	id = secondID

	// The watch: a server that answers is online, one that stays silent three times is
	// offline, a command nobody ran goes after a day, a fresh one stays.
	l.exec("UPDATE nodes SET endpoint=(SELECT endpoint FROM (SELECT endpoint FROM nodes WHERE is_local=1) x), status='unknown' WHERE id=?", id)
	stale := int64(admin.want(200, "POST", "/api/nodes/join-command", map[string]any{})["id"].(float64))
	fresh := int64(admin.want(200, "POST", "/api/nodes/join-command", map[string]any{})["id"].(float64))
	l.exec("UPDATE nodes SET join_expires_at=DATE_SUB(UTC_TIMESTAMP(3), INTERVAL 2 DAY) WHERE id=?", stale)
	misses := map[int64]int{}
	l.s.checkNodes(misses)
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND status='online' AND last_seen_at IS NOT NULL", id) != 1 {
		t.Error("a server that answers is not online")
	}
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=?", stale) != 0 || l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND status='joining'", fresh) != 1 {
		t.Error("old and new join commands after the watch")
	}
	agent.broken = true
	l.s.checkNodes(misses)
	l.s.checkNodes(misses)
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND status='online'", id) != 1 {
		t.Error("two missed answers made the server offline")
	}
	l.s.checkNodes(misses)
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND status='offline'", id) != 1 {
		t.Error("three missed answers did not")
	}
	agent.broken = false
	admin.want(200, "DELETE", "/api/nodes/"+security.Itoa(fresh), nil)

	// A new account on another server gets that server's address; an internal one is asked for.
	l.exec("UPDATE nodes SET status='online', address='198.51.100.7' WHERE id=?", id)
	form := map[string]any{"domain": "zzonnode.test", "email": "a@outside.example", "password": testPassword + "-Xy9", "packageId": l.count("SELECT MIN(id) FROM packages"), "nodeId": id}
	l.exec("UPDATE nodes SET status='offline' WHERE id=?", id)
	admin.want(503, "POST", "/api/accounts", form) // it would only end as "failed"
	l.exec("UPDATE nodes SET status='online' WHERE id=?", id)
	created := admin.want(201, "POST", "/api/accounts", form)
	if l.count("SELECT COUNT(*) FROM accounts WHERE id=? AND node_id=? AND ip_address='198.51.100.7'", int64(created["id"].(float64)), id) != 1 {
		t.Error("the account did not get its server's address")
	}
	l.exec("DELETE FROM jobs")
	l.exec("DELETE FROM accounts WHERE node_id=?", id)
	l.exec("UPDATE nodes SET address='10.0.0.7' WHERE id=?", id)
	form["domain"] = "zzonnode2.test"
	if out := admin.want(400, "POST", "/api/accounts", form); !strings.Contains(toText(out), "internal address") {
		t.Errorf("an account on a server known by an internal address: %v", out)
	}

	// Opened as localhost, the panel gives no command: the new server could not use it.
	r := httptest.NewRequest("POST", "/api/nodes/join-command", strings.NewReader("{}"))
	r.RemoteAddr, r.Host = "192.0.2.10:40000", "127.0.0.1:2087"
	for _, c := range admin.cookies {
		r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	r.Header.Set("X-CSRF-Token", admin.csrf)
	rec := httptest.NewRecorder()
	l.handler.ServeHTTP(rec, r)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "127.0.0.1") {
		t.Errorf("a command for a panel opened as 127.0.0.1: %d %s", rec.Code, rec.Body)
	}

	// An API token cannot add a server.
	apiToken := "otono_zz-join-token"
	l.exec("INSERT INTO api_tokens(user_id,name,token_hash,scopes) SELECT id,'zz',?,'*' FROM users WHERE username='admin'", security.HashToken(apiToken))
	bot := l.bearer(apiToken)
	bot.userPort = false
	if out := bot.want(403, "POST", "/api/nodes/join-command", map[string]any{}); !strings.Contains(toText(out), "session_required") {
		t.Errorf("an API token asked for a join command: %v", out)
	}
	admin.want(200, "DELETE", "/api/nodes/"+security.Itoa(id), nil)
}
