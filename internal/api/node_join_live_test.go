package api

// A server joins by one command (node_join.go), against a real MariaDB and a stand-in for the
// panel's agent. See access_live_test.go for what it needs.

import (
	"archive/tar"
	"compress/gzip"
	"crypto/tls"
	"io"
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
