package api

// A server joins the panel with one pasted command (docs/REMOTE_NODES.md).
//
// The administrator presses "Add server" and gets a command that holds the panel's address,
// the pin of the panel's certificate and a token that lives an hour. On the new server the
// command fetches join.sh from the panel, which installs the node, makes the server's key
// there and sends a certificate request. The panel has its own agent sign it, stores what
// otonod needs to reach the node, and from then on talks to the node over mutual TLS.
//
// The routes under /join/ are outside /api/ and take no panel session: the token is their
// guard (joiningNode). It is random, stored as its SHA-256 only, and lets its holder do three
// things: fetch the node's programs, hand in one certificate request and report progress.

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"otonopanel/v3/deploy"
	"otonopanel/v3/internal/security"
)

// panelCertFor returns the certificate the panel presents for a server name ("" for a client
// that came by address); PanelTLS sets it.
var panelCertFor func(serverName string) (*tls.Certificate, error)

// joinBins is where the node's programs are read from; a var for tests.
var joinBins = "/usr/local/bin"

// joinPanelHostRE is the Host header as it may go into a command a root user pastes: a host
// name or an address with an optional port, and nothing a shell reads as more than a word.
var joinPanelHostRE = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:]{2,39}\])(:[0-9]{1,5})?$`)

var joinNodeHostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// certPin is a certificate's public key in the form curl's --pinnedpubkey takes.
func certPin(pair *tls.Certificate) (string, error) {
	leaf := pair.Leaf
	if leaf == nil {
		if len(pair.Certificate) == 0 {
			return "", errors.New("no certificate")
		}
		var err error
		if leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return "", err
		}
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return "sha256//" + base64.StdEncoding.EncodeToString(sum[:]), nil
}

// nodeJoinCommand: POST /api/nodes/join-command {id}. Makes the command for a new server (no
// id) or a new one for a server that has no accounts yet (a join that stopped half way, a
// server that was installed again).
func (s *Server) nodeJoinCommand(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	// Whoever adds a server gets a root agent the panel trusts: more than a token's scope.
	if sessionFrom(r) == nil {
		writeError(w, 403, "session_required", "Sign in to the panel to add a server; an API token cannot do this")
		return
	}
	var body struct {
		ID int64 `json:"id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body)
	host := r.Host
	if !joinPanelHostRE.MatchString(host) {
		writeError(w, 400, "validation_failed", "Open the panel by its host name or address, then try again")
		return
	}
	name := strings.Trim(host, "[]")
	if h, _, err := net.SplitHostPort(host); err == nil {
		name = h
	}
	if ip := net.ParseIP(name); ip != nil {
		name = "" // a client that comes by address sends no server name
		if ip.IsLoopback() {
			writeError(w, 400, "validation_failed", "You opened the panel as 127.0.0.1: the new server could not reach it under that address. Open the panel by its host name or public address, then try again")
			return
		}
	} else if name == "localhost" {
		writeError(w, 400, "validation_failed", "You opened the panel as localhost: the new server could not reach it under that name. Open the panel by its host name or public address, then try again")
		return
	}
	if panelCertFor == nil {
		writeError(w, 409, "no_tls", "The panel does not answer over HTTPS itself, so a new server cannot check that it talks to this panel")
		return
	}
	pair, err := panelCertFor(name)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	pin, err := certPin(pair)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	token := hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(sum[:])
	var nodeName string
	if body.ID == 0 {
		var count int
		_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM nodes").Scan(&count)
		for try := 1; ; try++ {
			nodeName = fmt.Sprintf("node-%d", count+try)
			res, err := s.Store.DB.Exec(`INSERT INTO nodes(name,hostname,role,endpoint,fingerprint,hmac_key,status,is_local,join_token_hash,join_expires_at,join_step)
				VALUES (?,'','edge',?,'','','joining',0,?,DATE_ADD(UTC_TIMESTAMP(3), INTERVAL 1 HOUR),'Waiting for the command to run on the new server')`, nodeName, "joining://"+nodeName, hash)
			if err == nil {
				body.ID, _ = res.LastInsertId()
				break
			}
			if !isUnique(err) || try > 50 {
				writeError(w, 500, "internal_error", err.Error())
				return
			}
		}
	} else {
		// Not for a server that holds accounts: a new certificate request would hand their
		// server to whoever runs the command.
		res, err := s.Store.DB.Exec(`UPDATE nodes SET join_token_hash=?, join_expires_at=DATE_ADD(UTC_TIMESTAMP(3), INTERVAL 1 HOUR), joined_at=NULL, status='joining',
			join_step='Waiting for the command to run on the new server'
			WHERE id=? AND is_local=0 AND NOT EXISTS (SELECT 1 FROM accounts a WHERE a.node_id=nodes.id)`, hash, body.ID)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if n, _ := res.RowsAffected(); n == 0 {
			writeError(w, 409, "conflict", "This server holds accounts or is the panel's own: it cannot join again")
			return
		}
		_ = s.Store.DB.QueryRow("SELECT name FROM nodes WHERE id=?", body.ID).Scan(&nodeName)
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "node.join.command", "node", fmt.Sprint(body.ID), map[string]any{"name": nodeName, "ip": clientIP(r)})
	// -k with a pin: the panel's certificate is often self-signed, so the name check could not
	// pass. The pin is the stronger check: curl ends the connection unless the server holds
	// exactly the key this panel has.
	command := fmt.Sprintf("curl -fsSk --pinnedpubkey '%s' 'https://%s/join/join.sh' | bash -s -- 'https://%s' '%s' '%s'", pin, host, host, pin, token)
	writeJSON(w, 200, map[string]any{"id": body.ID, "name": nodeName, "command": command, "expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
}

// joining is the server a join token belongs to.
type joining struct {
	id     int64
	name   string
	joined bool
}

// joiningNode is the guard of the /join/ routes: the token in the Authorization header must
// be one that is still valid. The token is 256 random bits and only its hash is looked up, so
// the time a lookup takes tells nothing useful about it.
func (s *Server) joiningNode(w http.ResponseWriter, r *http.Request) (joining, bool) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	var node joining
	// On the administrators' port only: it can be closed to the world (OTONO_ADMIN_ALLOW),
	// the customers' port cannot.
	if s.onUserPort(r) {
		http.NotFound(w, r)
		return node, false
	}
	if raw, err := hex.DecodeString(token); err == nil && len(raw) == 32 {
		sum := sha256.Sum256([]byte(token))
		err = s.Store.DB.QueryRow("SELECT id,name,joined_at IS NOT NULL FROM nodes WHERE join_token_hash=? AND join_expires_at>UTC_TIMESTAMP(3) AND is_local=0",
			hex.EncodeToString(sum[:])).Scan(&node.id, &node.name, &node.joined)
		if err == nil {
			return node, true
		}
	}
	writeError(w, 401, "join_expired", "This command is no longer valid: press Add server in the panel again and use the new command")
	return node, false
}

// joinScriptFile: GET /join/join.sh. The script holds no secret; the command passes it the token.
func (s *Server) joinScriptFile(w http.ResponseWriter, r *http.Request) {
	if s.onUserPort(r) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(deploy.NodeJoin)
}

// joinBundle: GET /join/bundle. The installer and the node's programs as a tar.gz, from this
// panel, so that a node runs the same version as its panel.
func (s *Server) joinBundle(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.joiningNode(w, r); !ok {
		return
	}
	agent, err := os.ReadFile(filepath.Join(joinBins, "otono-agent"))
	if err != nil {
		writeError(w, 500, "internal_error", "The panel cannot read its own agent program: "+err.Error())
		return
	}
	files := map[string][]byte{"bin/otono-agent": agent}
	// Optional, as in a release.
	if filter, err := os.ReadFile(filepath.Join(joinBins, "otono-mailfilter")); err == nil {
		files["bin/otono-mailfilter"] = filter
	}
	entries, _ := deploy.NodeFiles.ReadDir(".")
	for _, entry := range entries {
		files["deploy/"+entry.Name()], _ = deploy.NodeFiles.ReadFile(entry.Name())
	}
	w.Header().Set("Content-Type", "application/gzip")
	zip := gzip.NewWriter(w)
	out := tar.NewWriter(zip)
	for name, data := range files {
		if out.WriteHeader(&tar.Header{Name: name, Mode: 0755, Size: int64(len(data)), ModTime: time.Now()}) != nil {
			break
		}
		if _, err := out.Write(data); err != nil {
			break
		}
	}
	// A stream that broke half way has no end marker: tar on the other side refuses it.
	_ = out.Close()
	_ = zip.Close()
}

// joinProgress: POST /join/progress {step}. What the joining server is doing, for the Servers page.
func (s *Server) joinProgress(w http.ResponseWriter, r *http.Request) {
	node, ok := s.joiningNode(w, r)
	if !ok {
		return
	}
	var body struct {
		Step string `json:"step"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body)
	step := strings.Map(func(c rune) rune {
		if c < 32 || c == 127 {
			return ' '
		}
		return c
	}, body.Step)
	if step = strings.TrimSpace(step); len(step) > 200 {
		step = step[:200]
	}
	_, _ = s.Store.DB.Exec("UPDATE nodes SET join_step=? WHERE id=?", strings.ToValidUTF8(step, ""), node.id)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// joinCSR: POST /join/csr {csr, hostname}. Signs the server's certificate request, once. The
// certificate is for the address the request came from and the host name the server gives:
// that address is where otonod will reach the node.
func (s *Server) joinCSR(w http.ResponseWriter, r *http.Request) {
	node, ok := s.joiningNode(w, r)
	if !ok {
		return
	}
	var body struct {
		CSR, Hostname string
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body) != nil || body.CSR == "" {
		writeError(w, 400, "validation_failed", "A certificate request is needed")
		return
	}
	ip := net.ParseIP(clientIP(r))
	if ip == nil {
		writeError(w, 400, "validation_failed", "The panel cannot tell this server's address")
		return
	}
	address := ip.String()
	hostname := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(body.Hostname), "."))
	dns := []any{}
	if len(hostname) <= 253 && joinNodeHostRE.MatchString(hostname) && net.ParseIP(hostname) == nil && hostname != "localhost" {
		dns = append(dns, hostname)
	} else {
		hostname = address
	}
	// One request per command: a second one would replace the key the panel trusts.
	res, err := s.Store.DB.Exec("UPDATE nodes SET joined_at=UTC_TIMESTAMP(3) WHERE id=? AND joined_at IS NULL", node.id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, 409, "conflict", "This command gave a certificate to a server already. For this server: press New command on its card in the panel. For another server: press Add server")
		return
	}
	fail := func(status int, code, message string) {
		_, _ = s.Store.DB.Exec("UPDATE nodes SET joined_at=NULL WHERE id=?", node.id)
		writeError(w, status, code, message)
	}
	// One row per machine: otonod finds a node's key by its endpoint. A machine that was
	// installed again takes the place of its old row; one that holds accounts is not replaced.
	nodeEndpoint := "tls://" + net.JoinHostPort(address, "7443")
	var oldID int64
	var oldName string
	var oldAccounts int
	err = s.Store.DB.QueryRow("SELECT n.id,n.name,(SELECT COUNT(*) FROM accounts a WHERE a.node_id=n.id) FROM nodes n WHERE n.endpoint=? AND n.id<>?", nodeEndpoint, node.id).Scan(&oldID, &oldName, &oldAccounts)
	if err == nil {
		if oldAccounts > 0 {
			fail(409, "conflict", fmt.Sprintf("This machine (%s) is the server %s in the panel already, and it holds %d accounts. Nothing was changed", address, oldName, oldAccounts))
			return
		}
		if _, err := s.Store.DB.Exec("DELETE FROM nodes WHERE id=?", oldID); err != nil {
			fail(409, "conflict", fmt.Sprintf("This machine (%s) is the server %s in the panel already: remove that server on the Servers page first", address, oldName))
			return
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		fail(500, "internal_error", err.Error())
		return
	}
	endpoint, err := s.localEndpoint()
	if err != nil {
		fail(500, "internal_error", err.Error())
		return
	}
	signed, err := s.Agent.Call(endpoint, "node.sign", map[string]any{"name": node.name, "csr": body.CSR, "dns": dns, "ips": []any{address}})
	if err != nil {
		fail(400, "csr_refused", "The certificate request was not accepted: "+err.Error())
		return
	}
	ca, _ := signed["caCert"].(string)
	serverCert, _ := signed["serverCert"].(string)
	clientCert, _ := signed["clientCert"].(string)
	clientKey, _ := signed["clientKey"].(string)
	fingerprint, _ := signed["fingerprint"].(string)
	expires, err := time.Parse(time.RFC3339, fmt.Sprint(signed["expiresAt"]))
	if ca == "" || serverCert == "" || clientCert == "" || clientKey == "" || err != nil {
		fail(500, "internal_error", "The panel's agent returned an incomplete certificate")
		return
	}
	_, err = s.Store.DB.Exec(`UPDATE nodes SET agent_ca=?,agent_client_cert=?,agent_client_key=?,cert_fingerprint=?,cert_expires_at=?,
		endpoint=?,hostname=?,address=?,status='unknown',join_step='Certificate issued; waiting for the server to answer' WHERE id=?`,
		ca, clientCert, security.SealNodeKey(clientKey), fingerprint, expires.UTC(), nodeEndpoint, hostname, address, node.id)
	if err != nil {
		fail(500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(0, "node:"+node.name, "node.join", "node", fmt.Sprint(node.id), map[string]any{"name": node.name, "hostname": hostname, "ip": address, "fingerprint": fingerprint})
	// The addresses the node lets in on its agent port: the one this request arrived on and
	// the panel server's main address.
	from := []string{}
	if local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if h, _, err := net.SplitHostPort(local.String()); err == nil {
			from = append(from, h)
		}
	}
	if main := net.ParseIP(s.serverIP()); main != nil && !main.IsLoopback() && (len(from) == 0 || from[0] != main.String()) {
		from = append(from, main.String())
	}
	writeJSON(w, 200, map[string]any{"name": node.name, "caCert": ca, "serverCert": serverCert, "panelAddresses": from})
}

// joinStatus: GET /join/status. Tells the joining server whether the panel reaches it; the
// first good answer of its agent makes the node online.
func (s *Server) joinStatus(w http.ResponseWriter, r *http.Request) {
	node, ok := s.joiningNode(w, r)
	if !ok {
		return
	}
	var status, endpoint string
	if err := s.Store.DB.QueryRow("SELECT status,endpoint FROM nodes WHERE id=?", node.id).Scan(&status, &endpoint); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	problem := ""
	if node.joined && status != "online" {
		if _, err := s.Agent.Call(endpoint, "node.ping", map[string]any{}); err != nil {
			problem = err.Error()
		} else {
			status = "online"
			_, _ = s.Store.DB.Exec("UPDATE nodes SET status='online', last_seen_at=UTC_TIMESTAMP(3), join_step='' WHERE id=?", node.id)
		}
	}
	// certificate: this command's request was signed, so a second run of it on that server
	// goes on with what it has. os: the panel's AlmaLinux version, for the server's check.
	writeJSON(w, 200, map[string]any{"status": status, "problem": problem, "certificate": node.joined, "os": osMajor()})
}

// osMajor is the major version of this server's system ("10"), or "" when it cannot be read.
func osMajor() string {
	raw, _ := os.ReadFile("/etc/os-release")
	for _, line := range strings.Split(string(raw), "\n") {
		if value, ok := strings.CutPrefix(line, "VERSION_ID="); ok {
			major, _, _ := strings.Cut(strings.Trim(value, `"'`), ".")
			if _, err := strconv.Atoi(major); err == nil {
				return major
			}
		}
	}
	return ""
}

// WatchNodes asks every other server's agent each minute whether it answers and keeps
// nodes.status and last_seen_at current, so the Servers page shows what is true now and not
// what the last press of Test found.
func (s *Server) WatchNodes(ctx context.Context) {
	misses := map[int64]int{}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.checkNodes(misses)
		}
	}
}

// nodeMisses is how many checks in a row a server must stay silent before it is shown as
// offline: one lost answer (a restart of its agent, a short network break) is not an outage.
const nodeMisses = 3

func (s *Server) checkNodes(misses map[int64]int) {
	// A command nobody ran: the placeholder row goes a day after its hour ended. A server
	// that got its certificate has a host name and stays.
	_, _ = s.Store.DB.Exec("DELETE FROM nodes WHERE status='joining' AND hostname='' AND is_local=0 AND join_expires_at < DATE_SUB(UTC_TIMESTAMP(3), INTERVAL 1 DAY)")
	rows, err := s.Store.DB.Query("SELECT id,endpoint FROM nodes WHERE is_local=0 AND status<>'joining'")
	if err != nil {
		return
	}
	endpoints := map[int64]string{}
	for rows.Next() {
		var id int64
		var endpoint string
		if rows.Scan(&id, &endpoint) == nil {
			endpoints[id] = endpoint
		}
	}
	rows.Close()
	for id, endpoint := range endpoints {
		if _, err := s.Agent.Call(endpoint, "node.ping", map[string]any{}); err == nil {
			delete(misses, id)
			_, _ = s.Store.DB.Exec("UPDATE nodes SET status='online', last_seen_at=UTC_TIMESTAMP(3) WHERE id=? AND status<>'joining'", id)
			continue
		}
		if misses[id]++; misses[id] >= nodeMisses {
			_, _ = s.Store.DB.Exec("UPDATE nodes SET status='offline' WHERE id=? AND status<>'joining'", id)
		}
	}
}
