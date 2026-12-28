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
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/deploy"
	"otonopanel/v3/internal/metricssched"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/selfupdate"
	"otonopanel/v3/internal/store"
	"otonopanel/v3/internal/updatesched"
	"otonopanel/v3/internal/worker"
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

// parseReach reads where the panel reaches a server behind a router: an address, or address:port. The
// port is one the router forwards to the server's port 7443.
func parseReach(text string) (netip.AddrPort, error) {
	text = strings.TrimSpace(text)
	reach, err := netip.ParseAddrPort(text)
	if err != nil {
		ip, err2 := netip.ParseAddr(strings.Trim(text, "[]"))
		reach, err = netip.AddrPortFrom(ip, 7443), err2
	}
	ip := reach.Addr().Unmap()
	if err != nil || reach.Port() == 0 || ip.Zone() != "" || !ip.IsGlobalUnicast() {
		return reach, errors.New("Enter the address and port that lead to the new server, for example 203.0.113.5:7444")
	}
	return netip.AddrPortFrom(ip, reach.Port()), nil
}

// nodeJoinCommand: POST /api/nodes/join-command {id, role, address, reach}. Makes the command for a new
// server (no id) or a new one for a server that has no accounts yet (a join that stopped half way, a
// server that was installed again). role "dns" is a server that only answers DNS; address is the one
// the installer was told of, so that its entry takes the place of the planned one. reach is for a server
// behind a router (parseReach); with id, the one from before stays when none is given.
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
		ID            int64 `json:"id"`
		Role, Address string
		Reach         string
		// Password: the server is gone and the same machine was installed again, empty. Its accounts are
		// then restored from their uploaded backups (Backups, Restore from destination).
		Password string
	}
	// No body at all is a new server; a broken one must not be read as that.
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid request body")
		return
	}
	if body.Role != store.DNSRole {
		body.Role = "edge"
	}
	waiting := s.waitingAccounts()
	if body.Role == store.DNSRole {
		waiting = s.waitingDNS()
	}
	if body.Address != "" && !slices.Contains(waiting, body.Address) {
		writeError(w, 400, "validation_failed", "This address is not one of the servers that are still to be added")
		return
	}
	reach := ""
	if strings.TrimSpace(body.Reach) != "" {
		at, err := parseReach(body.Reach)
		if err != nil {
			writeError(w, 400, "validation_failed", err.Error())
			return
		}
		reach = at.String()
		var other string
		err = s.Store.DB.QueryRow("SELECT name FROM nodes WHERE (endpoint=? OR join_reach=?) AND id<>? LIMIT 1", "tls://"+reach, reach, body.ID).Scan(&other)
		if err == nil {
			writeError(w, 409, "conflict", reach+" leads to the server "+other+" already. For the same machine, press New command on its card; for another one, forward another port")
			return
		}
		if !errors.Is(err, sql.ErrNoRows) {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
	}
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
			var keys int // of a server that was renamed since
			if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM nodes WHERE key_name=?", nodeName).Scan(&keys); err == nil && keys > 0 {
				continue
			}
			res, err := s.Store.DB.Exec(`INSERT INTO nodes(name,hostname,role,address,new_accounts,endpoint,fingerprint,hmac_key,status,is_local,join_reach,join_token_hash,join_expires_at,join_step)
				VALUES (?,'',?,?,?,?,'','','joining',0,?,?,DATE_ADD(UTC_TIMESTAMP(3), INTERVAL 1 HOUR),'Waiting for the command to run on the new server')`, nodeName, body.Role, body.Address, body.Role != store.DNSRole, "joining://"+nodeName, reach, hash)
			if err == nil {
				body.ID, _ = res.LastInsertId()
				// Its entry takes the place of the planned one. A DNS server stays on its list: new zones name it.
				if body.Role != store.DNSRole {
					err = s.dropPlannedAccounts(body.Address)
				}
				if err != nil {
					log.Printf("planned server %s: %v", body.Address, err)
				}
				break
			}
			if !isUnique(err) || try > 50 {
				writeError(w, 500, "internal_error", err.Error())
				return
			}
		}
	} else {
		// Not for a server that holds accounts or backups: a new certificate request would hand their
		// server to whoever runs the command. The owner's password says that it is gone.
		if body.Password != "" {
			if _, ok := s.lostServer(w, body.ID); !ok || !s.confirmPassword(w, r, currentUser(r), body.Password) {
				return
			}
		}
		// It stays offline, not joining: it is still asked, so that the old installation can come back,
		// and it can still be replaced or removed.
		res, err := s.Store.DB.Exec(`UPDATE nodes SET join_token_hash=?, join_expires_at=DATE_ADD(UTC_TIMESTAMP(3), INTERVAL 1 HOUR), joined_at=NULL, status=IF(?,'offline','joining'), join_reach=IF(?='',join_reach,?),
			join_step='Waiting for the command to run on the new server'
			WHERE id=? AND is_local=0 AND (? OR NOT EXISTS (SELECT 1 FROM accounts a WHERE a.node_id=nodes.id)
			AND NOT EXISTS (SELECT 1 FROM backups b WHERE b.node_id=nodes.id))`, hash, body.Password != "", reach, reach, body.ID, body.Password != "")
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if n, _ := res.RowsAffected(); n == 0 {
			writeError(w, 409, "conflict", "This server holds accounts or backups, or is the panel's own: it cannot join again")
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
	key    string // the name its keys are filed under
	joined bool
	token  string // its hash: a newer command ends the older one also in the middle of a request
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
		node.token = hex.EncodeToString(sum[:])
		err = s.Store.DB.QueryRow("SELECT id,name,"+store.NodeKeyName+",joined_at IS NOT NULL FROM nodes WHERE join_token_hash=? AND join_expires_at>UTC_TIMESTAMP(3) AND is_local=0",
			node.token).Scan(&node.id, &node.name, &node.key, &node.joined)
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
	// join.sh waits ten minutes; the panel's usual limit for an answer is one.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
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
	_, _ = s.Store.DB.Exec("UPDATE nodes SET join_step=? WHERE id=? AND status<>'online'", strings.ToValidUTF8(step, ""), node.id)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// sharedAddress is what to do when two servers come from one address.
const sharedAddress = " If this is another machine behind the same router: forward a port of the router to port 7443 of this machine, press Add server and enter the router's address with that port under Behind a router"

// joinCSR: POST /join/csr {csr, hostname, address, certificate}. Signs the server's certificate request,
// once. The certificate is for the address the request came from and the host name the server gives:
// that address is where otonod will reach the node, unless the administrator gave another one
// (join_reach). address is the one the server has in its own network, certificate the fingerprint of the
// one on its disk from an earlier join.
func (s *Server) joinCSR(w http.ResponseWriter, r *http.Request) {
	node, ok := s.joiningNode(w, r)
	if !ok {
		return
	}
	var body struct {
		CSR, Hostname, Address, Certificate string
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
	nodeEndpoint := "tls://" + net.JoinHostPort(address, "7443")
	var reach string
	if err := s.Store.DB.QueryRow("SELECT join_reach FROM nodes WHERE id=?", node.id).Scan(&reach); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if reach != "" {
		at, err := parseReach(reach)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		address, nodeEndpoint = at.Addr().String(), "tls://"+at.String()
		ip = net.ParseIP(address)
	}
	// The address visitors use is another one behind NAT. What an administrator set for this machine stays
	// when it joins again, also from another internal address.
	public := address
	var known string
	shared := false
	if err := s.Store.DB.QueryRow("SELECT address FROM nodes WHERE endpoint=? OR (id=? AND ?) ORDER BY endpoint=? DESC LIMIT 1", nodeEndpoint, node.id, reach != "" || !publicIP(ip), nodeEndpoint).Scan(&known); err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if worker.PublicAddress(known) != "" {
		public = known
	} else {
		// The router's address is the public one of a single server. A further one behind it goes by its
		// own address until the administrator sets a public one on its card.
		// An entry without a host name never joined: a planned address is no server yet.
		var other string
		err := s.Store.DB.QueryRow("SELECT name FROM nodes WHERE address=? AND id<>? AND endpoint<>? AND hostname<>'' LIMIT 1", address, node.id, nodeEndpoint).Scan(&other)
		if errors.Is(err, sql.ErrNoRows) && address == s.serverIP() {
			other, err = "of the panel", nil
		}
		if err == nil {
			own := net.ParseIP(body.Address)
			if own == nil || !own.IsGlobalUnicast() || publicIP(own) {
				writeError(w, 409, "conflict", fmt.Sprintf("%s is the address of the server %s already, and this server has no internal address to go by", address, other))
				return
			}
			public, shared = own.String(), true
		} else if !errors.Is(err, sql.ErrNoRows) {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
	}
	hostname := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(body.Hostname), "."))
	dns := []any{}
	// The name is the server's own word: it is kept only when DNS says it is this address,
	// or links to the server (phpMyAdmin) could be sent to a host of somebody's choosing.
	if len(hostname) <= 253 && joinNodeHostRE.MatchString(hostname) && net.ParseIP(hostname) == nil && hostname != "localhost" && (!shared && resolvesTo(hostname, address) || resolvesTo(hostname, public)) {
		dns = append(dns, hostname)
	} else {
		hostname = public
	}
	// The accounts of a server that is installed again have its address in their DNS records. Another
	// machine is another server.
	var had, joinedAs string
	var holds int
	if err := s.Store.DB.QueryRow("SELECT address,endpoint,(SELECT COUNT(*) FROM accounts a WHERE a.node_id=nodes.id) FROM nodes WHERE id=? AND hostname<>''", node.id).Scan(&had, &joinedAs, &holds); err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if from := endpointIP(joinedAs); from != "" {
		had = from
	}
	if holds > 0 && had != "" && had != address {
		writeError(w, 409, "conflict", fmt.Sprintf("This command is for the server %s (%s), which holds %d accounts, and this machine is %s. Run it at the old address, or add this machine as a new server and press Replace on the old one", node.name, had, holds, address))
		return
	}
	// One request per command: a second one would replace the key the panel trusts.
	res, err := s.Store.DB.Exec("UPDATE nodes SET joined_at=UTC_TIMESTAMP(3) WHERE id=? AND joined_at IS NULL AND join_token_hash=?", node.id, node.token)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, 409, "conflict", "This command gave a certificate to a server already. For this server: press New command on its card in the panel. For another server: press Add server")
		return
	}
	fail := func(status int, code, message string) {
		_, _ = s.Store.DB.Exec("UPDATE nodes SET joined_at=NULL WHERE id=? AND join_token_hash=?", node.id, node.token)
		writeError(w, status, code, message)
	}
	// One row per machine: otonod finds a node's key by its endpoint. A machine that was
	// installed again takes the place of its old row; one that holds accounts is not replaced.
	var oldID int64
	var oldName, oldKey, oldPins string
	var oldAccounts, oldBackups int
	err = s.Store.DB.QueryRow(`SELECT id,name,`+store.NodeKeyName+`,COALESCE(cert_fingerprint,''),(SELECT COUNT(*) FROM accounts a WHERE a.node_id=nodes.id),(SELECT COUNT(*) FROM backups b WHERE b.node_id=nodes.id)
		FROM nodes WHERE endpoint=? AND id<>?`, nodeEndpoint, node.id).Scan(&oldID, &oldName, &oldKey, &oldPins, &oldAccounts, &oldBackups)
	if err == nil {
		// Its backups count too: their rows find their files through the server's entry.
		if oldAccounts+oldBackups > 0 {
			fail(409, "conflict", fmt.Sprintf("This machine (%s) is the server %s in the panel already, and it holds %d accounts and %d backups. Nothing was changed."+sharedAddress, address, oldName, oldAccounts, oldBackups))
			return
		}
		// Installed again, or another machine behind the same router? The old one still answers, and this
		// one does not have its certificate: another machine, whose entry must stay.
		if !certPinRE.MatchString(body.Certificate) || !slices.Contains(strings.Split(oldPins, ","), body.Certificate) {
			if _, err := s.Agent.Call(nodeEndpoint, "node.ping", map[string]any{}); err == nil {
				fail(409, "conflict", fmt.Sprintf("The server %s answers at %s already. Nothing was changed.%s", oldName, address, sharedAddress))
				return
			}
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
	signed, err := s.Agent.Call(endpoint, "node.sign", map[string]any{"name": node.key, "csr": body.CSR, "dns": dns, "ips": []any{address}})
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
	// The old entry goes only now, when the new certificate exists: a refused request must
	// leave it as it was.
	if oldID != 0 {
		// Nothing deleted: an account was placed on it meanwhile, and two entries must not
		// share one address.
		res, err := s.Store.DB.Exec("DELETE FROM nodes WHERE id=? AND NOT EXISTS (SELECT 1 FROM accounts a WHERE a.node_id=nodes.id)", oldID)
		if err == nil {
			if gone, _ := res.RowsAffected(); gone == 0 {
				err = errors.New("in use")
			}
		}
		if err != nil {
			fail(409, "conflict", fmt.Sprintf("This machine (%s) is the server %s in the panel already: remove that server on the Servers page first", address, oldName))
			return
		}
		s.forgetNode(oldKey)
	}
	var before string
	_ = s.Store.DB.QueryRow("SELECT address FROM nodes WHERE id=? AND role=?", node.id, store.DNSRole).Scan(&before)
	res, err = s.Store.DB.Exec(`UPDATE nodes SET agent_ca=?,agent_client_cert=?,agent_client_key=?,cert_fingerprint=?,cert_expires_at=?,
		endpoint=?,hostname=?,address=?,status='unknown',replaced_by=NULL,containers=0,join_step='Certificate issued; waiting for the server to answer' WHERE id=? AND join_token_hash=?`,
		ca, clientCert, security.SealNodeKey(clientKey), fingerprint, expires.UTC(), nodeEndpoint, hostname, public, node.id, node.token)
	if err != nil {
		fail(500, "internal_error", err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, 409, "conflict", "A newer command was made for this server meanwhile: use that one")
		return
	}
	// Installed again, so the accounts that came back elsewhere are not on it any more: nothing to close.
	if _, err := s.Store.DB.Exec("UPDATE account_transfers SET status='forgotten',undo_state=JSON_SET(COALESCE(undo_state,'{}'),'$.closed',TRUE) WHERE from_node=? AND upload_id IS NOT NULL AND status IN ('moved','forgotten')", node.id); err != nil {
		log.Printf("old copies on server %s: %v", node.name, err)
	}
	if err := s.replacePlannedDNS(before, public); err != nil {
		log.Printf("planned DNS server %s, now %s: %v", before, public, err)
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

// lookupHost is net.LookupHost; a var for tests.
var lookupHost = net.LookupHost

// resolvesTo reports whether a host name has the address among its DNS records.
func resolvesTo(host, address string) bool {
	found, _ := lookupHost(host)
	for _, a := range found {
		if ip := net.ParseIP(a); ip != nil && ip.String() == address {
			return true
		}
	}
	return false
}

// forgetNode removes the keys the panel's agent keeps for a server that left (its CA key
// could sign new certificates that machine would still trust). Best effort: logged only.
func (s *Server) forgetNode(name string) {
	endpoint, err := s.localEndpoint()
	if err == nil {
		_, err = s.Agent.Call(endpoint, "node.forget", map[string]any{"name": name})
	}
	if err != nil {
		log.Printf("keys of the removed server %s stay in /etc/otono/nodes: %v", name, err)
	}
}

// joinStatus: GET /join/status. Tells the joining server whether the panel reaches it; the
// first good answer of its agent makes the node online.
func (s *Server) joinStatus(w http.ResponseWriter, r *http.Request) {
	node, ok := s.joiningNode(w, r)
	if !ok {
		return
	}
	var status, endpoint, fingerprint, role string
	if err := s.Store.DB.QueryRow("SELECT status,endpoint,COALESCE(cert_fingerprint,''),role FROM nodes WHERE id=?", node.id).Scan(&status, &endpoint, &fingerprint, &role); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	problem := ""
	if node.joined && status != "online" {
		if _, err := s.Agent.Call(endpoint, "node.ping", map[string]any{}); err != nil {
			problem = err.Error()
		} else {
			status = "online"
			s.nodeOnline(node.id, endpoint)
		}
	}
	// certificate: this command's request was signed, so a second run of it on that server
	// goes on with what it has. os: the panel's AlmaLinux version, for the server's check.
	// fingerprint: of the certificate this command got, so that the server can tell it from
	// one an earlier join left on its disk.
	// role: what to install there (join.sh).
	if !node.joined {
		fingerprint = ""
	}
	if role != store.DNSRole {
		role = "hosting"
	}
	writeJSON(w, 200, map[string]any{"status": status, "problem": problem, "certificate": node.joined, "fingerprint": fingerprint, "os": osMajor(), "role": role})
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

// nodeOnline records that a server answered. The first time after it was away, or new, it
// gets what every server of the panel has: the DNS peers.
func (s *Server) nodeOnline(id int64, endpoint string) {
	// join_step is emptied by the first answer: a server that could not be reached at first and
	// went to offline is still new.
	var before, joinStep, role string
	var replaced bool
	_ = s.Store.DB.QueryRow("SELECT status,join_step,role,replaced_by IS NOT NULL FROM nodes WHERE id=?", id).Scan(&before, &joinStep, &role, &replaced)
	res, err := s.Store.DB.Exec("UPDATE nodes SET status='online', join_step='' WHERE id=? AND status NOT IN ('online','joining') OR id=? AND status='joining' AND joined_at IS NOT NULL", id, id)
	_, _ = s.Store.DB.Exec("UPDATE nodes SET last_seen_at=UTC_TIMESTAMP(3) WHERE id=? AND status='online'", id)
	if err == nil {
		if back, _ := res.RowsAffected(); back > 0 {
			if replaced {
				// Replaced as lost, and it answers again: it gets no settings, PHP or DNS peers until the
				// administrator takes it back (takeBackServer) or removes it.
				go s.withdrawMovedZones(id, endpoint)
				return
			}
			if role == store.DNSRole { // no web server, PHP or mail to set up
				s.nodeDNS(endpoint)
				return
			}
			s.readNodeStack(id, endpoint)
			s.nodeDNS(endpoint)
			if before != "joining" && before != "unknown" && joinStep == "" {
				go worker.ReplaySettings(s.Store, s.Agent, id)
			} else { // the first time: the panel's PHP versions, then its settings
				if _, err := s.Store.DB.Exec("INSERT INTO jobs(type,status,payload) VALUES ('node.php','queued',JSON_OBJECT('nodeId',?))", id); err != nil {
					log.Printf("PHP versions for node %d: %v", id, err)
				}
				if _, err := s.Store.DB.Exec("INSERT INTO jobs(type,status,payload) VALUES ('node.webmail','queued',JSON_OBJECT('nodeId',?))", id); err != nil {
					log.Printf("webmail for node %d: %v", id, err)
				}
			}
		}
	}
}

// nodeVersions: the version each other server's agent last answered with, by node id.
// nodeUpdateTried: when the panel last asked each to update.
var nodeVersions, nodeUpdateTried sync.Map

// nodeVersion reads a server's agent version and, when the panel runs a newer one, has
// the server install the panel's: the same signed release, from the same update URL. A
// server that cannot (no way out to the URL, a failed start) is asked again each hour.
// shortcut: a panel installed with deploy.sh (no release) updates no node; run deploy.sh with the
// agent there until releases are the only way to install.
func (s *Server) nodeVersion(id int64, endpoint string) {
	result, err := s.Agent.Call(endpoint, "panel.update.status", map[string]any{})
	if err != nil {
		return
	}
	version, _ := result["version"].(string)
	if before, seen := nodeVersions.Swap(id, version); seen && before != version {
		// An older agent does not know wafAuto and wrote those sites without their firewall.
		if err := worker.QueueWAFSites(s.Store, id); err != nil {
			log.Printf("ModSecurity of the sites on node %d: %v", id, err)
		}
	}
	status, _ := result["status"].(map[string]any)
	if version == "" || status["state"] == "applying" || !selfupdate.Newer(selfupdate.Version, version) {
		return
	}
	if last, tried := nodeUpdateTried.Load(id); tried && time.Since(last.(time.Time)) < time.Hour {
		return
	}
	nodeUpdateTried.Store(id, time.Now())
	go func() { // the download takes minutes: the check of the servers goes on
		_, err := s.Agent.Call(endpoint, "node.update", map[string]any{"url": updatesched.URL(s.Store), "version": selfupdate.Version})
		meta := map[string]any{"from": version, "to": selfupdate.Version}
		if err != nil {
			meta["error"] = err.Error()
			log.Printf("update of the agent on node %d (%s to %s): %v", id, version, selfupdate.Version, err)
		}
		_ = s.Store.Audit(0, "system", "node.update", "node", security.Itoa(id), meta)
	}()
}

// WatchNodes asks every other server's agent each minute whether it answers and keeps
// nodes.status and last_seen_at current, so the Servers page shows what is true now and not
// what the last press of Test found.
func (s *Server) WatchNodes(ctx context.Context) {
	// Once: a replaced server that a version before 3.0.9 marked online without taking its copies of
	// the moved zones off it. nodeOnline does that only when a server comes back.
	if err := s.eachPair("SELECT id,endpoint FROM nodes WHERE replaced_by IS NOT NULL AND status='online' AND is_local=0", func(id, endpoint string) {
		if n, err := strconv.ParseInt(id, 10, 64); err == nil {
			go s.withdrawMovedZones(n, endpoint)
		}
	}); err != nil {
		log.Printf("replaced servers that answer: %v", err)
	}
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
	rows, err := s.Store.DB.Query("SELECT id,endpoint,replaced_by IS NOT NULL FROM nodes WHERE is_local=0 AND status<>'joining'")
	if err != nil {
		return
	}
	endpoints := map[int64]string{}
	heldBack := map[int64]bool{} // replaced as lost: asked whether it answers, given nothing (nodeOnline)
	for rows.Next() {
		var id int64
		var endpoint string
		var replaced bool
		if rows.Scan(&id, &endpoint, &replaced) == nil {
			endpoints[id] = endpoint
			heldBack[id] = replaced
		}
	}
	rows.Close()
	for id := range misses {
		if _, there := endpoints[id]; !there {
			delete(misses, id) // a server that was removed
		}
	}
	if endpoint, err := s.localEndpoint(); err == nil && !s.Store.PanelOnly() {
		go s.sendMailPanel(0, endpoint)
	}
	// All at once: a server that does not answer must not hold up the others' check
	// (node.ping gives up after 10 seconds, agent callDeadline).
	answers := map[int64]bool{}
	var mu sync.Mutex
	var wait sync.WaitGroup
	for id, endpoint := range endpoints {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, err := s.Agent.Call(endpoint, "node.ping", map[string]any{})
			if err == nil && !heldBack[id] {
				s.nodeVersion(id, endpoint)
				go s.sendMailPanel(id, endpoint) // it reloads the web server: the check does not wait
			} else if err != nil {
				mailPanelSent.Delete(id) // it may come back newly installed
			}
			mu.Lock()
			answers[id] = err == nil
			mu.Unlock()
		}()
	}
	wait.Wait()
	for id, answered := range answers {
		if answered {
			delete(misses, id)
			s.nodeOnline(id, endpoints[id])
			metricssched.Offline(s.Store.DB, id, false)
			go s.renewDue(id)
		} else if misses[id]++; misses[id] >= nodeMisses {
			_, _ = s.Store.DB.Exec("UPDATE nodes SET status='offline' WHERE id=? AND status<>'joining'", id)
			metricssched.Offline(s.Store.DB, id, true)
		}
	}
}
