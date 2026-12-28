package api

// Renewal of the certificates between the panel and another server (docs/REMOTE_NODES.md). They last
// two years; the panel renews them by itself two months before, over the connection it has.

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// nodeRenewBefore is how long before the end a server's certificate is renewed.
const nodeRenewBefore = 60 * 24 * time.Hour

var (
	nodeRenewMu    sync.Mutex // one renewal at a time: the button and the check may meet
	nodeRenewTried sync.Map   // server id: when the check last tried
)

// renewNode: POST /api/nodes/{id}/renew.
func (s *Server) renewNode(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if sessionFrom(r) == nil { // it changes the keys of a server the panel trusts as root
		writeError(w, 403, "forbidden", "Sign in to the panel for this")
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid server")
		return
	}
	expires, err := s.renewNodeCert(id)
	if err != nil {
		writeError(w, 409, "renew_failed", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "node.renew", "node", fmt.Sprint(id), map[string]any{"expiresAt": expires, "ip": clientIP(r)})
	writeJSON(w, 200, map[string]any{"expiresAt": expires})
}

// certPinRE is a fingerprint as node.sign gives it.
var certPinRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// renewDue renews the certificate of a server that answers when it ends soon, at most one try a day.
func (s *Server) renewDue(id int64) {
	var due bool
	if s.Store.DB.QueryRow("SELECT cert_expires_at < ? FROM nodes WHERE id=? AND cert_expires_at IS NOT NULL AND replaced_by IS NULL", time.Now().UTC().Add(nodeRenewBefore), id).Scan(&due) != nil || !due {
		return
	}
	if last, tried := nodeRenewTried.Load(id); tried && time.Since(last.(time.Time)) < 24*time.Hour {
		return
	}
	nodeRenewTried.Store(id, time.Now())
	expires, err := s.renewNodeCert(id)
	meta := map[string]any{"expiresAt": expires}
	if err != nil {
		meta["error"] = err.Error()
		log.Printf("certificate of node %d: %v", id, err)
	}
	_ = s.Store.Audit(0, "system", "node.renew", "node", security.Itoa(id), meta)
}

// renewNodeCert gives a server a new certificate for the key it has, and the panel a new client
// certificate, both from the CA of its enrollment. The panel accepts the old and the new certificate
// from before the server gets the new one until it has shown it: whichever step an outage cuts off,
// the connection still works and the renewal can be made again.
func (s *Server) renewNodeCert(id int64) (string, error) {
	nodeRenewMu.Lock()
	defer nodeRenewMu.Unlock()
	var name, hostname, address, endpoint, ca, oldCert, oldKey, pins string
	if err := s.Store.DB.QueryRow(`SELECT `+store.NodeKeyName+`,hostname,address,endpoint,COALESCE(agent_ca,''),COALESCE(agent_client_cert,''),COALESCE(agent_client_key,''),cert_fingerprint
		FROM nodes WHERE id=? AND is_local=0 AND status<>'joining' AND replaced_by IS NULL`, id).Scan(&name, &hostname, &address, &endpoint, &ca, &oldCert, &oldKey, &pins); err != nil {
		return "", errors.New("this is not another server that has joined, or it was replaced and is held back")
	}
	if ca == "" || pins == "" {
		return "", errors.New("this server was not enrolled by the panel")
	}
	local, err := s.localEndpoint()
	if err != nil {
		return "", err
	}
	request, err := s.Agent.Call(endpoint, "node.csr", map[string]any{})
	if err != nil {
		return "", fmt.Errorf("ask the server for its request: %w", err)
	}
	// The names are the panel's, as in joinCSR: the address it connects to, and the host name.
	dns, ips := []any{}, []any{}
	host, _, _ := net.SplitHostPort(strings.TrimPrefix(endpoint, "tls://"))
	for _, value := range []string{host, address, strings.ToLower(hostname)} {
		if net.ParseIP(value) != nil {
			ips = append(ips, value)
		} else if len(value) <= 253 && joinNodeHostRE.MatchString(value) {
			dns = append(dns, value)
		}
	}
	signed, err := s.Agent.Call(local, "node.sign", map[string]any{"name": name, "csr": request["csr"], "dns": dns, "ips": ips, "renew": true})
	if err != nil {
		return "", err
	}
	serverCert, _ := signed["serverCert"].(string)
	clientCert, _ := signed["clientCert"].(string)
	clientKey, _ := signed["clientKey"].(string)
	pin, _ := signed["fingerprint"].(string)
	expiresAt, _ := signed["expiresAt"].(string)
	expires, err := time.Parse(time.RFC3339, expiresAt)
	if signedCA, _ := signed["caCert"].(string); serverCert == "" || clientCert == "" || clientKey == "" || pin == "" || err != nil || strings.TrimSpace(signedCA) != strings.TrimSpace(ca) {
		return "", errors.New("the panel's agent did not sign with this server's authority")
	}
	// Exactly the certificate that the server shows now and the new one: failed renewals before this
	// one must not push the first out of the list, or the panel could not reach the server any more.
	shown, _ := request["fingerprint"].(string)
	if !certPinRE.MatchString(shown) {
		return "", errors.New("the server did not say which certificate it shows")
	}
	both := shown + "," + pin
	save := func(cert, key, pins string) error {
		_, err := s.Store.DB.Exec("UPDATE nodes SET agent_client_cert=?,agent_client_key=?,cert_fingerprint=? WHERE id=?", cert, key, pins, id)
		return err
	}
	if err := save(clientCert, security.SealNodeKey(clientKey), both); err != nil {
		return "", err
	}
	_, err = s.Agent.Call(endpoint, "node.cert", map[string]any{"cert": serverCert})
	if err == nil {
		// Only now: with an error the server may show either, and a stop of the panel right here must
		// not leave it with the wrong one.
		if err := save(clientCert, security.SealNodeKey(clientKey), pin); err != nil {
			return "", err
		}
		_, err = s.Agent.Call(endpoint, "node.ping", map[string]any{})
	}
	if err != nil {
		// The new client certificate is good or bad for the server whichever certificate it shows.
		if back := save(clientCert, security.SealNodeKey(clientKey), both); back != nil {
			return "", errors.Join(err, back)
		}
		if _, still := s.Agent.Call(endpoint, "node.ping", map[string]any{}); still != nil {
			if back := save(oldCert, oldKey, both); back != nil {
				return "", errors.Join(err, back)
			}
		}
		return "", fmt.Errorf("the server did not take the new certificate; the old one stays in use: %w", err)
	}
	if _, err := s.Store.DB.Exec("UPDATE nodes SET cert_expires_at=? WHERE id=?", expires.UTC(), id); err != nil {
		return "", err
	}
	return expiresAt, nil
}
