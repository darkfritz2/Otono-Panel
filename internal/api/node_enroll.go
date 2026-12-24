package api

// Node enrollment: mutual-TLS certificates between the control plane and a remote agent.

import (
	"fmt"
	"net/http"
	"time"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// enrollNode creates a per-node CA, server certificate and client certificate.
// The server certificate/key are returned once for installation on the remote
// agent; only the client certificate/key and CA are stored in MariaDB.
func (s *Server) enrollNode(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid node")
		return
	}
	if sessionFrom(r) == nil { // the answer holds a key the panel trusts as root
		writeError(w, 403, "forbidden", "Sign in to the panel for this")
		return
	}
	var name, hostname string
	var joined bool
	if err := s.Store.DB.QueryRow("SELECT "+store.NodeKeyName+",hostname,joined_at IS NOT NULL FROM nodes WHERE id=?", id).Scan(&name, &hostname, &joined); err != nil {
		writeError(w, 404, "not_found", "Node not found")
		return
	}
	// New keys here would not reach that server: the panel could not speak to it any more.
	if joined {
		writeError(w, 409, "conflict", "This server joined with the command and has its keys")
		return
	}
	var localEndpoint string
	_ = s.Store.ControlEndpoint(&localEndpoint)
	if localEndpoint == "" {
		writeError(w, 409, "no_agent", "No local agent is available")
		return
	}
	result, err := s.Agent.Call(localEndpoint, "node.enroll", map[string]any{"name": name, "hostname": hostname})
	if err != nil {
		writeError(w, 500, "enroll_failed", err.Error())
		return
	}
	ca, _ := result["caCert"].(string)
	clientCert, _ := result["clientCert"].(string)
	clientKey, _ := result["clientKey"].(string)
	fingerprint, _ := result["fingerprint"].(string)
	expiresRaw, _ := result["expiresAt"].(string)
	var expires any
	if parsed, err := time.Parse(time.RFC3339, expiresRaw); err == nil {
		expires = parsed.UTC()
	}
	if ca == "" || clientCert == "" || clientKey == "" || fingerprint == "" {
		writeError(w, 500, "enroll_failed", "Agent returned incomplete enrollment material")
		return
	}
	_, err = s.Store.DB.Exec("UPDATE nodes SET agent_ca=?,agent_client_cert=?,agent_client_key=?,cert_fingerprint=?,cert_expires_at=? WHERE id=?", ca, clientCert, security.SealNodeKey(clientKey), fingerprint, expires, id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "node.enroll", "node", fmt.Sprint(id), map[string]any{"name": name, "fingerprint": fingerprint})
	writeJSON(w, 200, map[string]any{
		"id": id, "name": name, "fingerprint": fingerprint, "expiresAt": expiresRaw,
		"caCert": ca, "serverCert": result["serverCert"], "serverKey": result["serverKey"],
	})
}
