package api

// DNS-01 preparation for ACME certificates (admin).

import (
	"fmt"
	"net/http"
)

// prepareACMEDNS asks the agent to set up the DNS-01 hook for an account's main domain,
// or for a free-standing domain when no account is given.
func (s *Server) prepareACMEDNS(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		AccountID int64  `json:"accountId"`
		Domain    string `json:"domain"`
	}
	if !decode(w, r, &body) {
		return
	}
	var domain, endpoint string
	if body.AccountID > 0 {
		if err := s.Store.DB.QueryRow(`SELECT a.domain,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, body.AccountID).Scan(&domain, &endpoint); err != nil {
			writeError(w, 404, "not_found", "Account not found")
			return
		}
	} else {
		domain = body.Domain
		if domain == "" {
			writeError(w, 400, "validation_failed", "Account or domain is required")
			return
		}
		_ = s.Store.DB.QueryRow("SELECT endpoint FROM nodes ORDER BY id LIMIT 1").Scan(&endpoint)
	}
	result, err := s.Agent.Call(endpoint, "acme.dns.prepare", map[string]any{"domain": domain})
	if err != nil {
		writeError(w, 500, "dns_prepare_failed", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"domain": domain, "result": result, "hook": fmt.Sprint(result["authHook"])})
}
