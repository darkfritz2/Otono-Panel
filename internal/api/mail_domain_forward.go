package api

// Forwarding a whole mail domain to another one of the same account (docs/EMAIL_TOOLS.md).

import (
	"fmt"
	"net/http"
	"strings"

	"otonopanel/v3/internal/security"
)

// mailDomainForwards: GET /api/mail/domain-forwards lists the caller's mail domains with the
// domain each one's mail is passed on to ("" for none).
func (s *Server) mailDomainForwards(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "forwarders")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT m.id,m.account_id,m.domain,m.routing,n.endpoint FROM mail_domains m JOIN accounts a ON a.id=m.account_id
		JOIN nodes n ON n.id=a.node_id WHERE (?=0 OR m.account_id=?) ORDER BY m.domain`, scope, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	type row struct {
		id, account               int64
		domain, routing, endpoint string
	}
	list := []row{}
	for rows.Next() {
		var d row
		if rows.Scan(&d.id, &d.account, &d.domain, &d.routing, &d.endpoint) == nil {
			list = append(list, d)
		}
	}
	rows.Close()
	byNode := map[string]map[string]any{}
	items := []map[string]any{}
	for _, d := range list {
		if byNode[d.endpoint] == nil {
			result, err := s.Agent.Call(d.endpoint, "mail.domainforward", map[string]any{"get": true})
			if err != nil {
				writeError(w, 502, "agent_error", err.Error())
				return
			}
			forwards, _ := result["forwards"].(map[string]any)
			if forwards == nil {
				forwards = map[string]any{}
			}
			byNode[d.endpoint] = forwards
		}
		target, _ := byNode[d.endpoint][d.domain].(string)
		items = append(items, map[string]any{"id": d.id, "accountId": d.account, "domain": d.domain, "routing": d.routing, "target": target})
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// setMailDomainForward: PUT /api/mail/domains/{id}/forward {"target":"b.example"}; an empty
// target removes the forward. The target is a mail domain of the same account.
func (s *Server) setMailDomainForward(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "forwarders")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid mail domain")
		return
	}
	if !s.ownedRow(w, scope, ownerMailDomain, id) {
		return
	}
	var body struct {
		Target string `json:"target"`
	}
	if !decode(w, r, &body) {
		return
	}
	target := strings.ToLower(strings.TrimSpace(body.Target))
	var domain, endpoint string
	if err := s.Store.DB.QueryRow(`SELECT m.domain,n.endpoint FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.id=?`, id).Scan(&domain, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Mail domain not found")
		return
	}
	if target != "" {
		var n int
		_ = s.Store.DB.QueryRow(`SELECT COUNT(*) FROM mail_domains t JOIN mail_domains m ON m.account_id=t.account_id WHERE m.id=? AND t.domain=? AND t.id<>m.id AND t.routing='local'`, id, target).Scan(&n)
		if n == 0 {
			// Only a domain received here: its addresses are known, so an unknown one is refused
			// at the door instead of bouncing to a forged sender later.
			writeError(w, 400, "validation_failed", "Choose another mail domain of the same account that this server receives. For a domain hosted elsewhere, add a forwarder for each address.")
			return
		}
	}
	if _, err := s.Agent.Call(endpoint, "mail.domainforward", map[string]any{"domain": domain, "target": target}); err != nil {
		writeError(w, 400, "agent_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.domainforward.set", "mail_domain", security.Itoa(id), map[string]any{"domain": domain, "target": target})
	writeJSON(w, 200, map[string]any{"message": fmt.Sprintf("Saved for %s", domain), "target": target})
}
