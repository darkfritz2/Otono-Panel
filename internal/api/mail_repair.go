package api

// Repair of a mailbox's files (docs/EMAIL_TOOLS.md): owner, permissions, label and index.

import (
	"net/http"

	"otonopanel/v3/internal/security"
)

// mailboxRepair: POST /api/mail/mailboxes/{id}/repair starts it, GET returns its report. The page
// repairs a domain or an account one mailbox after the other.
func (s *Server) mailboxRepair(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid mailbox")
		return
	}
	if !s.ownedRow(w, scope, ownerMailbox, id) {
		return
	}
	var email, endpoint string
	if err := s.Store.DB.QueryRow(`SELECT b.email,n.endpoint FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=? AND b.status='active' AND a.status='active'`, id).Scan(&email, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Active mailbox not found")
		return
	}
	result, err := s.Agent.Call(endpoint, "mail.repair", map[string]any{"email": email, "status": r.Method == http.MethodGet})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	if r.Method == http.MethodPost {
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.repair", "mailbox", security.Itoa(id), map[string]any{"email": email})
	}
	writeJSON(w, 200, result)
}
