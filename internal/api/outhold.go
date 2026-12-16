package api

import (
	"net/http"
	"strings"

	"otonopanel/v3/internal/security"
)

// accountOutgoingMail shows (GET, ?q= filters the kept mail) or changes (POST) the holds on
// one account's outgoing mail: hold, release, discard, send or delete (ids or q),
// holdMailbox or unholdMailbox (mailbox), pull. The agent keeps the state and the kept mail
// (mail_outhold.go, mail_outhold_auto.go); nothing is stored in the database.
func (s *Server) accountOutgoingMail(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var body struct {
		Action  string   `json:"action"`
		IDs     []string `json:"ids"`
		Q       string   `json:"q"`
		Mailbox string   `json:"mailbox"`
	}
	body.Action, body.Q = "status", r.URL.Query().Get("q")
	if r.Method == http.MethodPost {
		if !decode(w, r, &body) {
			return
		}
		switch body.Action {
		case "hold", "release", "discard", "send", "delete", "holdMailbox", "unholdMailbox", "pull":
		default:
			writeError(w, 400, "validation_failed", "Unknown action")
			return
		}
	}
	if len(body.Q) > 200 || len(body.IDs) > 1000 {
		writeError(w, 400, "validation_failed", "Filter up to 200 characters, at most 1000 messages")
		return
	}
	if (body.Action == "send" || body.Action == "delete") && len(body.IDs) == 0 && strings.TrimSpace(body.Q) == "" {
		writeError(w, 400, "validation_failed", "Select messages or give a filter")
		return
	}
	var username, endpoint string
	if err := s.Store.DB.QueryRow(`SELECT a.username,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status<>'terminated'`, id).Scan(&username, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	payload := map[string]any{"user": username, "action": body.Action, "q": body.Q}
	switch body.Action {
	case "hold":
		// The account's mail domains: mail that no login or user id ties to the account
		// (a script talking SMTP to 127.0.0.1, an older vmail mailbox) is held by its sender.
		domains, err := s.accountMailDomainList(id)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		payload["domains"] = domains
	case "send", "delete":
		payload["ids"] = body.IDs
	case "holdMailbox", "unholdMailbox":
		mailbox := strings.ToLower(strings.TrimSpace(body.Mailbox))
		var n int
		_ = s.Store.DB.QueryRow(`SELECT COUNT(*) FROM mailboxes m JOIN mail_domains d ON d.id=m.domain_id WHERE d.account_id=? AND m.email=?`, id, mailbox).Scan(&n)
		if n == 0 && body.Action == "holdMailbox" {
			writeError(w, 400, "validation_failed", "Not a mailbox of this account")
			return
		}
		payload["mailbox"] = mailbox
	}
	result, err := s.Agent.Call(endpoint, "mail.outhold", payload)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	if body.Action == "status" {
		// The account's mailboxes, for the "Hold one mailbox" list.
		boxes := []string{}
		rows, err := s.Store.DB.Query(`SELECT m.email FROM mailboxes m JOIN mail_domains d ON d.id=m.domain_id WHERE d.account_id=? ORDER BY m.email LIMIT 5000`, id)
		if err == nil {
			for rows.Next() {
				var e string
				if rows.Scan(&e) == nil {
					boxes = append(boxes, e)
				}
			}
			rows.Close()
		}
		result["accountMailboxes"] = boxes
	} else {
		u := currentUser(r)
		_ = s.Store.Audit(u.ID, u.Username, "account.outgoing_mail."+body.Action, "account", security.Itoa(id),
			map[string]any{"sent": result["sent"], "failed": result["failed"], "discarded": result["discarded"], "mailbox": payload["mailbox"], "q": body.Q, "ids": len(body.IDs), "ip": clientIP(r)})
	}
	writeJSON(w, 200, result)
}

// accountMailDomainList: the account's mail domains.
func (s *Server) accountMailDomainList(accountID int64) ([]string, error) {
	domains := []string{}
	rows, err := s.Store.DB.Query(`SELECT domain FROM mail_domains WHERE account_id=?`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var d string
		if rows.Scan(&d) == nil {
			domains = append(domains, d)
		}
	}
	return domains, rows.Err()
}
