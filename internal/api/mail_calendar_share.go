package api

// Shared calendars and address books (docs/EMAIL_TOOLS.md): a mailbox's calendar shown in
// another mailbox of the same account. The shares are kept by the calendar server (Radicale).

import (
	"net/http"
	"strings"
	"unicode"

	"otonopanel/v3/internal/security"
)

// calendarMailbox reads the mailbox of the path, after checking that the caller owns it.
func (s *Server) calendarMailbox(w http.ResponseWriter, r *http.Request) (scope, id, account int64, email, endpoint string, ok bool) {
	if scope, ok = s.accountScope(w, r, "calendar_delegation"); !ok {
		return
	}
	if id, ok = parseID(r); !ok {
		writeError(w, 400, "invalid_id", "Invalid mailbox")
		return
	}
	if ok = s.ownedRow(w, scope, ownerMailbox, id); !ok {
		return
	}
	if err := s.Store.DB.QueryRow(`SELECT b.email,m.account_id,n.endpoint FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=? AND b.status='active' AND a.status='active'`, id).Scan(&email, &account, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Active mailbox not found")
		ok = false
	}
	return
}

// mailboxCalendars: GET /api/mail/mailboxes/{id}/calendars lists the mailbox's calendars and
// address books, whom they are shared with and what others share with it.
func (s *Server) mailboxCalendars(w http.ResponseWriter, r *http.Request) {
	_, _, _, email, endpoint, ok := s.calendarMailbox(w, r)
	if !ok {
		return
	}
	result, err := s.Agent.Call(endpoint, "calendar.share", map[string]any{"action": "list", "email": email})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// shareCalendar: PUT /api/mail/mailboxes/{id}/calendars {collection, mailboxId, access}. access is
// "read", "write" or "" (no longer shared). Both mailboxes are of the same account.
func (s *Server) shareCalendar(w http.ResponseWriter, r *http.Request) {
	scope, id, account, email, endpoint, ok := s.calendarMailbox(w, r)
	if !ok {
		return
	}
	var body struct {
		Collection string `json:"collection"`
		MailboxID  int64  `json:"mailboxId"`
		Access     string `json:"access"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Collection == "" || len(body.Collection) > 255 || strings.HasPrefix(body.Collection, ".") || strings.Contains(body.Collection, "/") || strings.ContainsFunc(body.Collection, unicode.IsControl) ||
		body.Access != "" && body.Access != "read" && body.Access != "write" {
		writeError(w, 400, "validation_failed", "Choose a calendar and what the other mailbox may do")
		return
	}
	if !s.ownedRow(w, scope, ownerMailbox, body.MailboxID) {
		return
	}
	// The administrator owns every row, so the account is compared as well.
	var with string
	if err := s.Store.DB.QueryRow(`SELECT b.email FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE b.id=? AND m.account_id=? AND (b.status='active' OR ?='')`, body.MailboxID, account, body.Access).Scan(&with); err != nil || with == email {
		writeError(w, 400, "validation_failed", "Choose another mailbox of the same account")
		return
	}
	if _, err := s.Agent.Call(endpoint, "calendar.share", map[string]any{"action": "set", "email": email, "with": with, "collection": body.Collection, "access": body.Access}); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.calendar.share", "mailbox", security.Itoa(id), map[string]any{"email": email, "with": with, "calendar": body.Collection, "access": body.Access})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// enableCalendarSharing: POST /api/mail/calendar-sharing (admin) turns sharing on in the calendar
// server, which restarts once.
func (s *Server) enableCalendarSharing(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if _, ok := s.setting(w, r, "calendar.share", "calendar.share", map[string]any{"action": "enable"}, true); !ok {
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.calendar.enable", "server", "radicale", nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}
