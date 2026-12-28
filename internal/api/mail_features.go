package api

// Mailbox features: forwarders, autoresponders and filters (compiled into one Sieve
// script per mailbox), per-domain options, and the server-wide SMTP checks and scanners.

import (
	"encoding/json"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"

	"otonopanel/v3/internal/security"
)

// validMailAddr is a loose address check: a local part, a valid domain, no spaces.
func validMailAddr(value string) bool {
	parts := strings.SplitN(strings.ToLower(strings.TrimSpace(value)), "@", 2)
	if len(parts) != 2 || parts[0] == "" {
		return false
	}
	return dnsDomainRE.MatchString(parts[1]) && !strings.ContainsAny(value, " \r\n")
}

// pipeScriptRE: what may go into the Postfix include file: no spaces, quotes, newlines, ";" or "|".
var pipeScriptRE = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,250}$`)

// pipeScriptPathOK accepts a clean path to a file in /home/<username>/bin/.
func pipeScriptPathOK(username, script string) bool {
	if username == "" || !pipeScriptRE.MatchString(script) || path.Clean(script) != script || strings.Contains(script, "/.") {
		return false
	}
	rest, ok := strings.CutPrefix(script, "/home/"+username+"/bin/")
	return ok && rest != ""
}

// listForwarders returns forwarders: all for an admin, own for an account.
func (s *Server) listForwarders(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "forwarders")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT f.id,f.domain_id,m.domain,f.source,f.destination,f.status FROM mail_forwarders f JOIN mail_domains m ON m.id=f.domain_id
		WHERE (?=0 OR m.account_id=?) ORDER BY f.id DESC`, scope, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, domainID int64
		var domain, source, dest, status string
		if rows.Scan(&id, &domainID, &domain, &source, &dest, &status) == nil {
			items = append(items, map[string]any{"id": id, "domainId": domainID, "domain": domain, "source": source, "destination": dest, "status": status})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// createForwarder adds a forwarder from an address on the caller's domain.
func (s *Server) createForwarder(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "forwarders")
	if !ok {
		return
	}
	var body struct {
		DomainID            int64 `json:"domainId"`
		Source, Destination string
	}
	if !decode(w, r, &body) {
		return
	}
	if !s.ownedRow(w, scope, ownerMailDomain, body.DomainID) {
		return
	}
	var domain string
	if err := s.Store.DB.QueryRow("SELECT domain FROM mail_domains WHERE id=?", body.DomainID).Scan(&domain); err != nil {
		writeError(w, 400, "invalid_domain", "Mail domain not found")
		return
	}
	source, destination, status, problem := s.checkForwarder(r, body.DomainID, domain, body.Source, body.Destination)
	if problem != "" {
		code := "validation_failed"
		if status == 409 {
			code = "conflict"
		} else if status == 403 {
			code = "area_denied"
		}
		writeError(w, status, code, problem)
		return
	}
	body.Source, body.Destination = source, destination
	res, err := s.Store.DB.Exec(`INSERT INTO mail_forwarders(domain_id,source,destination,status) VALUES (?,?,?,'pending')`, body.DomainID, body.Source, body.Destination)
	if err != nil {
		writeError(w, 409, "conflict", "Forwarder exists")
		return
	}
	id, _ := res.LastInsertId()
	if s.queueJob("mail.forwarder", map[string]any{"forwarderId": id, "source": body.Source, "destination": body.Destination}) == 0 {
		_, _ = s.Store.DB.Exec("DELETE FROM mail_forwarders WHERE id=?", id)
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.forwarder.create", "forwarder", security.Itoa(id), map[string]any{"source": body.Source, "destination": body.Destination})
	writeJSON(w, 202, map[string]any{"id": id})
}

// checkForwarder cleans up a new forwarder on a mail domain and checks it. problem is the
// message for the customer ("" when it is fine), status its HTTP code.
func (s *Server) checkForwarder(r *http.Request, domainID int64, domain, source, destination string) (cleanSource, cleanDestination string, status int, problem string) {
	source = strings.ToLower(strings.TrimSpace(source))
	destination = strings.TrimSpace(destination)
	if !strings.Contains(source, "@") {
		source += "@" + domain
	}
	if !validMailAddr(source) {
		return source, destination, 400, "Invalid forwarder address"
	}
	if script, isPipe := strings.CutPrefix(destination, "|"); isPipe {
		// A program runs as the account's Linux user: the email area alone does not give that.
		if g := grantOf(r); g != nil && !g.full() {
			return source, destination, 403, "Only a user with access to files, applications, cron jobs, backups or the terminal can forward mail to a program"
		}
		// A pipe forwarder runs a program in the domain's account ~/bin as that account's
		// user; the agent checks again against the user's real home (mail_pipe.go).
		var username string
		_ = s.Store.DB.QueryRow("SELECT a.username FROM mail_domains m JOIN accounts a ON a.id=m.account_id WHERE m.id=?", domainID).Scan(&username)
		if !pipeScriptPathOK(username, script) {
			return source, destination, 400, "A pipe runs a program in /home/" + username + "/bin/, e.g. |/home/" + username + "/bin/script"
		}
	} else if !validMailAddr(destination) {
		return source, destination, 400, "Invalid forwarder address"
	}
	// The source must stay on the selected domain, or one account could capture another's mail.
	if !strings.HasSuffix(source, "@"+domain) {
		return source, destination, 400, "Forwarder source must be on " + domain
	}
	// A forwarder would rewrite the list address before the list sees the mail.
	if s.isMailingList(source) {
		return source, destination, 409, source + " is a mailing list"
	}
	return source, destination, 0, ""
}

// deleteForwarder removes a forwarder the caller owns.
func (s *Server) deleteForwarder(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "forwarders")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid forwarder")
		return
	}
	if !s.ownedRow(w, scope, ownerForwarder, id) {
		return
	}
	var source string
	if err := s.Store.DB.QueryRow("SELECT source FROM mail_forwarders WHERE id=?", id).Scan(&source); err != nil {
		writeError(w, 404, "not_found", "Forwarder not found")
		return
	}
	auditNote(r, "source", source)
	// The job first: without it the mail would still be forwarded with no row in the panel.
	if s.queueJob("mail.forwarder", map[string]any{"source": source, "remove": true}) == 0 {
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	if _, err := s.Store.DB.Exec("DELETE FROM mail_forwarders WHERE id=?", id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// listAutoresponders returns the autoresponders the caller may see.
func (s *Server) listAutoresponders(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT a.id,a.mailbox_id,b.email,a.subject,a.body,a.status FROM mail_autoresponders a JOIN mailboxes b ON b.id=a.mailbox_id
		JOIN mail_domains m ON m.id=b.domain_id WHERE (?=0 OR m.account_id=?) ORDER BY a.id DESC`, scope, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, mailboxID int64
		var email, subject, body, status string
		if rows.Scan(&id, &mailboxID, &email, &subject, &body, &status) == nil {
			items = append(items, map[string]any{"id": id, "mailboxId": mailboxID, "email": email, "subject": subject, "body": body, "status": status})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// saveAutoresponder sets the one autoresponder of a mailbox and rebuilds its Sieve script.
func (s *Server) saveAutoresponder(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	var body struct {
		MailboxID     int64 `json:"mailboxId"`
		Subject, Body string
	}
	if !decode(w, r, &body) {
		return
	}
	if !s.ownedRow(w, scope, ownerMailbox, body.MailboxID) {
		return
	}
	if strings.TrimSpace(body.Subject) == "" || strings.TrimSpace(body.Body) == "" {
		writeError(w, 400, "validation_failed", "Subject and body are required")
		return
	}
	_, err := s.Store.DB.Exec(`INSERT INTO mail_autoresponders(mailbox_id,subject,body,status) VALUES (?,?,?,'pending')
		ON DUPLICATE KEY UPDATE subject=VALUES(subject), body=VALUES(body), status='pending'`, body.MailboxID, body.Subject, body.Body)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if err := s.queueSieve(body.MailboxID); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 202, map[string]any{"ok": true})
}

// listFilters returns the mail filters the caller may see.
func (s *Server) listFilters(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT f.id,f.mailbox_id,b.email,f.name,f.field,f.operator,f.value,f.action,f.action_value,f.status FROM mail_filters f JOIN mailboxes b ON b.id=f.mailbox_id
		JOIN mail_domains m ON m.id=b.domain_id WHERE (?=0 OR m.account_id=?) ORDER BY f.id DESC`, scope, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, mailboxID int64
		var email, name, field, operator, value, action, actionValue, status string
		if rows.Scan(&id, &mailboxID, &email, &name, &field, &operator, &value, &action, &actionValue, &status) == nil {
			items = append(items, map[string]any{"id": id, "mailboxId": mailboxID, "email": email, "name": name, "field": field, "operator": operator, "value": value, "action": action, "actionValue": actionValue, "status": status})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// createFilter adds a filter rule to a mailbox and rebuilds its Sieve script.
func (s *Server) createFilter(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	var body struct {
		MailboxID                                         int64 `json:"mailboxId"`
		Name, Field, Operator, Value, Action, ActionValue string
	}
	if !decode(w, r, &body) {
		return
	}
	if !s.ownedRow(w, scope, ownerMailbox, body.MailboxID) {
		return
	}
	if body.Action == "redirect" && !validMailAddr(body.ActionValue) {
		writeError(w, 400, "validation_failed", "Redirect target must be an email address")
		return
	}
	allowedField := map[string]bool{"from": true, "to": true, "subject": true, "any": true}
	allowedOperator := map[string]bool{"contains": true, "is": true}
	allowedAction := map[string]bool{"fileinto": true, "redirect": true, "discard": true}
	if !allowedField[body.Field] || !allowedOperator[body.Operator] || !allowedAction[body.Action] || strings.TrimSpace(body.Value) == "" {
		writeError(w, 400, "validation_failed", "Invalid filter")
		return
	}
	if body.Action != "discard" && strings.TrimSpace(body.ActionValue) == "" {
		writeError(w, 400, "validation_failed", "Action value is required")
		return
	}
	res, err := s.Store.DB.Exec(`INSERT INTO mail_filters(mailbox_id,name,field,operator,value,action,action_value,status) VALUES (?,?,?,?,?,?,?,'pending')`,
		body.MailboxID, body.Name, body.Field, body.Operator, body.Value, body.Action, body.ActionValue)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	id, _ := res.LastInsertId()
	if err := s.queueSieve(body.MailboxID); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 202, map[string]any{"id": id})
}

// deleteFilter removes a filter rule and rebuilds the Sieve script.
func (s *Server) deleteFilter(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid filter")
		return
	}
	if !s.ownedRow(w, scope, ownerMailFilter, id) {
		return
	}
	var mailboxID int64
	if err := s.Store.DB.QueryRow("SELECT mailbox_id FROM mail_filters WHERE id=?", id).Scan(&mailboxID); err != nil {
		writeError(w, 404, "not_found", "Filter not found")
		return
	}
	auditNote(r, "mailboxId", mailboxID)
	_, _ = s.Store.DB.Exec("DELETE FROM mail_filters WHERE id=?", id)
	_ = s.queueSieve(mailboxID)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// queueSieve rebuilds a mailbox's Sieve script and queues its install (store/sieve.go).
func (s *Server) queueSieve(mailboxID int64) error { return s.Store.QueueSieve(mailboxID) }

// getMailSecurity returns the per-domain mail options the caller may see.
func (s *Server) getMailSecurity(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT m.id,m.domain,COALESCE(s.spamassassin,0),COALESCE(s.boxtrapper,0),COALESCE(s.greylisting,1),COALESCE(s.archiving,0),COALESCE(s.mailscanner,0),COALESCE(s.archive_address,'') FROM mail_domains m LEFT JOIN mail_security s ON s.domain_id=m.id
		WHERE (?=0 OR m.account_id=?) ORDER BY m.domain`, scope, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var domain string
		var spam, box, grey, archive, scanner int
		var archiveAddr string
		if rows.Scan(&id, &domain, &spam, &box, &grey, &archive, &scanner, &archiveAddr) == nil {
			items = append(items, map[string]any{"domainId": id, "domain": domain, "spamassassin": spam != 0, "boxtrapper": box != 0, "greylisting": grey != 0, "archiving": archive != 0, "mailscanner": scanner != 0, "archiveAddress": archiveAddr})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// saveMailSecurity: PATCH {domainId, boxtrapper}. A domain's own options, for its account or the
// admin. Greylisting, blocklists and the copy of all mail are server-wide: /api/mail/smtp-checks.
func (s *Server) saveMailSecurity(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	var body struct {
		DomainID   int64 `json:"domainId"`
		BoxTrapper bool
	}
	if !decode(w, r, &body) {
		return
	}
	if !s.ownedRow(w, scope, ownerMailDomain, body.DomainID) {
		return
	}
	var domain string
	if err := s.Store.DB.QueryRow("SELECT domain FROM mail_domains WHERE id=?", body.DomainID).Scan(&domain); err != nil {
		writeError(w, 400, "invalid_domain", "Mail domain not found")
		return
	}
	if _, err := s.Store.DB.Exec(`INSERT INTO mail_security(domain_id,boxtrapper) VALUES (?,?) ON DUPLICATE KEY UPDATE boxtrapper=VALUES(boxtrapper)`, body.DomainID, body.BoxTrapper); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	raw, _ := json.Marshal(map[string]any{"domain": domain, "boxtrapper": body.BoxTrapper})
	if _, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.security','queued',?)`, string(raw)); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.security", "mail_domain", security.Itoa(body.DomainID), map[string]any{"domain": domain, "boxtrapper": body.BoxTrapper})
	writeJSON(w, 202, map[string]any{"ok": true})
}

// mailSMTPChecks: GET /api/mail/smtp-checks; PUT {greylisting, rbls, archive, sendLimitPerHour,
// spamRcptPerHour, tlsAuthOnly, heloChecks, slowFailures, maxRecipients, rejectHostname}. Admin only: these
// are server-wide Postfix settings. The agent validates and applies them at once.
func (s *Server) mailSMTPChecks(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	payload := map[string]any{"action": "status"}
	if r.Method == http.MethodPut {
		var body struct {
			Greylisting      bool     `json:"greylisting"`
			RBLs             []string `json:"rbls"`
			Archive          string   `json:"archive"`
			SendLimitPerHour int      `json:"sendLimitPerHour"`
			SpamRcptPerHour  int      `json:"spamRcptPerHour"`
			TLSAuthOnly      *bool    `json:"tlsAuthOnly"` // omitted: Postfix's value stays
			HELOChecks       bool     `json:"heloChecks"`
			SlowFailures     bool     `json:"slowFailures"`
			MaxRecipients    int      `json:"maxRecipients"`
			RejectHostname   bool     `json:"rejectHostname"`
			SRS              *bool    `json:"srs"` // omitted: the saved value stays
			OutgoingSpamScan *bool    `json:"outgoingSpamScan"`
			AutoHold         *bool    `json:"autoHold"` // omitted: the saved value stays
			// Mail with a sender address at another account's domain may leave; omitted: the saved value stays.
			AllowOtherSenders *bool `json:"allowOtherSenders"`
		}
		if !decode(w, r, &body) {
			return
		}
		if len(body.RBLs) > 10 {
			writeError(w, 400, "validation_failed", "At most 10 blocklists")
			return
		}
		if body.SendLimitPerHour < 0 || body.SendLimitPerHour > 1000000 || body.SpamRcptPerHour < 0 || body.SpamRcptPerHour > 1000000 {
			writeError(w, 400, "validation_failed", "Hourly limits: 0 to 1000000")
			return
		}
		if body.MaxRecipients != 0 && (body.MaxRecipients < 10 || body.MaxRecipients > 1000) {
			writeError(w, 400, "validation_failed", "Recipients per message: 0 (Postfix's default) or 10 to 1000")
			return
		}
		payload = map[string]any{"action": "save", "greylisting": body.Greylisting, "rbls": body.RBLs, "archive": body.Archive, "sendLimitPerHour": body.SendLimitPerHour, "spamRcptPerHour": body.SpamRcptPerHour,
			"heloChecks": body.HELOChecks, "slowFailures": body.SlowFailures, "maxRecipients": body.MaxRecipients, "rejectHostname": body.RejectHostname}
		if body.TLSAuthOnly != nil {
			payload["tlsAuthOnly"] = *body.TLSAuthOnly
		}
		if body.OutgoingSpamScan != nil {
			payload["outgoingSpamScan"] = *body.OutgoingSpamScan
		}
		if body.AutoHold != nil {
			payload["autoHold"] = *body.AutoHold
		}
		if body.SRS != nil {
			payload["srs"] = *body.SRS
		}
		if body.AllowOtherSenders != nil {
			payload["allowOtherSenders"] = *body.AllowOtherSenders
		}
	}
	result, ok := s.setting(w, r, "mail.smtpchecks", "mail.smtpchecks", payload, r.Method == http.MethodPut)
	if !ok {
		return
	}
	// Zones are not logged: a Spamhaus DQS zone carries the account key.
	if r.Method == http.MethodPut {
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.smtpchecks", "server", "mail", onNode(r, map[string]any{"greylisting": payload["greylisting"], "blocklists": len(payload["rbls"].([]string)), "copy": payload["archive"] != "", "sendLimitPerHour": payload["sendLimitPerHour"], "spamRcptPerHour": payload["spamRcptPerHour"],
			"tlsAuthOnly": payload["tlsAuthOnly"], "heloChecks": payload["heloChecks"], "slowFailures": payload["slowFailures"], "maxRecipients": payload["maxRecipients"], "rejectHostname": payload["rejectHostname"], "srs": payload["srs"], "outgoingSpamScan": payload["outgoingSpamScan"], "autoHold": payload["autoHold"], "allowOtherSenders": payload["allowOtherSenders"]}))
	}
	writeJSON(w, 200, result)
}

// mailRelay: GET /api/mail/relay; PUT {enabled, host, port, username, password} (an empty
// password keeps the saved one). Admin only. The password is never returned or logged.
func (s *Server) mailRelay(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	payload := map[string]any{"action": "status"}
	if r.Method == http.MethodPut {
		var body struct {
			Enabled  bool   `json:"enabled"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if !decode(w, r, &body) {
			return
		}
		if body.Enabled && (body.Host == "" || body.Username == "" || (body.Port != 25 && body.Port != 587)) {
			writeError(w, 400, "validation_failed", "Host, username and port 587 or 25 are required")
			return
		}
		payload = map[string]any{"action": "save", "enabled": body.Enabled, "host": body.Host, "port": body.Port, "username": body.Username, "password": body.Password}
	}
	result, ok := s.setting(w, r, "mail.relay", "mail.relay", payload, r.Method == http.MethodPut)
	if !ok {
		return
	}
	if r.Method == http.MethodPut {
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.relay", "server", "mail",
			onNode(r, map[string]any{"enabled": payload["enabled"], "host": payload["host"], "port": payload["port"], "username": payload["username"], "passwordChanged": payload["password"] != ""}))
	}
	writeJSON(w, 200, result)
}

// mailScannerEngine: GET /api/mail/mailscanner, with ?view=config for the options of MailScanner.conf
// and &ruleset=name for one ruleset; POST {action: enable|disable|settings|restart|lint, settings?} or
// {action: change, changes: {"Max Children": "5"}}.
// Admin only. The agent runs the change in the background; GET reports its progress.
func (s *Server) mailScannerEngine(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		payload := map[string]any{"action": "status"}
		if r.URL.Query().Get("view") == "config" {
			payload = map[string]any{"action": "config", "ruleset": r.URL.Query().Get("ruleset")}
		}
		if result, ok := s.chosenCall(w, r, "mail.mailscanner", payload); ok {
			writeJSON(w, 200, result)
		}
		return
	}
	var body struct {
		Action   string            `json:"action"`
		Settings map[string]any    `json:"settings"`
		Changes  map[string]string `json:"changes"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !slices.Contains([]string{"enable", "disable", "settings", "restart", "lint", "change"}, body.Action) {
		writeError(w, 400, "validation_failed", "action: enable, disable, settings, restart, lint or change")
		return
	}
	payload := map[string]any{"action": body.Action}
	if body.Settings != nil {
		payload["settings"] = body.Settings
	}
	if body.Changes != nil {
		payload["changes"] = body.Changes
	}
	result, ok := s.chosenCall(w, r, "mail.mailscanner", payload)
	if !ok {
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.mailscanner."+body.Action, "server", "mail", onNode(r, payload))
	writeJSON(w, 202, result)
}

// mailScanners: GET /api/mail/scanners; POST {spam?, antivirus?}. Admin only: both are
// server-wide modules (SpamAssassin and ClamAV milters), off on a fresh install. Turning
// one on may install packages and download signatures, so it runs as a job.
func (s *Server) mailScanners(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		result, ok := s.setting(w, r, "mail.scanners", "mail.scanners", map[string]any{"action": "status"}, false)
		if ok {
			writeJSON(w, 200, result)
		}
		return
	}
	var body struct{ Spam, Antivirus *bool }
	if !decode(w, r, &body) {
		return
	}
	payload := map[string]any{}
	if body.Spam != nil {
		payload["spam"] = *body.Spam
	}
	if body.Antivirus != nil {
		payload["antivirus"] = *body.Antivirus
	}
	if len(payload) == 0 {
		writeError(w, 400, "validation_failed", "Nothing to change")
		return
	}
	server, ok := s.settingServer(w, r, "mail.scanners", "mail.scanners", payload, true)
	if !ok {
		return
	}
	if s.ownValue(r) {
		payload["nodeId"] = server.id
	}
	raw, _ := json.Marshal(payload)
	res, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.scanners','queued',?)`, string(raw))
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	id, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.scanners", "server", "mail", payload)
	writeJSON(w, 202, map[string]any{"jobId": id})
}
