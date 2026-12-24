package api

// Mail domains and mailboxes. Creation runs as jobs; a password change and the webmail
// sign-in link go to the agent directly.

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"regexp"
	"strings"

	"otonopanel/v3/internal/security"
)

// mailboxLocalRE is the agent's rule for mailbox names (cmd/otono-agent/main.go).
var mailboxLocalRE = regexp.MustCompile(`^[a-z0-9_]+(-+[a-z0-9_]+)*(\.[a-z0-9_]+(-+[a-z0-9_]+)*)*$`)

// listMailDomains returns mail domains: all for an admin, own for an account.
func (s *Server) listMailDomains(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT m.id,m.account_id,a.domain,m.domain,m.status,m.created_at,
		(SELECT COUNT(*) FROM mailboxes b WHERE b.domain_id=m.id) FROM mail_domains m JOIN accounts a ON a.id=m.account_id
		WHERE (?=0 OR m.account_id=?) ORDER BY m.domain`, scope, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, accountID int64
		var account, domain, status string
		var created any
		var boxes int
		if rows.Scan(&id, &accountID, &account, &domain, &status, &created, &boxes) == nil {
			items = append(items, map[string]any{"id": id, "accountId": accountID, "account": account, "domain": domain, "status": status, "mailboxes": boxes, "createdAt": created})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// createMailDomain turns on mail for a domain of the account. The domain must be the
// account's own (see accountOwnsDomain).
func (s *Server) createMailDomain(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	var body struct {
		AccountID int64  `json:"accountId"`
		Domain    string `json:"domain"`
	}
	if !decode(w, r, &body) {
		return
	}
	if scope != 0 {
		body.AccountID = scope
	}
	var domain, endpoint string
	if err := s.Store.DB.QueryRow(`SELECT a.domain,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status='active'`, body.AccountID).Scan(&domain, &endpoint); err != nil {
		writeError(w, 400, "invalid_account", "Active account not found")
		return
	}
	// Addon and alias domains of the account may carry mail too.
	if requested := strings.ToLower(strings.TrimSpace(body.Domain)); requested != "" {
		if !dnsDomainRE.MatchString(requested) || !s.accountOwnsDomain(body.AccountID, requested, scope == 0) {
			writeError(w, 400, "invalid_domain", "Domain does not belong to the account")
			return
		}
		domain = requested
	}
	res, err := s.Store.DB.Exec(`INSERT INTO mail_domains(account_id,domain,status) VALUES (?,?,'pending')`, body.AccountID, domain)
	if err != nil {
		writeError(w, 409, "conflict", "Mail domain exists")
		return
	}
	id, _ := res.LastInsertId()
	if s.queueJob("mail.domain", map[string]any{"mailDomainId": id, "domain": domain}) == 0 {
		_, _ = s.Store.DB.Exec("DELETE FROM mail_domains WHERE id=?", id)
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	writeJSON(w, 202, map[string]any{"id": id, "domain": domain, "status": "queued"})
}

// listMailboxes returns mailboxes: all for an admin, own for an account.
func (s *Server) listMailboxes(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT b.id,b.domain_id,m.domain,b.email,b.local_part,b.quota_mb,b.status,b.created_at
		FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE (?=0 OR m.account_id=?) ORDER BY b.email`, scope, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, domainID int64
		var domain, email, local, status string
		var quota int
		var created any
		if rows.Scan(&id, &domainID, &domain, &email, &local, &quota, &status, &created) == nil {
			items = append(items, map[string]any{"id": id, "domainId": domainID, "domain": domain, "email": email, "localPart": local, "quotaMb": quota, "status": status, "createdAt": created})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// mailboxCountQuery counts the mailboxes of the account that owns a mail domain, for max_email.
const mailboxCountQuery = `SELECT COUNT(*) FROM mailboxes m JOIN mail_domains d ON d.id=m.domain_id WHERE d.account_id=(SELECT account_id FROM mail_domains WHERE id=?)`

// mailboxProblem checks the name and password of a new mailbox; "" when both are fine.
func mailboxProblem(local, password string) string {
	if len(local) > 64 || !mailboxLocalRE.MatchString(local) {
		return "A mailbox name has up to 64 letters, digits, dots, dashes and underscores, and no dot or dash at either end"
	}
	if len(password) < 8 || len(password) > 256 || strings.ContainsAny(password, "\r\n") {
		return "A password of 8 to 256 characters is required"
	}
	return ""
}

// createMailbox adds a mailbox to a mail domain the caller owns and queues its
// creation. The package limit max_email counts every mailbox of the account.
func (s *Server) createMailbox(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	var body struct {
		DomainID            int64 `json:"domainId"`
		LocalPart, Password string
		QuotaMB             int
	}
	if !decode(w, r, &body) {
		return
	}
	if !s.ownedRow(w, scope, ownerMailDomain, body.DomainID) {
		return
	}
	if body.QuotaMB < 0 {
		writeError(w, 400, "validation_failed", "Quota must be non-negative")
		return
	}
	var mailAccount int64
	_ = s.Store.DB.QueryRow("SELECT account_id FROM mail_domains WHERE id=?", body.DomainID).Scan(&mailAccount)
	if !s.mailQuotaFits(w, mailAccount, 0, body.QuotaMB) {
		return
	}
	if !s.underLimit(w, "max_email", mailboxCountQuery, body.DomainID) {
		return
	}
	body.LocalPart = strings.ToLower(strings.TrimSpace(body.LocalPart))
	// An empty password is generated here and returned once, in this answer only.
	generated := ""
	if body.Password == "" {
		generated = security.RandomToken(18)
		body.Password = generated
	}
	if problem := mailboxProblem(body.LocalPart, body.Password); problem != "" {
		writeError(w, 400, "validation_failed", problem)
		return
	}
	var domain string
	if err := s.Store.DB.QueryRow("SELECT domain FROM mail_domains WHERE id=?", body.DomainID).Scan(&domain); err != nil {
		writeError(w, 400, "invalid_domain", "Mail domain not found")
		return
	}
	email := body.LocalPart + "@" + domain
	if s.isMailingList(email) {
		writeError(w, 409, "conflict", email+" is a mailing list")
		return
	}
	res, err := s.Store.DB.Exec(`INSERT INTO mailboxes(domain_id,email,local_part,quota_mb,status) VALUES (?,?,?,?,'pending')`, body.DomainID, email, body.LocalPart, body.QuotaMB)
	if err != nil {
		writeError(w, 409, "conflict", "Mailbox exists")
		return
	}
	id, _ := res.LastInsertId()
	if s.queueJob("mail.mailbox", map[string]any{"mailboxId": id, "email": email, "password": body.Password, "quotaMb": body.QuotaMB}) == 0 {
		_, _ = s.Store.DB.Exec("DELETE FROM mailboxes WHERE id=?", id)
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.mailbox.create", "mailbox", security.Itoa(id), map[string]any{"email": email})
	resp := map[string]any{"id": id, "email": email, "status": "queued"}
	if generated != "" {
		resp["password"] = generated
	}
	writeJSON(w, 202, resp)
}

// changeMailboxPassword: POST /api/mail/mailboxes/{id}/password {"password"}. Sent to the
// agent directly, so the password is never stored in the jobs table.
func (s *Server) changeMailboxPassword(w http.ResponseWriter, r *http.Request) {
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
	var body struct{ Password string }
	if !decode(w, r, &body) {
		return
	}
	if len(body.Password) < 8 || len(body.Password) > 256 || strings.ContainsAny(body.Password, "\r\n") {
		writeError(w, 400, "validation_failed", "The password needs 8 to 256 characters")
		return
	}
	var email, endpoint string
	var quota int
	if err := s.Store.DB.QueryRow(`SELECT b.email,b.quota_mb,n.endpoint FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=? AND b.status='active'`, id).Scan(&email, &quota, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Active mailbox not found")
		return
	}
	if _, err := s.Agent.Call(endpoint, "mail.mailbox", map[string]any{"email": email, "password": body.Password, "quotaMb": quota}); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.mailbox.password", "mailbox", security.Itoa(id), map[string]any{"email": email})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// mailboxWebmail: POST /api/mail/mailboxes/{id}/webmail — a one-time link (60 s) that opens
// Roundcube signed in to this mailbox (agent mail_sso.go); no mailbox password is needed.
func (s *Server) mailboxWebmail(w http.ResponseWriter, r *http.Request) {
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
	var email, endpoint, server string // server: "" when the mailbox is on the panel's own
	if err := s.Store.DB.QueryRow(`SELECT b.email,n.endpoint,IF(n.is_local=1,'',COALESCE(NULLIF(n.hostname,''),n.address)) FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=? AND b.status='active' AND a.status='active'`, id).Scan(&email, &endpoint, &server); err != nil {
		writeError(w, 404, "not_found", "Active mailbox not found")
		return
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		writeError(w, 500, "internal_error", "random")
		return
	}
	token := hex.EncodeToString(raw)
	if _, err := s.Agent.Call(endpoint, "mail.sso", map[string]any{"email": email, "token": token}); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.webmail.sso", "mailbox", security.Itoa(id), map[string]any{"email": email, "ip": clientIP(r)})
	writeJSON(w, 200, map[string]any{"url": webmailURL(r, server) + "?_otono_sso=" + token})
}
