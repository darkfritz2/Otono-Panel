package api

// Mailbox deletion and quota, and the TLS state of the mail services.

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"otonopanel/v3/internal/worker"
)

// deleteMailbox marks a mailbox as deleting and queues its removal.
func (s *Server) deleteMailbox(w http.ResponseWriter, r *http.Request) {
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
	_, _ = s.Store.DB.Exec("UPDATE mailboxes SET status='deleting' WHERE id=?", id)
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.mailbox.delete','queued',?)`, fmt.Sprintf(`{"mailboxId":%d}`, id))
	writeJSON(w, 202, map[string]any{"status": "deleting"})
}

// updateMailboxQuota queues a new quota for a mailbox the caller owns.
func (s *Server) updateMailboxQuota(w http.ResponseWriter, r *http.Request) {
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
	var body struct {
		QuotaMB int `json:"quotaMb"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.QuotaMB < 0 {
		writeError(w, 400, "validation_failed", "Quota must be non-negative")
		return
	}
	var accountID int64
	_ = s.Store.DB.QueryRow(`SELECT m.account_id FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE b.id=?`, id).Scan(&accountID)
	if !s.mailQuotaFits(w, accountID, id, body.QuotaMB) {
		return
	}
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.mailbox.quota','queued',?)`, fmt.Sprintf(`{"mailboxId":%d,"quotaMb":%d}`, id, body.QuotaMB))
	writeJSON(w, 202, map[string]any{"status": "queued", "quotaMb": body.QuotaMB})
}

// mailQuotaFits answers 400 unless the mailbox quotas of the account, with this mailbox at
// quotaMB (mailboxID 0: a new one), fit in the account's disk space. Mail lives in the
// account home (agent mail_home.go), so it shares that space with the sites; an unlimited
// mailbox is refused when the package has a disk limit.
func (s *Server) mailQuotaFits(w http.ResponseWriter, accountID, mailboxID int64, quotaMB int) bool {
	if problem := s.mailQuotaProblem(accountID, mailboxID, 0, quotaMB); problem != "" {
		writeError(w, 400, "validation_failed", problem)
		return false
	}
	return true
}

// mailQuotaProblem is the check of mailQuotaFits, as a message for the customer ("" when the
// quota fits). alsoMB is added to the quotas in use: mailboxes about to be created (a CSV file).
func (s *Server) mailQuotaProblem(accountID, mailboxID, alsoMB int64, quotaMB int) string {
	var limit, others int64
	if err := s.Store.DB.QueryRow(`SELECT p.disk_mb FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?`, accountID).Scan(&limit); err != nil || limit == 0 {
		return ""
	}
	if quotaMB == 0 {
		return fmt.Sprintf("Set a mailbox quota: the account has %d MB of disk space in all", limit)
	}
	_ = s.Store.DB.QueryRow(`SELECT COALESCE(SUM(b.quota_mb),0) FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=? AND b.id<>?`, accountID, mailboxID).Scan(&others)
	others += alsoMB
	if others+int64(quotaMB) > limit {
		return fmt.Sprintf("Mailbox quotas would total %d MB; the account has %d MB of disk space (%d MB already given to other mailboxes)", others+int64(quotaMB), limit, others)
	}
	return ""
}

// mailTLSCache: what each server's agent last said, by endpoint. Each entry has its own lock:
// a server that does not answer must not hold up the others.
var mailTLSCache sync.Map

type mailTLSEntry struct {
	sync.Mutex
	at   time.Time
	host string
	on   bool
}

// mailTLSState: the name on the main mail certificate of the server at endpoint and whether its
// mail has TLS at all, from its agent, cached for 5 minutes (the autoconfig pages are public).
func (s *Server) mailTLSState(endpoint string) (string, bool) {
	entry, _ := mailTLSCache.LoadOrStore(endpoint, &mailTLSEntry{})
	cached := entry.(*mailTLSEntry)
	cached.Lock()
	defer cached.Unlock()
	if time.Since(cached.at) < 5*time.Minute {
		return cached.host, cached.on
	}
	cached.at = time.Now()
	res, err := s.Agent.Call(endpoint, "mail.tls", map[string]any{})
	if err != nil {
		return cached.host, cached.on
	}
	primary, _ := res["main"].(map[string]any)
	path, _ := primary["path"].(string)
	host := ""
	if covers, _ := primary["coversHostname"].(bool); covers {
		host, _ = res["hostname"].(string)
	} else if names, _ := primary["names"].([]any); len(names) > 0 {
		host, _ = names[0].(string)
	}
	cached.host, cached.on = host, path != ""
	return cached.host, cached.on
}

// issueMailHostnameCert queues a certificate for the mail hostname from the SSL/TLS settings' CA,
// for the server of ?node=. Another server is asked for its name first, so that what is missing
// is said at once and not by a failed job.
func (s *Server) issueMailHostnameCert(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	c, ok := s.serverFor(w, r, "mail.tls", nil)
	if !ok {
		return
	}
	var node int64 // 0: the panel's own
	if !c.local {
		node = c.id
		host, valid, err := worker.ServerCertificate(s.Store, s.Agent, node)
		if err != nil {
			writeError(w, 409, "not_ready", err.Error())
			return
		}
		if valid {
			writeJSON(w, 200, map[string]any{"queued": false, "hostname": host})
			return
		}
	}
	queued, err := worker.QueueHostnameCertificate(s.Store, node)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if !queued {
		writeError(w, 409, "busy", "A hostname certificate is already being issued")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "ssl.hostname", "mail", "tls", onNode(r, nil))
	writeJSON(w, 202, map[string]any{"queued": true})
}

// getMailTLS returns the certificates the mail services use (admin).
func (s *Server) getMailTLS(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if result, ok := s.chosenCall(w, r, "mail.tls", map[string]any{}); ok {
		writeJSON(w, 200, result)
	}
}
