package api

// A domain's own mail archive (docs/EMAIL_TOOLS.md): settings per mail domain. The copies are in
// an ordinary mailbox of the account, mail-archive@<domain>.

import (
	"database/sql"
	"net/http"

	"otonopanel/v3/internal/security"
)

const (
	mailArchiveLocal = "mail-archive"
	mailArchiveMinMB = 50
)

// listMailArchives: GET /api/mail/archives lists the caller's mail domains with their archive.
func (s *Server) listMailArchives(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "email_archiving")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT m.id,m.account_id,m.domain,n.endpoint,x.mailbox_id,x.incoming,x.outgoing,x.internal,x.keep_days,b.quota_mb,b.status
		FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id
		LEFT JOIN mail_domain_archives x ON x.domain_id=m.id LEFT JOIN mailboxes b ON b.id=x.mailbox_id
		WHERE (?=0 OR m.account_id=?) ORDER BY m.domain`, scope, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	failed := map[string]map[string]any{} // by node
	for rows.Next() {
		var id, account int64
		var domain, endpoint string
		var mailbox, days, quota sql.NullInt64
		var incoming, outgoing, internal sql.NullBool
		var status sql.NullString
		if rows.Scan(&id, &account, &domain, &endpoint, &mailbox, &incoming, &outgoing, &internal, &days, &quota, &status) != nil {
			continue
		}
		item := map[string]any{"id": id, "accountId": account, "domain": domain}
		if mailbox.Valid {
			if failed[endpoint] == nil {
				failed[endpoint] = map[string]any{}
				if result, err := s.Agent.Call(endpoint, "mail.archive", map[string]any{"status": true}); err == nil {
					if list, ok := result["failed"].(map[string]any); ok {
						failed[endpoint] = list
					}
				}
			}
			problem, _ := failed[endpoint][domain].(string)
			item["archive"] = map[string]any{"mailboxId": mailbox.Int64, "email": mailArchiveLocal + "@" + domain, "status": status.String,
				"incoming": incoming.Bool, "outgoing": outgoing.Bool, "internal": internal.Bool, "days": days.Int64, "quotaMb": quota.Int64, "problem": problem}
		}
		items = append(items, item)
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// setMailArchive: PUT /api/mail/domains/{id}/archive {incoming, outgoing, internal, days, quotaMb}.
// The first call makes the archive mailbox, of quotaMb; later ones leave its size alone.
func (s *Server) setMailArchive(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "email_archiving")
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
		Incoming bool `json:"incoming"`
		Outgoing bool `json:"outgoing"`
		Internal bool `json:"internal"`
		Days     int  `json:"days"`
		QuotaMB  int  `json:"quotaMb"`
		// UseExisting: a mailbox of the archive's name becomes the archive (a restored backup).
		UseExisting bool `json:"useExisting"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Days < 1 || body.Days > 3650 {
		writeError(w, 400, "validation_failed", "Keep the mail for 1 to 3650 days")
		return
	}
	var domain string
	var account int64
	if err := s.Store.DB.QueryRow("SELECT domain,account_id FROM mail_domains WHERE id=?", id).Scan(&domain, &account); err != nil {
		writeError(w, 404, "not_found", "Mail domain not found")
		return
	}
	email := mailArchiveLocal + "@" + domain
	var mailbox int64
	var status string
	var quota, archives int
	err := s.Store.DB.QueryRow("SELECT id,status,quota_mb,(SELECT COUNT(*) FROM mail_domain_archives x WHERE x.mailbox_id=b.id) FROM mailboxes b WHERE email=?", email).Scan(&mailbox, &status, &quota, &archives)
	if err != nil && err != sql.ErrNoRows {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if status == "deleting" {
		writeError(w, 409, "conflict", "The old archive mailbox is still being deleted: try again in a minute")
		return
	}
	created := err == sql.ErrNoRows
	if !created && archives == 0 {
		// An ordinary mailbox: as an archive it takes no more mail and old mail in it is deleted.
		if quota < mailArchiveMinMB {
			writeError(w, 400, "validation_failed", "Give the mailbox "+email+" a size of at least 50 MB first")
			return
		}
		if !body.UseExisting {
			writeError(w, 409, "mailbox_exists", "The mailbox "+email+" exists already")
			return
		}
	}
	if created {
		if !body.Incoming && !body.Outgoing && !body.Internal {
			writeError(w, 400, "validation_failed", "Choose which mail to keep")
			return
		}
		// Always a limit: an archive without one would take the space the mailboxes need.
		if body.QuotaMB < mailArchiveMinMB || body.QuotaMB > 10<<20 {
			writeError(w, 400, "validation_failed", "Give the archive a size of at least 50 MB")
			return
		}
		if !s.mailQuotaFits(w, account, 0, body.QuotaMB) || !s.underLimit(w, "max_email", mailboxCountQuery, id) {
			return
		}
		var taken int
		_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM mail_forwarders WHERE source=?", email).Scan(&taken)
		if taken > 0 || s.isMailingList(email) {
			writeError(w, 409, "conflict", email+" is a forwarder or a mailing list: remove it first")
			return
		}
		res, err := s.Store.DB.Exec(`INSERT INTO mailboxes(domain_id,email,local_part,quota_mb,status) VALUES (?,?,?,?,'pending')`, id, email, mailArchiveLocal, body.QuotaMB)
		if err != nil {
			writeError(w, 409, "conflict", "The archive mailbox exists")
			return
		}
		mailbox, _ = res.LastInsertId()
	}
	if _, err := s.Store.DB.Exec(`INSERT INTO mail_domain_archives(domain_id,mailbox_id,incoming,outgoing,internal,keep_days) VALUES (?,?,?,?,?,?)
		ON DUPLICATE KEY UPDATE mailbox_id=VALUES(mailbox_id),incoming=VALUES(incoming),outgoing=VALUES(outgoing),internal=VALUES(internal),keep_days=VALUES(keep_days)`,
		id, mailbox, body.Incoming, body.Outgoing, body.Internal, body.Days); err != nil || s.queueJob("mail.archive", map[string]any{"mailDomainId": id}) == 0 {
		if created {
			_, _ = s.Store.DB.Exec("DELETE FROM mailboxes WHERE id=?", mailbox)
		}
		writeError(w, 500, "internal_error", "The archive could not be saved")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.archive.set", "mail_domain", security.Itoa(id), map[string]any{"domain": domain, "incoming": body.Incoming, "outgoing": body.Outgoing, "internal": body.Internal, "days": body.Days})
	writeJSON(w, 202, map[string]any{"email": email, "mailboxId": mailbox})
}
