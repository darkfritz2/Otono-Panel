// Jobs of the email tools (docs/EMAIL_TOOLS.md).

package worker

import "otonopanel/v3/internal/security"

// jobMailArchive sets a domain's mail archive on the server and makes its mailbox if it is new.
func (w *Worker) jobMailArchive(j *job) {
	var endpoint, domain, email, status, username, home string
	var incoming, outgoing, internal bool
	var days, quota int
	var mailboxID int64
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint,m.domain,x.incoming,x.outgoing,x.internal,x.keep_days,b.id,b.email,b.status,b.quota_mb,a.username,a.home_dir
		FROM mail_domain_archives x JOIN mail_domains m ON m.id=x.domain_id JOIN mailboxes b ON b.id=x.mailbox_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id
		WHERE x.domain_id=?`, j.payload.MailDomainID).Scan(&endpoint, &domain, &incoming, &outgoing, &internal, &days, &mailboxID, &email, &status, &quota, &username, &home); err != nil {
		j.finish("completed", "the archive no longer exists")
		return
	}
	// The settings first: they keep the mailbox out of Postfix's list, so nobody can mail it.
	if _, err := w.Agent.Call(endpoint, "mail.archive", map[string]any{"domain": domain, "incoming": incoming, "outgoing": outgoing, "internal": internal, "days": days}); err != nil {
		j.fail(err.Error())
		return
	}
	if status == "pending" || status == "failed" {
		// Nobody knows this password: the owner opens the archive from the panel, or sets one there.
		hash, err := security.SHA512Crypt(security.RandomToken(24))
		if err == nil {
			_, err = w.Agent.Call(endpoint, "mail.mailbox", map[string]any{"email": email, "passwordHash": hash, "quotaMb": quota, "username": username, "homeDir": home})
		}
		if err != nil {
			_, _ = w.Store.DB.Exec("UPDATE mailboxes SET status='failed' WHERE id=?", mailboxID)
			j.fail(err.Error())
			return
		}
		_, _ = w.Store.DB.Exec("UPDATE mailboxes SET status='active' WHERE id=?", mailboxID)
	}
	j.done()
}
