// Jobs on mail domains, mailboxes, forwarders, lists and mail settings.

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"otonopanel/v3/internal/store"
)

// jobMailList writes or removes a mailing list.
func (w *Worker) jobMailList(j *job) {
	var endpoint string
	agentPayload := map[string]any{"address": j.payload.Source, "remove": true}
	if !j.payload.Remove {
		var address, owner, policy, replyTo, prefix string
		if err := w.Store.DB.QueryRow(`SELECT l.address,l.owner_email,l.post_policy,l.reply_to,l.subject_prefix,n.endpoint FROM mailing_lists l JOIN accounts a ON a.id=l.account_id JOIN nodes n ON n.id=a.node_id WHERE l.id=?`, j.payload.ListID).Scan(&address, &owner, &policy, &replyTo, &prefix, &endpoint); err != nil {
			j.finish("completed", "list no longer exists")
			return
		}
		members := []string{}
		rows, err := w.Store.DB.Query("SELECT email FROM mailing_list_members WHERE list_id=? ORDER BY email", j.payload.ListID)
		if err != nil {
			j.fail(err.Error())
			return
		} // never push an empty member list by mistake
		for rows.Next() {
			var email string
			if rows.Scan(&email) == nil {
				members = append(members, email)
			}
		}
		rows.Close()
		agentPayload = map[string]any{"address": address, "owner": owner, "policy": policy, "replyTo": replyTo, "prefix": prefix, "members": members}
	} else {
		// The list row is gone; its mail domain still names the node.
		_ = w.Store.DB.QueryRow(`SELECT n.endpoint FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.domain=SUBSTRING_INDEX(?,'@',-1)`, j.payload.Source).Scan(&endpoint)
		if endpoint == "" {
			_ = w.Store.ControlEndpoint(&endpoint)
		}
	}
	if _, err := w.Agent.Call(endpoint, "mail.list", agentPayload); err != nil {
		if !j.payload.Remove {
			_, _ = w.Store.DB.Exec("UPDATE mailing_lists SET status='failed' WHERE id=?", j.payload.ListID)
		}
		j.fail(err.Error())
		return
	}
	if !j.payload.Remove {
		_, _ = w.Store.DB.Exec("UPDATE mailing_lists SET status='active' WHERE id=?", j.payload.ListID)
	}
	j.done()
}

// jobMailRouting sets where a domain's mail is delivered: here, elsewhere, or backup MX.
func (w *Worker) jobMailRouting(j *job) {
	var endpoint, domain, mode string
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint,m.domain,m.routing FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.id=?`, j.payload.MailDomainID).Scan(&endpoint, &domain, &mode); err != nil {
		j.fail(err.Error())
		return
	}
	// The stored mode wins: two quick changes queue two jobs, and the last one must stick.
	if _, err := w.Agent.Call(endpoint, "mail.routing", map[string]any{"domain": domain, "mode": mode}); err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}

// jobMailCleanup deletes old mail from one mailbox.
func (w *Worker) jobMailCleanup(j *job) {
	var endpoint, email string
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint,b.email FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=?`, j.payload.MailboxID).Scan(&endpoint, &email); err != nil {
		j.fail(err.Error())
		return
	}
	result, err := w.Agent.Call(endpoint, "mail.cleanup", map[string]any{"email": email, "days": j.payload.Days, "folder": j.payload.Folder})
	if err != nil {
		j.fail(err.Error())
		return
	}
	_ = w.Store.Audit(0, "system", "mail.cleanup.done", "mailbox", strconv.FormatInt(j.payload.MailboxID, 10), map[string]any{"email": email, "deleted": result["deleted"]})
	j.done()
}

// jobMailForwarder writes or removes a forwarder.
func (w *Worker) jobMailForwarder(j *job) {
	// The pipe forwarder's Unix user is the domain's account, read here, never from the job.
	var endpoint, source, destination, username string
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint,f.source,f.destination,a.username FROM mail_forwarders f JOIN mail_domains m ON m.id=f.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE f.id=?`, j.payload.ForwarderID).Scan(&endpoint, &source, &destination, &username); err != nil {
		if j.payload.ForwarderID > 0 {
			j.fail(err.Error())
			return
		}
		source, destination = j.payload.Source, j.payload.Destination
		// The forwarder's row is gone; its mail domain still names the server.
		_ = w.Store.DB.QueryRow(`SELECT n.endpoint FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.domain=SUBSTRING_INDEX(?,'@',-1)`, source).Scan(&endpoint)
		if endpoint == "" {
			_ = w.Store.ControlEndpoint(&endpoint)
		}
	}
	if endpoint == "" {
		j.fail("no node endpoint")
		return
	}
	// A job without a forwarder id carries the addresses itself: the row is already
	// deleted, so it is a removal.
	remove := j.payload.Remove || j.payload.ForwarderID == 0 && j.payload.Source != ""
	if !remove && strings.HasPrefix(destination, "|") && username == "" {
		j.fail("pipe forwarder without an account")
		return
	}
	if _, err := w.Agent.Call(endpoint, "mail.forwarder", map[string]any{"source": source, "destination": destination, "user": username, "remove": remove}); err != nil {
		if j.payload.ForwarderID > 0 {
			_, _ = w.Store.DB.Exec("UPDATE mail_forwarders SET status='failed' WHERE id=?", j.payload.ForwarderID)
		}
		j.fail(err.Error())
		return
	}
	if j.payload.ForwarderID > 0 {
		_, _ = w.Store.DB.Exec("UPDATE mail_forwarders SET status='active' WHERE id=?", j.payload.ForwarderID)
	}
	j.done()
}

// jobMailSieve installs a mailbox's filter and autoresponder script.
func (w *Worker) jobMailSieve(j *job) {
	var email, endpoint string
	if err := w.Store.DB.QueryRow(`SELECT b.email,n.endpoint FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=?`, j.payload.MailboxID).Scan(&email, &endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	if _, err := w.Agent.Call(endpoint, "mail.sieve", map[string]any{"email": email, "script": j.payload.Script}); err != nil {
		j.fail(err.Error())
		return
	}
	_, _ = w.Store.DB.Exec("UPDATE mail_autoresponders SET status='active' WHERE mailbox_id=?", j.payload.MailboxID)
	_, _ = w.Store.DB.Exec("UPDATE mail_filters SET status='active' WHERE mailbox_id=?", j.payload.MailboxID)
	j.done()
}

// jobMailScanners turns the spam and virus scanners on or off for the server.
func (w *Worker) jobMailScanners(j *job) {
	nodeID, endpoint := j.payload.NodeID, ""
	var err error
	if nodeID > 0 { // this server's own choice
		err = w.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=? AND status<>'joining'", nodeID).Scan(&endpoint)
	} else {
		_, endpoint, err = SettingServer(w.Store, "mail.scanners", "mail.scanners", nil)
	}
	if err != nil {
		j.fail(err.Error())
		return
	}
	call := map[string]any{"action": "set"}
	if j.payload.Spam != nil {
		call["spam"] = *j.payload.Spam
	}
	if j.payload.Antivirus != nil {
		call["antivirus"] = *j.payload.Antivirus
	}
	started, err := w.Agent.Call(endpoint, "mail.scanners", call)
	if err != nil {
		j.fail(err.Error())
		return
	}
	if nodeID == 0 {
		w.toOtherServers(j, "mail.scanners", "mail.scanners", call)
	} else if err := SaveOwn(w.Store, nodeID, "mail.scanners", "mail.scanners", call); err != nil {
		j.fail("The server took it, but the panel could not keep it as this server's own: " + err.Error())
		return
	}
	startTask, _ := started["task"].(map[string]any)
	startedAt := fmt.Sprint(startTask["started"])
	// The agent works in the background (packages, signatures, clamd start): wait
	// for it without holding up the job queue.
	w.background(j.finish, func() {
		deadline := time.Now().Add(40 * time.Minute)
		for time.Now().Before(deadline) {
			time.Sleep(5 * time.Second)
			status, err := w.Agent.Call(endpoint, "mail.scanners", map[string]any{"action": "status"})
			if err != nil {
				continue
			}
			task, _ := status["task"].(map[string]any)
			// The task state lives in the agent's memory: a restart loses it.
			if fmt.Sprint(task["started"]) != startedAt {
				j.fail("the agent restarted during the change; check the scanner state and start it again")
				return
			}
			if busy, _ := task["busy"].(bool); busy {
				continue
			}
			if msg, _ := task["error"].(string); msg != "" {
				j.fail(msg)
				return
			}
			j.done()
			return
		}
		j.fail("the mail scanner change did not finish within 40 minutes")
	})
}

// jobMailSecurity sets the spam and virus options of one mail domain.
func (w *Worker) jobMailSecurity(j *job) {
	var endpoint string
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.domain=?`, j.payload.Domain).Scan(&endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	if _, err := w.Agent.Call(endpoint, "mail.security", map[string]any{"domain": j.payload.Domain, "spamassassin": j.payload.Spamassassin, "greylisting": j.payload.Greylisting, "boxtrapper": j.payload.Boxtrapper, "mailscanner": j.payload.Mailscanner, "archiveAddress": j.payload.ArchiveAddress}); err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}

// jobMailDomain sets up a mail domain, then queues its DKIM, SPF and DMARC records.
func (w *Worker) jobMailDomain(j *job) {
	var domain, endpoint, routing string
	if err := w.Store.DB.QueryRow(`SELECT m.domain,n.endpoint,m.routing FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.id=?`, j.payload.MailDomainID).Scan(&domain, &endpoint, &routing); err != nil {
		j.fail(err.Error())
		return
	}
	w.sendMailOwners(endpoint) // before the domain can send: its owner is known on the server from the start
	if _, err := w.Agent.Call(endpoint, "mail.domain", map[string]any{"domain": domain, "routing": routing}); err != nil {
		_, _ = w.Store.DB.Exec("UPDATE mail_domains SET status='failed' WHERE id=?", j.payload.MailDomainID)
		j.fail(err.Error())
		return
	}
	_, _ = w.Store.DB.Exec("UPDATE mail_domains SET status='active' WHERE id=?", j.payload.MailDomainID)
	// DKIM, SPF and DMARC follow automatically (no separate step for the account).
	_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.auth','queued',?)`, fmt.Sprintf(`{"mailDomainId":%d}`, j.payload.MailDomainID))
	// A rebuilt node gets the domain's archive settings back.
	_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'mail.archive','queued',JSON_OBJECT('mailDomainId',domain_id) FROM mail_domain_archives WHERE domain_id=?`, j.payload.MailDomainID)
	w.queueSenderIPs(false)
	j.done()
}

// jobMailSenderIPs sets which address each account's mail is sent from.
func (w *Worker) jobMailSenderIPs(j *job) {
	if err := w.mailSenderIPs(); err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}

// jobMailAuth publishes a domain's DKIM, SPF and DMARC records.
func (w *Worker) jobMailAuth(j *job) {
	if err := w.mailAuth(j.payload.MailDomainID); err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}

// jobMailMailbox creates a mailbox or changes its password.
func (w *Worker) jobMailMailbox(j *job) {
	var email, endpoint, username, home string
	var quota int
	if err := w.Store.DB.QueryRow(`SELECT b.email,b.quota_mb,n.endpoint,a.username,a.home_dir FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=?`, j.payload.MailboxID).Scan(&email, &quota, &endpoint, &username, &home); err != nil {
		j.fail(err.Error())
		return
	}
	// username and homeDir: the maildir goes to ~/mail/<domain>/<local> (agent mail_home.go).
	if _, err := w.Agent.Call(endpoint, "mail.mailbox", map[string]any{"email": email, "password": j.payload.Password, "passwordHash": j.payload.PasswordHash, "quotaMb": quota, "username": username, "homeDir": home}); err != nil {
		_, _ = w.Store.DB.Exec("UPDATE mailboxes SET status='failed' WHERE id=?", j.payload.MailboxID)
		j.fail(err.Error())
		return
	}
	_, _ = w.Store.DB.Exec("UPDATE mailboxes SET status='active' WHERE id=?", j.payload.MailboxID)
	j.done()
}

// jobMailImport copies a mailbox from another server over IMAP.
func (w *Worker) jobMailImport(j *job) {
	w.background(j.finish, func() { w.mailImport(j.payload.MailboxID, j.raw, j.finish) })
}

// jobMailHomeMove moves a mailbox from /var/vmail into the account's home.
func (w *Worker) jobMailHomeMove(j *job) {
	var email, endpoint, username, home string
	if err := w.Store.DB.QueryRow(`SELECT b.email,n.endpoint,a.username,a.home_dir FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=? AND a.status='active'`, j.payload.MailboxID).Scan(&email, &endpoint, &username, &home); err != nil {
		j.done() // mailbox or account gone, or suspended: nothing to move now
		return
	}
	result, err := w.Agent.Call(endpoint, "mail.home.move", map[string]any{"email": email, "username": username, "homeDir": home})
	if err != nil {
		j.fail(err.Error())
		return
	}
	if moved, _ := result["moved"].(bool); moved {
		_ = w.Store.Audit(0, "system", "mail.home.moved", "mailbox", strconv.FormatInt(j.payload.MailboxID, 10), map[string]any{"email": email, "old": result["old"]})
	}
	j.done()
}

// jobMailMailboxDelete removes a mailbox, then its row.
func (w *Worker) jobMailMailboxDelete(j *job) {
	var email, endpoint string
	if err := w.Store.DB.QueryRow(`SELECT b.email,n.endpoint FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=?`, j.payload.MailboxID).Scan(&email, &endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	if _, err := w.Agent.Call(endpoint, "mail.mailbox.delete", map[string]any{"email": email}); err != nil {
		j.fail(err.Error())
		return
	}
	_, _ = w.Store.DB.Exec("DELETE FROM mailboxes WHERE id=?", j.payload.MailboxID)
	if err := w.forwarderWithoutCopy(email); err != nil {
		j.fail("the mailbox is deleted, but its forwarder still names it: " + err.Error())
		return
	}
	j.done()
}

// forwarderWithoutCopy takes a deleted mailbox out of its own forwarder ("a@d" to "a@d,x@y", as
// cpForwarders writes it): Postfix would tell every sender that the user is unknown.
func (w *Worker) forwarderWithoutCopy(email string) error {
	tx, err := w.Store.DB.Begin() // no changed row without its job
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec("UPDATE mail_forwarders SET destination=SUBSTRING(destination,CHAR_LENGTH(source)+2),status='pending' WHERE source=? AND LEFT(destination,CHAR_LENGTH(source)+1)=CONCAT(source,',')", email)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	if _, err := tx.Exec("INSERT INTO jobs(type,status,payload) SELECT 'mail.forwarder','queued',JSON_OBJECT('forwarderId',id) FROM mail_forwarders WHERE source=?", email); err != nil {
		return err
	}
	return tx.Commit()
}

// jobMailMailboxQuota changes a mailbox's size limit.
func (w *Worker) jobMailMailboxQuota(j *job) {
	var email, endpoint string
	if err := w.Store.DB.QueryRow(`SELECT b.email,n.endpoint FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=?`, j.payload.MailboxID).Scan(&email, &endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	quota := 0
	if j.payload.QuotaMB != nil {
		quota = int(*j.payload.QuotaMB)
	}
	if _, err := w.Agent.Call(endpoint, "mail.mailbox.quota", map[string]any{"email": email, "quotaMb": quota}); err != nil {
		j.fail(err.Error())
		return
	}
	_, _ = w.Store.DB.Exec("UPDATE mailboxes SET quota_mb=? WHERE id=?", quota, j.payload.MailboxID)
	j.done()
}

// jobMailTLS installs the certificate of the mail services.
func (w *Worker) jobMailTLS(j *job) {
	var endpoint string
	if err := w.Store.SettingEndpoint("mail.tls", nil, &endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	var raw map[string]any
	_ = json.Unmarshal(j.raw, &raw)
	if _, err := w.Agent.Call(endpoint, "mail.tls", map[string]any{"cert": fmt.Sprint(raw["cert"]), "key": fmt.Sprint(raw["key"])}); err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}

// queueSenderIPs queues a rebuild of the sender address maps after a change to mail domains
// or account addresses. While the setting is off there is nothing to rebuild, except when the
// setting itself changed (force). One queued run covers every change before it starts.
func (w *Worker) queueSenderIPs(force bool) {
	QueueSenderIPs(w.Store.DB, force || w.Store.TweakBool("mail.send_from_account_ip"))
}

// QueueSenderIPs is queueSenderIPs for the API (the setting's save handler).
func QueueSenderIPs(db *sql.DB, want bool) {
	if !want {
		return
	}
	if _, err := db.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'mail.senderips','queued','{}' FROM DUAL
		WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE type='mail.senderips' AND status='queued')`); err != nil {
		log.Printf("queue mail.senderips: %v", err)
	}
}

// mailSenderIPs sends each node the full list of its mail domains and their accounts'
// addresses; the agent keeps those that are addresses of that server.
func (w *Worker) mailSenderIPs() error {
	enabled := w.Store.TweakBool("mail.send_from_account_ip")
	nodes, err := w.Store.DB.Query("SELECT id,endpoint FROM nodes WHERE status<>'joining' AND role<>'dns' AND replaced_by IS NULL")
	if err != nil {
		return err
	}
	type node struct {
		id       int64
		endpoint string
	}
	var list []node
	for nodes.Next() {
		var n node
		if nodes.Scan(&n.id, &n.endpoint) == nil {
			list = append(list, n)
		}
	}
	nodes.Close()
	var errs []string
	for _, n := range list {
		entries := []map[string]any{}
		if enabled {
			rows, err := w.Store.DB.Query(`SELECT m.domain,a.ip_address FROM mail_domains m JOIN accounts a ON a.id=m.account_id
				WHERE a.node_id=? AND a.ip_address<>'' AND a.status<>'terminated'`, n.id)
			if err != nil {
				return err
			}
			for rows.Next() {
				var d, ip string
				if rows.Scan(&d, &ip) == nil {
					entries = append(entries, map[string]any{"domain": d, "ip": ip})
				}
			}
			rows.Close()
		}
		result, err := w.Agent.Call(n.endpoint, "mail.senderips", map[string]any{"enabled": enabled, "entries": entries})
		if err != nil {
			errs = append(errs, n.endpoint+": "+err.Error())
			continue
		}
		_ = w.Store.Audit(0, "system", "mail.senderips", "node", strconv.FormatInt(n.id, 10), map[string]any{"enabled": enabled, "domains": result["domains"], "addresses": result["addresses"], "notOnServer": result["skipped"]})
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// mailAuth publishes DKIM (key kept by the agent once made), SPF (only when the zone has
// none) and DMARC for a mail domain whose DNS zone is on this panel. Without a zone there is
// nothing to publish: the records are then the domain owner's to set elsewhere.
func (w *Worker) mailAuth(mailDomainID int64) error {
	var domain, endpoint string
	var accountID int64
	if err := w.Store.DB.QueryRow(`SELECT m.domain,a.id,n.endpoint FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.id=?`, mailDomainID).Scan(&domain, &accountID, &endpoint); err != nil {
		return err
	}
	var zoneID int64
	if err := w.Store.DB.QueryRow("SELECT id FROM dns_zones WHERE account_id=? AND domain=?", accountID, domain).Scan(&zoneID); err != nil {
		return nil
	}
	// Tweak settings decide which of DKIM, SPF and DMARC new mail domains get.
	var record string
	if w.Store.TweakBool("mail.dkim_new_domains") {
		result, err := w.Agent.Call(endpoint, "mail.dkim", map[string]any{"domain": domain})
		if err != nil {
			return fmt.Errorf("DKIM: %w", err)
		}
		record, _ = result["record"].(string)
		if record == "" {
			return errors.New("DKIM key generated without TXT record")
		}
	}
	upsert := func(name, typ, content string) {
		var existing int64
		_ = w.Store.DB.QueryRow("SELECT id FROM dns_records WHERE zone_id=? AND name=? AND type=?", zoneID, name, typ).Scan(&existing)
		if existing > 0 {
			_, _ = w.Store.DB.Exec("UPDATE dns_records SET content=?,ttl=? WHERE id=?", content, store.DefaultDNSTTL, existing)
		} else {
			_, _ = w.Store.DB.Exec("INSERT INTO dns_records(zone_id,name,type,content,ttl) VALUES (?,?,?,?,?)", zoneID, name, typ, content, store.DefaultDNSTTL)
		}
	}
	if record != "" {
		upsert("otono._domainkey", "TXT", record)
	}
	var spf, dmarc int
	_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM dns_records WHERE zone_id=? AND type='TXT' AND content LIKE 'v=spf1%'", zoneID).Scan(&spf)
	if spf == 0 && w.Store.TweakBool("dns.spf_new_zones") {
		upsert("@", "TXT", "v=spf1 a mx ~all")
	}
	// An existing DMARC policy is the owner's choice and stays.
	_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM dns_records WHERE zone_id=? AND name='_dmarc' AND type='TXT'", zoneID).Scan(&dmarc)
	if dmarc == 0 && w.Store.TweakBool("mail.dmarc_new_domains") {
		upsert("_dmarc", "TXT", "v=DMARC1; p="+w.Store.TweakString("mail.dmarc_policy")+"; rua=mailto:postmaster@"+domain)
	}
	_, _ = w.Store.DB.Exec("UPDATE dns_zones SET serial=serial+1,status='pending' WHERE id=?", zoneID)
	_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','queued',?)`, fmt.Sprintf(`{"zoneId":%d}`, zoneID))
	return nil
}

// ensureMailDomains makes every domain of an active account (accountID 0: of every active
// account) a mail domain, as cPanel does: the account can create mailboxes on any of its
// domains without a separate step. New rows get a mail.domain job, which also adds DKIM,
// SPF and DMARC (mail.auth). Routing starts as "local"; Email Routing changes it for a
// domain whose mail is hosted elsewhere. Deleting a domain keeps its mail domain and
// mailboxes: mail is never deleted as a side effect.
func (w *Worker) ensureMailDomains(accountID int64) {
	if _, err := w.Store.DB.Exec(`INSERT IGNORE INTO mail_domains(account_id,domain,status)
		SELECT s.account_id,s.domain,'pending' FROM sites s JOIN accounts a ON a.id=s.account_id
		WHERE a.status='active' AND (?=0 OR s.account_id=?) AND s.status='active'
		AND NOT EXISTS (SELECT 1 FROM mail_domains m WHERE m.domain=s.domain)`, accountID, accountID); err != nil {
		log.Printf("mail domains: %v", err)
		return
	}
	_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload)
		SELECT 'mail.domain','queued',JSON_OBJECT('mailDomainId',m.id,'domain',m.domain) FROM mail_domains m JOIN accounts a ON a.id=m.account_id
		WHERE m.status='pending' AND a.status='active' AND (?=0 OR m.account_id=?)
		AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.type='mail.domain' AND JSON_VALUE(j.payload,'$.mailDomainId')=m.id
			AND (j.status IN ('queued','running') OR (j.status='failed' AND j.finished_at > UTC_TIMESTAMP() - INTERVAL 1 HOUR)))`, accountID, accountID)
}
