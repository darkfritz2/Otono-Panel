// Jobs on a whole account: create, suspend, terminate, move, limits.

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"

	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/webpages"
)

// jobAccountState suspends, unsuspends or terminates an account.
func (w *Worker) jobAccountState(j *job) {
	var endpoint, username, home, domain, status string
	err := w.Store.DB.QueryRow(`SELECT n.endpoint,a.username,a.home_dir,a.domain,a.status FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, j.payload.AccountID).Scan(&endpoint, &username, &home, &domain, &status)
	if errors.Is(err, sql.ErrNoRows) {
		j.finish("completed", "account already deleted")
		return
	}
	if err != nil {
		j.fail(err.Error())
		return
	}
	var moving int
	// account.convert counts for both sides: the new account's job runs in the source's turn.
	err = w.Store.DB.QueryRow(`SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running') AND ((type='account.move' AND JSON_VALUE(payload,'$.accountId')=?)
			OR (type='account.convert' AND JSON_VALUE(payload,'$.newAccountId')=?))`, j.payload.AccountID, j.payload.AccountID).Scan(&moving)
	if err == nil && moving == 0 && j.kind == "account.terminate" {
		// A conversion that failed after the rows moved: the new account holds the moved
		// mail, databases and sites; terminating it would purge them. Retry the job first.
		// shortcut: no override, add one if a conversion can fail for good after its rows moved.
		err = w.Store.DB.QueryRow(`SELECT COUNT(*) FROM jobs j JOIN sites s ON s.id=JSON_VALUE(j.payload,'$.siteId') AND s.account_id=?
				WHERE j.type='account.convert' AND j.status='failed' AND JSON_VALUE(j.payload,'$.newAccountId')=?
				AND NOT EXISTS (SELECT 1 FROM jobs k WHERE k.type='account.convert' AND k.id>j.id AND k.status='completed' AND JSON_VALUE(k.payload,'$.newAccountId')=?)`,
			j.payload.AccountID, j.payload.AccountID, j.payload.AccountID).Scan(&moving)
	}
	if err != nil || moving > 0 {
		// The move holds the account frozen; changing its state now would undo that.
		// Only undo a pending status set by the API; WHMCS jobs set none.
		if restore := j.payload.PreviousStatus; restore != "" && (status == "suspending" || status == "unsuspending" || status == "terminating") {
			_, _ = w.Store.DB.Exec("UPDATE accounts SET status=? WHERE id=?", restore, j.payload.AccountID)
		}
		if err != nil {
			j.fail("cannot check for a running move: " + err.Error())
			return
		}
		j.fail("the account is being moved or converted; try again when that job has finished")
		return
	}
	op := j.kind
	agentPayload := map[string]any{"username": username, "homeDir": home, "domain": domain}
	var keep struct{ KeepDNS, KeepHome, Quiet bool }
	_ = json.Unmarshal(j.raw, &keep)
	if j.kind == "account.suspend" {
		// Their logins are blocked and their mail is kept until the unsuspend.
		mailDomains := []string{}
		rows, err := w.Store.DB.Query("SELECT domain FROM mail_domains WHERE account_id=?", j.payload.AccountID)
		if err != nil {
			restore := j.payload.PreviousStatus
			if restore == "" {
				restore = status
			}
			_, _ = w.Store.DB.Exec("UPDATE accounts SET status=? WHERE id=?", restore, j.payload.AccountID)
			j.fail("mail domains: " + err.Error())
			return
		}
		for rows.Next() {
			var d string
			if rows.Scan(&d) == nil {
				mailDomains = append(mailDomains, d)
			}
		}
		rows.Close()
		agentPayload["mailDomains"] = mailDomains
	}
	if j.kind == "account.terminate" {
		if keep.KeepHome {
			op = "account.terminate.keephome" // refused by an agent that would delete the home
		}
		// First: without the account nothing would know of the copy on its old server any more.
		listErr := w.cleanOldCopy(j.payload.AccountID)
		if listErr == nil {
			listErr = w.removeLeftovers(j.payload.AccountID, 0)
		}
		if listErr == nil {
			listErr = w.addTerminateScope(agentPayload, j.payload.AccountID, domain, keep.KeepDNS, keep.KeepHome)
		}
		if listErr == nil && !keep.KeepDNS {
			listErr = w.removeZonesElsewhere(j.payload.AccountID)
		}
		if listErr != nil {
			restore := j.payload.PreviousStatus
			if restore == "" {
				restore = status
			}
			_, _ = w.Store.DB.Exec("UPDATE accounts SET status=? WHERE id=?", restore, j.payload.AccountID)
			j.fail("the account is still there: " + listErr.Error())
			return
		}
	}
	people, peopleErr := w.accountPeople(j.payload.AccountID)
	var result map[string]any
	// Its server was replaced and does not answer: only the panel's records are left to delete.
	gone := j.kind == "account.terminate" && w.serverGone(j.payload.AccountID)
	if gone {
		endpoint = ""
	} else {
		result, err = w.Agent.Call(endpoint, op, agentPayload)
	}
	if err != nil {
		restore := j.payload.PreviousStatus
		if restore == "" {
			restore = status // a job queued without it changed no status, so "active" could be wrong
		}
		if j.kind == "account.terminate" {
			// A failed or timed-out terminate may have removed part of the account (or still be
			// running on the agent): never mark it active again. Terminate can be retried from failed.
			restore = "failed"
			_ = w.endPMA(people)
		}
		_, _ = w.Store.DB.Exec("UPDATE accounts SET status=? WHERE id=?", restore, j.payload.AccountID)
		j.fail(err.Error())
		return
	}
	action := map[string]string{"account.suspend": "lock", "account.unsuspend": "unlock", "account.terminate": "forget"}[j.kind]
	var lockJob int64
	if !gone {
		lockJob = w.queueDatabaseLocks(j.payload.AccountID, action)
	}
	switch j.kind {
	case "account.suspend":
		_, _ = w.Store.DB.Exec("UPDATE accounts SET status='suspended', suspended_at=UTC_TIMESTAMP(3) WHERE id=?", j.payload.AccountID)
		_, _ = w.Store.DB.Exec("UPDATE sites SET status='suspended' WHERE account_id=?", j.payload.AccountID)
	case "account.unsuspend":
		_, _ = w.Store.DB.Exec("UPDATE accounts SET status='active', suspended_at=NULL, suspend_reason='', prevent_unsuspend=0 WHERE id=?", j.payload.AccountID)
		_, _ = w.Store.DB.Exec("UPDATE sites SET status='active' WHERE account_id=?", j.payload.AccountID)
		// site.apply skips suspended accounts, so changes made meanwhile are applied now.
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',CONCAT('{"siteId":',id,'}') FROM sites WHERE account_id=?`, j.payload.AccountID)
	case "account.terminate":
		if result == nil {
			result = map[string]any{}
		}
		w.removeTerminatedRecords(endpoint, j.payload.AccountID, username, domain, keep.KeepDNS, result)
	}
	note := ""
	if j.kind != "account.unsuspend" {
		// After the new status: a phpMyAdmin that opens now is refused (api mayKeepPMA).
		if peopleErr != nil {
			note = "phpMyAdmin may stay open for an hour: " + peopleErr.Error()
		} else {
			note = w.endPMA(people)
		}
	}
	if gone {
		note = strings.TrimPrefix(note+"; its server is gone: only the panel's records were deleted", "; ")
	} else if text := w.databaseLocksNow(endpoint, j.payload.AccountID, action, lockJob); text != "" {
		note = strings.TrimPrefix(note+"; "+text, "; ")
	}
	_ = w.Store.Audit(0, "system", j.kind+".applied", "account", strconv.FormatInt(j.payload.AccountID, 10), result)
	if keep.Quiet { // a step of a rename: the owner has nothing to do about it
		j.finish("completed", note)
		return
	}
	if j.kind == "account.suspend" {
		// Last: the account is suspended even when its sites cannot show the page.
		if err := w.pushSuspendedPage("all", j.payload.AccountID, 0); err != nil {
			note = strings.TrimPrefix(note+"; ", "; ") + "suspended; " + err.Error()
		}
	}
	switch j.kind {
	case "account.suspend":
		notify.AccountOwner(w.Store.DB, "account_suspended", j.payload.AccountID, "Your hosting account "+domain+" was suspended", "The hosting account "+domain+" has been suspended. Contact your provider for details.")
	case "account.unsuspend":
		notify.AccountOwner(w.Store.DB, "account_suspended", j.payload.AccountID, "Your hosting account "+domain+" is active again", "The hosting account "+domain+" has been unsuspended.")
		// Mailboxes skipped while suspended move now; one already in the home is a no-op.
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'mail.home.move','queued',JSON_OBJECT('mailboxId',b.id)
				FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=?`, j.payload.AccountID)
	case "account.terminate":
		notify.Admin(w.Store.DB, "account_terminated", "account "+username+" terminated", "Account "+username+" ("+domain+") was terminated.")
	}
	j.finish("completed", note)
}

// serverGone reports whether an account is on a server that was replaced and does not answer.
func (w *Worker) serverGone(accountID int64) bool {
	var endpoint string
	if w.Store.DB.QueryRow("SELECT n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND n.replaced_by IS NOT NULL AND n.is_local=0 AND n.status='offline'", accountID).Scan(&endpoint) != nil {
		return false
	}
	_, err := w.Agent.Call(endpoint, "node.ping", map[string]any{})
	return err != nil
}

// addTerminateScope adds to the agent's payload the sites and zones that go with the account
// and what must stay.
func (w *Worker) addTerminateScope(agentPayload map[string]any, accountID int64, domain string, keepDNS, keepHome bool) error {
	// A list that cannot be read stops the job before anything is removed: the rows go
	// afterwards, and with them the only record of a site or zone left behind.
	var listErr error
	list := func(query string) []string {
		out := []string{}
		rows, err := w.Store.DB.Query(query, accountID)
		if err != nil {
			listErr = err
			return out
		}
		defer rows.Close()
		for rows.Next() {
			var d string
			if err := rows.Scan(&d); err != nil {
				listErr = err
				return out
			}
			out = append(out, d)
		}
		if err := rows.Err(); err != nil {
			listErr = err
		}
		return out
	}
	agentPayload["domains"] = list("SELECT domain FROM sites WHERE account_id=?")
	// Only zones this account owns: a site row can name a domain whose zone belongs to someone else.
	agentPayload["zones"] = list("SELECT domain FROM dns_zones WHERE account_id=?")
	// The agent removes the vhost, certificate and zone of the account's own domain. An
	// account whose conversion failed before its rows moved (convert.go) has that domain
	// still served by the source account: leave it alone.
	var foreign int
	if err := w.Store.DB.QueryRow("SELECT (SELECT COUNT(*) FROM sites WHERE domain=? AND account_id<>?)+(SELECT COUNT(*) FROM dns_zones WHERE domain=? AND account_id<>?)", domain, accountID, domain, accountID).Scan(&foreign); err != nil {
		listErr = err
	}
	if foreign > 0 {
		agentPayload["domain"] = ""
	}
	// A zone an earlier run kept has no account any more: running terminate again spares it.
	var kept int
	if err := w.Store.DB.QueryRow("SELECT COUNT(*) FROM dns_zones WHERE domain=? AND account_id IS NULL", domain).Scan(&kept); err != nil {
		listErr = err
	}
	if keepDNS {
		agentPayload["zones"] = []string{}
	}
	agentPayload["keepZone"], agentPayload["keepHome"] = keepDNS || kept > 0, keepHome
	return listErr
}

// removeZonesElsewhere removes an account's zones that are on another server than the account: they
// stay behind when it moves without them (transfer.go), and its own server does not know of them.
func (w *Worker) removeZonesElsewhere(accountID int64) error {
	rows, err := w.Store.DB.Query("SELECT z.domain,n.endpoint,n.name FROM dns_zones z JOIN accounts a ON a.id=z.account_id JOIN nodes n ON n.id=z.node_id WHERE a.id=? AND z.node_id<>a.node_id", accountID)
	if err != nil {
		return err
	}
	zones := [][3]string{}
	for rows.Next() {
		var z [3]string
		if err := rows.Scan(&z[0], &z[1], &z[2]); err != nil {
			rows.Close()
			return err
		}
		zones = append(zones, z)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, z := range zones {
		if _, err := w.Agent.Call(z[1], "dns.remove", map[string]any{"domain": z[0]}); err != nil {
			return fmt.Errorf("DNS zone %s on %s: %w (or keep the DNS zones)", z[0], z[2], err)
		}
	}
	return nil
}

// removeTerminatedRecords cleans up the services and panel rows of an account the agent has
// removed, and notes in result what is left.
func (w *Worker) removeTerminatedRecords(endpoint string, accountID int64, username, domain string, keepDNS bool, result map[string]any) {
	result["domain"] = domain
	clean := true
	if keepDNS { // before the account row goes: its zones would go with it
		if _, err := w.Store.DB.Exec("UPDATE dns_zones SET account_id=NULL WHERE account_id=?", accountID); err != nil {
			result["cleanupErrors"], clean = []string{"keep DNS zones: " + err.Error()}, false
		}
	}
	if errs := w.terminateServices(endpoint, accountID); len(errs) > 0 {
		result["cleanupErrors"] = errs
		clean = false
	}
	// The account's backups stay for retention (backup.retention removes them, and the
	// restic repository with the last one). They say whose they were; backups in the
	// home went with it.
	_, _ = w.Store.DB.Exec("UPDATE backups SET username=?, domain=?, former_account_id=account_id WHERE account_id=?", username, domain, accountID)
	_, _ = w.Store.DB.Exec("DELETE FROM backups WHERE account_id=? AND type='home'", accountID)
	// A backup that never finished has nothing to restore: it goes rather than stay listed
	// forever (retention takes only completed snapshots).
	_, _ = w.Store.DB.Exec("DELETE FROM backups WHERE account_id=? AND status<>'completed'", accountID)
	// Delete the rows only when nothing is left on the server: a kept row is how
	// terminate finds a leftover database, FTP login or mail domain on the next run.
	deleted := false
	for attempt := 0; clean && attempt < 2 && !deleted; attempt++ { // retry once: the cascade can deadlock
		if err := w.deleteAccountRecords(accountID); err != nil {
			log.Printf("account %d: delete records: %v", accountID, err)
		} else {
			deleted = true
		}
	}
	result["deleted"] = deleted
	if !deleted {
		// Keep the row marked terminated; terminate can be run again to finish.
		_, _ = w.Store.DB.Exec("UPDATE accounts SET status='terminated', terminated_at=UTC_TIMESTAMP(3) WHERE id=?", accountID)
		_, _ = w.Store.DB.Exec("UPDATE sites SET status='terminated' WHERE account_id=?", accountID)
		_, _ = w.Store.DB.Exec("UPDATE dns_zones SET status='terminated' WHERE account_id=?", accountID)
	}
}

// jobAccountPackage moves an account to another package and applies its limits.
func (w *Worker) jobAccountPackage(j *job) {
	var endpoint, username, home, packageName string
	var diskMB, bandwidthMB, inodes int64
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint,a.username,a.home_dir,p.name,p.disk_mb,p.bandwidth_mb,p.max_inodes FROM accounts a JOIN nodes n ON n.id=a.node_id JOIN packages p ON p.id=? WHERE a.id=?`, j.payload.PackageID, j.payload.AccountID).Scan(&endpoint, &username, &home, &packageName, &diskMB, &bandwidthMB, &inodes); err != nil {
		j.fail(err.Error())
		return
	}
	result, err := w.Agent.Call(endpoint, "account.limits", map[string]any{"username": username, "homeDir": home, "diskMb": diskMB, "bandwidthMb": bandwidthMB, "inodes": inodes, "package": packageName})
	if err != nil {
		j.fail(err.Error())
		return
	}
	enforced := true
	if value, ok := result["quotaEnforced"].(bool); ok {
		enforced = value
	}
	note, _ := result["quotaWarning"].(string)
	_, _ = w.Store.DB.Exec("UPDATE accounts SET package_id=?, quota_override_mb=NULL, quota_enforced=?, quota_note=? WHERE id=?", j.payload.PackageID, enforced, note, j.payload.AccountID)
	w.Store.QueuePHPSiteApply(j.payload.AccountID)
	if w.FeaturesChanged != nil { // the new package may have another feature list
		w.FeaturesChanged()
	}
	// The package change is already saved; a limits failure is reported, not a failed change.
	if err := w.applyResources(j.payload.AccountID, true); err != nil {
		_ = w.Store.Audit(0, "system", "account.resources.failed", "account", strconv.FormatInt(j.payload.AccountID, 10), map[string]any{"error": err.Error()})
		j.finish("completed", "package changed; resource limits not applied: "+err.Error())
		return
	}
	j.done()
}

// jobAccountMove starts moving a home to another disk; pollMoves finishes the job.
func (w *Worker) jobAccountMove(j *job) {
	var endpoint, username, from, status string
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint,a.username,a.home_dir,a.status FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, j.payload.AccountID).Scan(&endpoint, &username, &from, &status); err != nil {
		j.fail(err.Error())
		return
	}
	if status != "suspended" {
		j.fail("suspend the account before moving it")
		return
	}
	ftp := []map[string]any{}
	if rows, err := w.Store.DB.Query("SELECT username,home_dir FROM ftp_accounts WHERE account_id=?", j.payload.AccountID); err == nil {
		for rows.Next() {
			var login, home string
			if rows.Scan(&login, &home) == nil {
				ftp = append(ftp, map[string]any{"login": login, "home": home})
			}
		}
		rows.Close()
	}
	if _, err := w.Agent.Call(endpoint, "account.move", map[string]any{"username": username, "homeDir": from, "base": j.payload.Base, "ftp": ftp}); err != nil {
		j.fail(err.Error())
		return
	}
	// The copy runs on the agent; the job stays running and pollMoves completes it.
}

// jobAccountResources applies the CPU, memory and I/O limits.
func (w *Worker) jobAccountResources(j *job) {
	if err := w.applyResources(j.payload.AccountID, j.payload.Sites); err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}

// jobAccountQuota sets a disk limit that overrides the package.
func (w *Worker) jobAccountQuota(j *job) {
	var endpoint, username, home, packageName string
	var bandwidthMB, inodes int64
	if j.payload.QuotaMB == nil {
		j.fail("quotaMb missing")
		return
	}
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint,a.username,a.home_dir,p.name,p.bandwidth_mb,p.max_inodes FROM accounts a JOIN nodes n ON n.id=a.node_id JOIN packages p ON p.id=a.package_id WHERE a.id=?`, j.payload.AccountID).Scan(&endpoint, &username, &home, &packageName, &bandwidthMB, &inodes); err != nil {
		j.fail(err.Error())
		return
	}
	result, err := w.Agent.Call(endpoint, "account.limits", map[string]any{"username": username, "homeDir": home, "diskMb": *j.payload.QuotaMB, "bandwidthMb": bandwidthMB, "inodes": inodes, "package": packageName})
	if err != nil {
		j.fail(err.Error())
		return
	}
	enforced := true
	if value, ok := result["quotaEnforced"].(bool); ok {
		enforced = value
	}
	note, _ := result["quotaWarning"].(string)
	_, _ = w.Store.DB.Exec("UPDATE accounts SET quota_override_mb=?, quota_enforced=?, quota_note=? WHERE id=?", *j.payload.QuotaMB, enforced, note, j.payload.AccountID)
	j.done()
}

// jobAccountIP gives an account another IP address and updates its DNS records.
func (w *Worker) jobAccountIP(j *job) {
	var endpoint, username, domain, oldIP string
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint,a.username,a.domain,a.ip_address FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, j.payload.AccountID).Scan(&endpoint, &username, &domain, &oldIP); err != nil {
		j.fail(err.Error())
		return
	}
	if _, err := w.Agent.Call(endpoint, "account.ip", map[string]any{"username": username, "domain": domain, "ipAddress": j.payload.IPAddress}); err != nil {
		j.fail(err.Error())
		return
	}
	_, _ = w.Store.DB.Exec("UPDATE accounts SET ip_address=? WHERE id=?", j.payload.IPAddress, j.payload.AccountID)
	w.queueSenderIPs(false)
	var zoneID int64
	if err := w.Store.DB.QueryRow("SELECT id FROM dns_zones WHERE account_id=? ORDER BY id LIMIT 1", j.payload.AccountID).Scan(&zoneID); err == nil {
		_, _ = w.Store.DB.Exec("UPDATE dns_records SET content=? WHERE zone_id=? AND type='A' AND (name IN ('@','www','mail') OR (name IN ('ns1','ns2') AND content=?))", j.payload.IPAddress, zoneID, oldIP)
		_, _ = w.Store.DB.Exec("UPDATE dns_zones SET serial=serial+1, status='pending' WHERE id=?", zoneID)
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','queued',?)`, fmt.Sprintf(`{"zoneId":%d}`, zoneID))
	}
	j.done()
}

// jobAccountConvert turns an addon domain into its own account.
func (w *Worker) jobAccountConvert(j *job) {
	// Copies a whole site and its mail: off the job loop (convert.go).
	w.background(j.finish, func() { w.convertAddon(j.id, j.raw, j.log.step, j.finish) })
}

// jobAccountProvision creates the account on the server: user, home, first site and zone.
func (w *Worker) jobAccountProvision(j *job) {
	p, err := w.provisionPayload(j.payload.AccountID)
	if err != nil {
		j.fail(err.Error())
		return
	}
	username, domain, home, packageName, endpoint, siteID := p.username, p.domain, p.home, p.packageName, p.endpoint, p.siteID
	if err = p.recordsErr; err == nil {
		err = w.nameReserved(j.payload.AccountID)
	}
	if err == nil {
		_, err = w.Agent.Call(endpoint, "account.provision", p.agent)
	}
	if err != nil && j.payload.Rebuild {
		// The account keeps its status, so the restore can be started again.
		_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", "setting the account up again: "+err.Error(), j.payload.MigrationID)
		j.fail(err.Error())
		return
	}
	if err != nil {
		_, _ = w.Store.DB.Exec("UPDATE accounts SET status='failed', provision_error=? WHERE id=?", err.Error(), j.payload.AccountID)
		_, _ = w.Store.DB.Exec("UPDATE sites SET status='failed' WHERE account_id=?", j.payload.AccountID)
		_, _ = w.Store.DB.Exec("UPDATE dns_zones SET status='failed' WHERE account_id=?", j.payload.AccountID)
		j.fail(err.Error())
		return
	}
	if j.payload.Rebuild {
		// Not a new account: no welcome mail. The restore sets its limits and shell.
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('migration.restore','queued',?)`, fmt.Sprintf(`{"migrationId":%d,"accountId":%d,"existing":true,"rebuild":true,"exact":true}`, j.payload.MigrationID, j.payload.AccountID))
		j.done()
		return
	}
	_, _ = w.Store.DB.Exec("UPDATE accounts SET status='active', provision_error='', provisioned_at=UTC_TIMESTAMP(3) WHERE id=?", j.payload.AccountID)
	_, _ = w.Store.DB.Exec("UPDATE sites SET status='active' WHERE account_id=?", j.payload.AccountID)
	if siteID > 0 {
		w.selfSignedFallback(endpoint, siteID)
		w.queueWWWOwner(domain)
	}
	_, _ = w.Store.DB.Exec("UPDATE dns_zones SET status='active' WHERE account_id=?", j.payload.AccountID)
	w.ensureMailDomains(j.payload.AccountID)
	if err := w.applyResources(j.payload.AccountID, false); err != nil {
		_ = w.Store.Audit(0, "system", "account.resources.failed", "account", strconv.FormatInt(j.payload.AccountID, 10), map[string]any{"error": err.Error()})
	}
	// Tweak setting: shell access for new accounts. The agent applies it (login shell, jail, sshd)
	// and only then the DB says so, so the two never disagree.
	if mode := w.Store.TweakString("accounts.default_shell"); mode == "jailed" || mode == "disabled" {
		if _, err := w.Agent.Call(endpoint, "account.shell", map[string]any{"username": username, "homeDir": home, "mode": mode}); err != nil {
			_ = w.Store.Audit(0, "system", "account.shell.failed", "account", strconv.FormatInt(j.payload.AccountID, 10), map[string]any{"mode": mode, "error": err.Error()})
		} else {
			_, _ = w.Store.DB.Exec("UPDATE accounts SET shell_mode=? WHERE id=?", mode, j.payload.AccountID)
			_ = w.Store.Audit(0, "system", "account.shell", "account", strconv.FormatInt(j.payload.AccountID, 10), map[string]any{"from": "normal", "to": mode, "by": "tweak accounts.default_shell"})
		}
	}
	_ = w.Store.Audit(0, "system", "account.provisioned", "account", strconv.FormatInt(j.payload.AccountID, 10), map[string]any{"username": username, "steps": []string{"linux-user", "home", "flat-config", "vhost", "dns-zone"}})
	if j.payload.RestoreBackup > 0 {
		// Restore account (api restoreAccount): the account exists now, its backup goes back
		// in. Queued here, not with the provision, so it never runs on a failed account.
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('backup.restore','queued',?)`, fmt.Sprintf(`{"backupId":%d,"recreate":true}`, j.payload.RestoreBackup))
	}
	notify.Admin(w.Store.DB, "account_created", "account "+username+" created", "Account "+username+" ("+domain+") is ready on package "+packageName+".")
	notify.AccountOwner(w.Store.DB, "account_welcome", j.payload.AccountID, "Your hosting account "+domain+" is ready", "Your hosting account for "+domain+" is ready.\n\nPanel login: "+username+"\nSign in with the password you were given; you will not receive it by e-mail.")
	j.done()
}

// provision is what account.provision needs to set an account up on its server.
type provision struct {
	username, domain, home, packageName, endpoint string
	siteID                                        int64
	agent                                         map[string]any
	recordsErr                                    error // the zone's records could not be read
}

// provisionPayload reads it from the panel's records.
func (w *Worker) provisionPayload(accountID int64) (*provision, error) {
	var username, domain, home, endpoint, packageName, featureListID, ipAddress string
	var diskMB, bandwidthMB, inodes int64
	var wafEnabled sql.NullBool // as in sitePayload
	var wafMode string
	var siteID int64
	var siteDomain, documentRoot, phpVersion, siteEngine string
	var zoneID int64
	var zoneDomain, primaryNS, adminEmail string
	var serial int64
	var dnssec bool // set when the account takes over a zone kept from an earlier one
	var ddnsKey, ddnsSecret string
	err := w.Store.DB.QueryRow(`SELECT a.username,a.domain,a.home_dir,COALESCE(a.feature_list_id,0),a.ip_address,n.endpoint,p.name,p.disk_mb,p.bandwidth_mb,p.max_inodes,a.waf_enabled,a.waf_mode
			FROM accounts a JOIN nodes n ON n.id=a.node_id JOIN packages p ON p.id=a.package_id WHERE a.id=?`, accountID).Scan(
		&username, &domain, &home, &featureListID, &ipAddress, &endpoint, &packageName, &diskMB, &bandwidthMB, &inodes, &wafEnabled, &wafMode)
	var resellerID int64
	_ = w.Store.DB.QueryRow("SELECT COALESCE(reseller_id,0) FROM accounts WHERE id=?", accountID).Scan(&resellerID)
	var entryProcesses int
	_ = w.Store.DB.QueryRow("SELECT COALESCE(a.lim_entry_processes,d.lim_entry_processes,p.entry_processes) FROM accounts a JOIN packages p ON p.id=a.package_id LEFT JOIN account_limit_defaults d ON d.id=1 WHERE a.id=?", accountID).Scan(&entryProcesses)
	if err != nil {
		return nil, err
	}
	_ = w.Store.DB.QueryRow("SELECT id,domain,document_root,php_version,engine FROM sites WHERE account_id=? ORDER BY id LIMIT 1", accountID).Scan(&siteID, &siteDomain, &documentRoot, &phpVersion, &siteEngine)
	_ = w.Store.DB.QueryRow("SELECT id,domain,primary_ns,admin_email,serial,dnssec_enabled,ddns_key_name,ddns_secret FROM dns_zones WHERE account_id=? ORDER BY id LIMIT 1", accountID).Scan(&zoneID, &zoneDomain, &primaryNS, &adminEmail, &serial, &dnssec, &ddnsKey, &ddnsSecret)
	if opened, err := security.OpenNodeKey(ddnsSecret); err != nil {
		return nil, fmt.Errorf("the dynamic DNS key of %s cannot be opened: %w", zoneDomain, err)
	} else {
		ddnsSecret = opened
	}
	dnsRecords, recordsErr := w.zoneRecords(zoneID)
	agentPayload := map[string]any{
		"username": username, "domain": domain, "homeDir": home, "package": packageName,
		"featureListId": featureListID, "diskMb": diskMB, "bandwidthMb": bandwidthMB, "inodes": inodes,
		"phpVersion": phpVersion, "ipAddress": ipAddress,
	}
	if page, ok, _ := w.Store.WebPageFor(resellerID, webpages.NewSite); ok {
		agentPayload["newSitePage"] = page
	}
	if siteID > 0 {
		noWWW, err := w.wwwIsSite(siteDomain)
		if err != nil {
			return nil, err
		}
		agentPayload["site"] = map[string]any{"domain": siteDomain, "noWww": noWWW, "documentRoot": documentRoot, "phpVersion": phpVersion, "engine": siteEngine, "ipAddress": ipAddress, "entryProcesses": entryProcesses,
			"wafAuto": !wafEnabled.Valid, "wafEnabled": wafEnabled.Bool, "wafMode": wafMode}
	}
	if zoneID > 0 {
		agentPayload["dns"] = map[string]any{"domain": zoneDomain, "primaryNs": primaryNS, "adminEmail": adminEmail, "serial": serial, "records": dnsRecords, "dnssec": dnssec, "ddnsKeyName": ddnsKey, "ddnsSecret": ddnsSecret}
	}
	return &provision{username, domain, home, packageName, endpoint, siteID, agentPayload, recordsErr}, nil
}

// pollMoves completes running account.move jobs: once the agent has switched the home,
// every stored copy of the old path follows it, the quota is set on the new filesystem
// and only then the agent deletes the old home.
func (w *Worker) pollMoves() {
	// stale: running for more than 12 hours, so retries give up; only an agent that does not answer
	// or a database that fails comes to that, as a copy of any length answers "copying".
	rows, err := w.Store.DB.Query(`SELECT id,payload,COALESCE(started_at < UTC_TIMESTAMP(3) - INTERVAL 12 HOUR,0) FROM jobs WHERE type='account.move' AND status='running'`)
	if err != nil {
		return
	}
	type running struct {
		id        int64
		accountID int64
		stale     bool
	}
	jobs := []running{}
	for rows.Next() {
		var id int64
		var raw []byte
		var stale bool
		if rows.Scan(&id, &raw, &stale) != nil {
			continue
		}
		var p struct {
			AccountID int64 `json:"accountId"`
		}
		_ = json.Unmarshal(raw, &p)
		jobs = append(jobs, running{id, p.AccountID, stale})
	}
	rows.Close()
	for _, job := range jobs {
		done := func(status, message string) {
			_, _ = w.Store.DB.Exec(`UPDATE jobs SET status=?, finished_at=UTC_TIMESTAMP(3), error=NULLIF(?,'') WHERE id=?`, status, message, job.id)
		}
		var endpoint, username, from, packageName string
		var diskMB, bandwidthMB, inodes int64
		if err := w.Store.DB.QueryRow(`SELECT n.endpoint,a.username,a.home_dir,p.name,COALESCE(a.quota_override_mb,p.disk_mb),p.bandwidth_mb,p.max_inodes FROM accounts a JOIN nodes n ON n.id=a.node_id JOIN packages p ON p.id=a.package_id WHERE a.id=?`, job.accountID).Scan(&endpoint, &username, &from, &packageName, &diskMB, &bandwidthMB, &inodes); err != nil {
			done("failed", err.Error())
			continue
		}
		state, err := w.Agent.Call(endpoint, "account.move.status", map[string]any{"username": username})
		if err != nil {
			// Agent unreachable: try again later, but not forever (the job blocks suspend/unsuspend).
			if job.stale {
				done("failed", "move status unknown after 12 hours: "+err.Error())
			}
			continue
		}
		phase, _ := state["phase"].(string)
		switch phase {
		case "copying":
			continue
		case "failed", "interrupted", "none":
			message, _ := state["error"].(string)
			if message == "" {
				message = "move " + phase
			}
			_ = w.Store.Audit(0, "system", "account.move.failed", "account", strconv.FormatInt(job.accountID, 10), map[string]any{"error": message})
			done("failed", message)
			continue
		}
		to, _ := state["to"].(string)
		oldHome, _ := state["from"].(string)
		if phase != "switched" || to == "" || oldHome != from && from != to {
			done("failed", "unexpected move state "+phase)
			continue
		}
		if from != to {
			tx, err := w.Store.DB.Begin()
			if err != nil {
				continue
			}
			_, err1 := tx.Exec("UPDATE accounts SET home_dir=? WHERE id=?", to, job.accountID)
			_, err2 := tx.Exec("UPDATE sites SET document_root=CONCAT(?,SUBSTRING(document_root,?)) WHERE account_id=? AND (document_root=? OR document_root LIKE CONCAT(?,'/%'))", to, len(from)+1, job.accountID, from, from)
			_, err3 := tx.Exec("UPDATE ftp_accounts SET home_dir=CONCAT(?,SUBSTRING(home_dir,?)) WHERE account_id=? AND (home_dir=? OR home_dir LIKE CONCAT(?,'/%'))", to, len(from)+1, job.accountID, from, from)
			if err1 != nil || err2 != nil || err3 != nil || tx.Commit() != nil {
				_ = tx.Rollback() // retried on the next poll
				if job.stale {
					done("failed", "the move switched on the server but the database was not updated; home is now "+to)
				}
				continue
			}
		}
		result := map[string]any{"from": oldHome, "to": to, "warnings": state["warnings"], "htaccessUpdated": state["htaccessUpdated"]}
		// The quota lives on the filesystem of the home.
		problems := []string{}
		if limits, err := w.Agent.Call(endpoint, "account.limits", map[string]any{"username": username, "homeDir": to, "diskMb": diskMB, "bandwidthMb": bandwidthMB, "inodes": inodes, "package": packageName}); err != nil {
			result["quotaError"] = err.Error()
			problems = append(problems, "quota not set on the new disk: "+err.Error())
			_, _ = w.Store.DB.Exec("UPDATE accounts SET quota_enforced=0, quota_note=? WHERE id=?", "Quota not set after the move: "+err.Error(), job.accountID)
		} else {
			enforced := true
			if value, ok := limits["quotaEnforced"].(bool); ok {
				enforced = value
			}
			note, _ := limits["quotaWarning"].(string)
			_, _ = w.Store.DB.Exec("UPDATE accounts SET quota_enforced=?, quota_note=? WHERE id=?", enforced, note, job.accountID)
		}
		if _, err := w.Agent.Call(endpoint, "account.move.cleanup", map[string]any{"username": username}); err != nil {
			result["cleanupError"] = err.Error()
			problems = append(problems, "old home not removed: "+err.Error())
		}
		_ = w.Store.Audit(0, "system", "account.moved", "account", strconv.FormatInt(job.accountID, 10), result)
		// Completed with a note: the account works at the new home either way.
		done("completed", strings.Join(problems, "; "))
	}
}

// deleteAccountRecords removes a terminated account from the database: every child row cascades, then the account's login user and any
// sub-user left without an account are deleted. The audit log keeps the history.
func (w *Worker) deleteAccountRecords(accountID int64) error {
	tx, err := w.Store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var userID sql.NullInt64
	if err := tx.QueryRow("SELECT user_id FROM accounts WHERE id=? FOR UPDATE", accountID).Scan(&userID); err != nil {
		return err
	}
	subusers := []int64{}
	rows, err := tx.Query("SELECT user_id FROM subuser_accounts WHERE account_id=?", accountID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		subusers = append(subusers, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// The sites that answer for a www. name again once this account's site of that name is gone.
	if _, err := tx.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',JSON_OBJECT('siteId',b.id) FROM sites s
		JOIN sites b ON s.domain=CONCAT('www.',b.domain) WHERE s.account_id=? AND b.account_id<>? AND b.status NOT IN ('suspended','terminated')`, accountID, accountID); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM accounts WHERE id=?", accountID); err != nil {
		return err
	}
	if userID.Valid {
		if _, err := tx.Exec("DELETE FROM users WHERE id=? AND role='account' AND NOT EXISTS (SELECT 1 FROM accounts WHERE user_id=?)", userID.Int64, userID.Int64); err != nil {
			return err
		}
	}
	for _, id := range subusers {
		if _, err := tx.Exec("DELETE FROM users WHERE id=? AND role='subuser' AND NOT EXISTS (SELECT 1 FROM subuser_accounts WHERE user_id=?)", id, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// applyResources sets the account's CPU, memory and process limits (its own or the default,
// set on the Isolation page, else its package's) on the user slice, and its hourly mail limit. With sites it also re-applies every site, which picks up the package's
// PHP worker count (entry processes).
func (w *Worker) applyResources(accountID int64, sites bool) error {
	var endpoint, username, status string
	var cpu, memory, tasks, iops, ioMB int
	var mail *int // nil: the server-wide number of the account's server
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint,a.username,a.status,COALESCE(a.lim_cpu_pct,d.lim_cpu_pct,p.lve_cpu_pct),COALESCE(a.lim_memory_mb,d.lim_memory_mb,p.lve_memory_mb),COALESCE(a.lim_max_processes,d.lim_max_processes,p.max_processes),COALESCE(a.lim_iops,d.lim_iops,p.lve_iops),COALESCE(a.lim_io_mbps,d.lim_io_mbps,p.lve_io_mbps),COALESCE(a.lim_mail_per_hour,d.lim_mail_per_hour,p.mail_per_hour) FROM accounts a JOIN nodes n ON n.id=a.node_id JOIN packages p ON p.id=a.package_id LEFT JOIN account_limit_defaults d ON d.id=1 WHERE a.id=?`, accountID).Scan(&endpoint, &username, &status, &cpu, &memory, &tasks, &iops, &ioMB, &mail); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		} // account deleted
		return err
	}
	if status == "terminated" {
		return nil
	}
	result, err := w.Agent.Call(endpoint, "account.resources", map[string]any{"username": username, "cpuPct": cpu, "memoryMb": memory, "maxProcesses": tasks, "iops": iops, "ioMbps": ioMB, "mailPerHour": mail})
	if err != nil {
		return err
	}
	if warning, _ := result["warning"].(string); warning != "" {
		log.Printf("account %d resources: %s", accountID, warning)
	}
	if sites {
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',CONCAT('{"siteId":',id,'}') FROM sites WHERE account_id=? AND status NOT IN ('suspended','terminated')`, accountID)
	}
	return nil
}

// terminateServices removes the account's FTP users, databases and mail domains, which
// live outside the home directory and would otherwise keep working after termination.
// Rows whose agent call fails are kept so an admin can retry; the errors are returned. An empty
// endpoint is a server that is gone: only the rows go.
func (w *Worker) terminateServices(endpoint string, accountID int64) []string {
	items, errs := w.accountServices(accountID)
	kept := map[string]bool{} // main users that had rights on another database too
	for _, it := range items {
		if endpoint == "" {
			_, _ = w.Store.DB.Exec(it.del, it.ID)
			continue
		}
		result, err := w.Agent.Call(endpoint, it.Op, it.Payload)
		if err != nil {
			errs = append(errs, it.Op+": "+err.Error())
			continue
		}
		if user, _ := result["userKept"].(string); user != "" {
			kept[user] = true
		}
		_, _ = w.Store.DB.Exec(it.del, it.ID)
	}
	for user := range kept {
		if _, err := w.Agent.Call(endpoint, "database.user.delete", map[string]any{"username": user, "account": w.Store.NameOfDatabaseUser(accountID, user)}); err != nil {
			errs = append(errs, "database user "+user+": "+err.Error())
		}
	}
	_, _ = w.Store.DB.Exec("DELETE FROM app_services WHERE account_id=? AND db_name=''", accountID) // units went with the user
	w.queueSenderIPs(false)
	return errs
}

// accountService is something of an account outside its home: how the agent removes it, and the
// panel's record of it.
type accountService struct {
	ID      int64          `json:"-"`
	Op      string         `json:"op"`
	Payload map[string]any `json:"payload"`
	del     string
}

// accountServices lists them; errs names the lists that could not be read.
func (w *Worker) accountServices(accountID int64) (items []accountService, errs []string) {
	errs = []string{}
	// A list that breaks off counts as an error: the account's rows then stay.
	listFailed := func(err error) {
		if err != nil {
			errs = append(errs, "list: "+err.Error())
		}
	}
	items = []accountService{}
	if rows, err := w.Store.DB.Query("SELECT id,username FROM ftp_accounts WHERE account_id=?", accountID); err == nil {
		for rows.Next() {
			var id int64
			var u string
			if err := rows.Scan(&id, &u); err != nil {
				listFailed(err)
				continue
			}
			items = append(items, accountService{id, "ftp.delete", map[string]any{"username": u}, "DELETE FROM ftp_accounts WHERE id=?"})
		}
		listFailed(rows.Err())
		rows.Close()
	} else {
		listFailed(err)
	}
	if rows, err := w.Store.DB.Query("SELECT id,name,username,engine,remote_hosts FROM account_databases WHERE account_id=?", accountID); err == nil {
		for rows.Next() {
			var id int64
			var name, user, engine string
			var remote []byte
			if err := rows.Scan(&id, &name, &user, &engine, &remote); err != nil {
				listFailed(err)
				continue
			}
			var hosts []string
			_ = json.Unmarshal(remote, &hosts)
			items = append(items, accountService{id, "database.delete", map[string]any{"name": name, "username": user, "engine": engine, "remoteHosts": hosts}, "DELETE FROM account_databases WHERE id=?"})
		}
		listFailed(rows.Err())
		rows.Close()
	} else {
		listFailed(err)
	}
	if rows, err := w.Store.DB.Query("SELECT id,username FROM account_database_users WHERE account_id=?", accountID); err == nil {
		for rows.Next() {
			var id int64
			var user string
			if err := rows.Scan(&id, &user); err != nil {
				listFailed(err)
				continue
			}
			items = append(items, accountService{id, "database.user.delete", map[string]any{"username": user, "account": w.Store.NameOfDatabaseUser(accountID, user)}, "DELETE FROM account_database_users WHERE id=?"})
		}
		listFailed(rows.Err())
		rows.Close()
	} else {
		listFailed(err)
	}
	// WordPress databases are created by the agent and recorded only on the app row.
	if rows, err := w.Store.DB.Query("SELECT id,db_name,db_user FROM app_services WHERE account_id=? AND db_name<>''", accountID); err == nil {
		for rows.Next() {
			var id int64
			var name, user string
			if err := rows.Scan(&id, &name, &user); err != nil {
				listFailed(err)
				continue
			}
			items = append(items, accountService{id, "database.delete", map[string]any{"name": name, "username": user, "engine": "mysql"}, "DELETE FROM app_services WHERE id=?"})
		}
		listFailed(rows.Err())
		rows.Close()
	} else {
		listFailed(err)
	}
	if rows, err := w.Store.DB.Query("SELECT id,domain FROM mail_domains WHERE account_id=?", accountID); err == nil {
		for rows.Next() {
			var id int64
			var d string
			if err := rows.Scan(&id, &d); err != nil {
				listFailed(err)
				continue
			}
			// Terminate deletes the mail; the account's backups (kept, under retention) hold it.
			items = append(items, accountService{id, "mail.domain.delete", map[string]any{"domain": d, "purge": true}, "DELETE FROM mail_domains WHERE id=?"})
		}
		listFailed(rows.Err())
		rows.Close()
	} else {
		listFailed(err)
	}
	// After the databases: a user goes with the last of its rights.
	if rows, err := w.Store.DB.Query("SELECT id,name,server_id FROM database_old_copies WHERE account_id=?", accountID); err == nil {
		for rows.Next() {
			var id, server int64
			var name string
			if err := rows.Scan(&id, &name, &server); err != nil {
				listFailed(err)
				continue
			}
			items = append(items, accountService{id, "database.move.clean", map[string]any{"name": name, "serverId": server}, "DELETE FROM database_old_copies WHERE id=?"})
		}
		listFailed(rows.Err())
		rows.Close()
	} else {
		listFailed(err)
	}
	return items, errs
}
