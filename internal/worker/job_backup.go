// Jobs that make, upload, restore and prune backups.

package worker

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// releaseHomeBackups frees account backups whose job ended without updating them (a panel
// restart, a timeout, a failure before the agent call): a row left queued, running or
// restoring would block the account's next backup or restore for good.
func (w *Worker) releaseHomeBackups() {
	active := `EXISTS (SELECT 1 FROM jobs j WHERE j.type IN ('backup.create','backup.restore') AND j.status IN ('queued','running') AND JSON_VALUE(j.payload,'$.backupId')=b.id)`
	_, _ = w.Store.DB.Exec(`UPDATE backups b SET b.status='failed', b.error='interrupted; create it again', b.finished_at=UTC_TIMESTAMP(3) WHERE b.type='home' AND b.status IN ('queued','running') AND NOT ` + active)
	// The other backups too, or one cut off by a restart stays "queued" in the list for good.
	// The minute: the schedule makes the row just before its job.
	_, _ = w.Store.DB.Exec(`UPDATE backups b SET b.status='failed', b.error='interrupted; create it again', b.finished_at=UTC_TIMESTAMP(3) WHERE b.type<>'home' AND b.status IN ('queued','running')
		AND b.created_at < UTC_TIMESTAMP(3) - INTERVAL 1 MINUTE AND NOT ` + active)
	// An upload without its job would keep its backup from ever being pruned (retention skips
	// a backup with one under way). backup.upload is retryable: start it again on the Jobs page.
	_, _ = w.Store.DB.Exec(`UPDATE backup_uploads u SET u.status='failed', u.error='interrupted; retry the upload on the Jobs page', u.finished_at=UTC_TIMESTAMP(3) WHERE u.status IN ('queued','running')
		AND u.created_at < UTC_TIMESTAMP(3) - INTERVAL 1 MINUTE
		AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.type='backup.upload' AND j.status IN ('queued','running') AND JSON_VALUE(j.payload,'$.uploadId')=u.id)`)
	// The backup before a terminate failed (or was cut off): nothing was removed, so the account
	// goes back to what it was.
	_, _ = w.Store.DB.Exec(`UPDATE accounts a JOIN jobs j ON j.id=(SELECT MAX(id) FROM jobs WHERE type='backup.create' AND JSON_VALUE(payload,'$.thenTerminate.accountId')=a.id)
		SET a.status=JSON_VALUE(j.payload,'$.thenTerminate.previousStatus') WHERE a.status='terminating' AND j.status='failed' AND a.updated_at < UTC_TIMESTAMP(3) - INTERVAL 1 MINUTE
		AND NOT EXISTS (SELECT 1 FROM jobs t WHERE t.type='account.terminate' AND t.id>j.id AND JSON_VALUE(t.payload,'$.accountId')=a.id)`)
	// A suspend, unsuspend or terminate that was cut off itself (a panel restart): nothing would
	// end the state, and the API refuses a new one while it lasts. The minute: the API sets the
	// state just before it queues the job.
	_, _ = w.Store.DB.Exec(`UPDATE accounts a SET a.provision_error=IF(a.status='terminating','terminate was interrupted; run it again',a.provision_error),
		a.status=CASE a.status WHEN 'terminating' THEN 'failed' WHEN 'suspending' THEN 'active' ELSE 'suspended' END
		WHERE a.status IN ('terminating','suspending','unsuspending') AND a.updated_at < UTC_TIMESTAMP(3) - INTERVAL 1 MINUTE
		AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.status IN ('queued','running') AND ((j.type IN ('account.terminate','account.suspend','account.unsuspend') AND JSON_VALUE(j.payload,'$.accountId')=a.id)
			OR (j.type='backup.create' AND JSON_VALUE(j.payload,'$.thenTerminate.accountId')=a.id)))`)
	_, _ = w.Store.DB.Exec(`UPDATE backups b SET b.status='completed', b.error='restore interrupted; start it again' WHERE b.status='restoring' AND NOT ` + active)
	// A certificate whose job was cut off: AutoSSL and a manual issue both skip a domain with a
	// pending row, so it would never renew. The minute: the row is made just before its job.
	_, _ = w.Store.DB.Exec(`UPDATE certificates c SET c.status='failed', c.error='interrupted; issue it again', c.finished_at=UTC_TIMESTAMP(3) WHERE c.status='pending' AND c.created_at < UTC_TIMESTAMP(3) - INTERVAL 1 MINUTE
		AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.type IN ('ssl.issue','ssl.install') AND j.status IN ('queued','running') AND JSON_VALUE(j.payload,'$.certificateId')=c.id)`)
}

// panelUploadKeep is how many panel backups each destination keeps, as many as the
// agent keeps on the server (panelBackupKeep).
const panelUploadKeep = 14

// uploadPanelBackup sends the newest complete panel backup (database and /etc/otono, as
// one tar) to every enabled destination that does not have it yet, then removes each
// destination's copies past the newest panelUploadKeep. Remote copies are counted on their
// own, never against the copies on the server: after a server is rebuilt its folder is
// empty, and the remote copies are what it is rebuilt from.
func (w *Worker) uploadPanelBackup() error {
	var on int
	_ = w.Store.DB.QueryRow("SELECT system_files FROM backup_settings WHERE id=1").Scan(&on)
	if on == 0 {
		return nil
	}
	var endpoint string
	if err := w.Store.ControlEndpoint(&endpoint); err != nil {
		return fmt.Errorf("control node: %v", err)
	}
	list, err := w.Agent.Call(endpoint, "panel.backups", map[string]any{})
	if err != nil {
		return err
	}
	newest := ""
	items, _ := list["items"].([]any) // newest first
	for _, raw := range items {
		if item, ok := raw.(map[string]any); ok && item["complete"] == true {
			newest, _ = item["name"].(string)
			break
		}
	}
	type destination struct {
		id             int64
		typ            string
		config, secret map[string]any
	}
	var dests []destination
	var problems []string
	rows, err := w.Store.DB.Query("SELECT id,type,config,secret FROM backup_destinations WHERE enabled=1")
	if err != nil {
		return err
	}
	for rows.Next() {
		var d destination
		var config, secret []byte
		if rows.Scan(&d.id, &d.typ, &config, &secret) == nil {
			_ = json.Unmarshal(config, &d.config)
			if d.secret, err = security.OpenDestination(secret); err != nil {
				problems = append(problems, fmt.Sprintf("destination %d: its login does not open: %v", d.id, err))
				continue
			}
			dests = append(dests, d)
		}
	}
	rows.Close()
	packed := ""
	for _, d := range dests {
		if newest != "" {
			var done int
			_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM panel_backup_uploads WHERE name=? AND destination_id=? AND status='completed'", newest, d.id).Scan(&done)
			if done == 0 {
				if packed == "" {
					result, err := w.Agent.Call(endpoint, "panel.backup.pack", map[string]any{"name": newest})
					if err != nil {
						return err
					}
					packed, _ = result["path"].(string)
				}
				_, _ = w.Store.DB.Exec("INSERT INTO panel_backup_uploads(name,destination_id,status) VALUES (?,?,'running') ON DUPLICATE KEY UPDATE status='running',error=''", newest, d.id)
				result, err := w.Agent.Call(endpoint, "backup.destination", map[string]any{"action": "upload", "type": d.typ, "config": d.config, "secret": d.secret, "path": packed})
				if err != nil {
					problems = append(problems, err.Error())
					_, _ = w.Store.DB.Exec("UPDATE panel_backup_uploads SET status='failed',error=?,finished_at=UTC_TIMESTAMP(3) WHERE name=? AND destination_id=?", err.Error(), newest, d.id)
				} else {
					remote, _ := result["remotePath"].(string)
					_, _ = w.Store.DB.Exec("UPDATE panel_backup_uploads SET status='completed',remote_path=?,finished_at=UTC_TIMESTAMP(3) WHERE name=? AND destination_id=?", remote, newest, d.id)
				}
			}
		}
		// The stamp names sort by time: newest first, the ones past the count go.
		old, err := w.Store.DB.Query("SELECT id,remote_path FROM panel_backup_uploads WHERE destination_id=? AND status='completed' AND remote_path<>'' ORDER BY name DESC LIMIT 1000 OFFSET ?", d.id, panelUploadKeep)
		if err != nil {
			continue
		}
		type stale struct {
			id     int64
			remote string
		}
		var gone []stale
		for old.Next() {
			var s stale
			if old.Scan(&s.id, &s.remote) == nil {
				gone = append(gone, s)
			}
		}
		old.Close()
		for _, s := range gone {
			if _, err := w.Agent.Call(endpoint, "backup.destination", map[string]any{"action": "delete", "type": d.typ, "config": d.config, "secret": d.secret, "remotePath": s.remote}); err != nil {
				problems = append(problems, err.Error())
				continue
			}
			_, _ = w.Store.DB.Exec("DELETE FROM panel_backup_uploads WHERE id=?", s.id)
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// retentionItem is one completed snapshot backup as backup.retention sees it. accountID
// 0 is a terminated account's backup (username says whose).
type retentionItem struct {
	id, accountID            int64
	username, tier           string
	created                  time.Time
	path, encrypted, archive string
	endpoint                 string // the agent of the server its files are on
}

// retentionExpired picks the backups past their tier's count. items come newest first per
// account; each account keeps the newest keep[tier] of each tier. A count below 1 keeps
// every backup of that tier, and so does an unknown tier: retention never removes what it
// cannot place.
//
// A terminated account gets no new backups, so counting its own would keep them forever.
// Its backups age with the server's runs instead: one expires once its tier has had limit
// newer run days (days on which a live account got a backup of that tier), as a cPanel
// dated backup folder rotates out. It also expires by the calendar, as if the runs had
// gone on: limit days for daily, limit weeks for weekly, limit×31 days for monthly. So it
// goes even when no live account is left or the schedule is off.
func retentionExpired(items []retentionItem, keep map[string]int, now time.Time) []retentionItem {
	period := map[string]time.Duration{"daily": 24 * time.Hour, "weekly": 7 * 24 * time.Hour, "monthly": 31 * 24 * time.Hour}
	type key struct {
		account int64
		tier    string
	}
	day := func(t time.Time) string { return t.UTC().Format("2006-01-02") }
	runs := map[string]map[string]bool{} // tier -> run days of live accounts
	for _, it := range items {
		if it.accountID > 0 {
			if runs[it.tier] == nil {
				runs[it.tier] = map[string]bool{}
			}
			runs[it.tier][day(it.created)] = true
		}
	}
	seen := map[key]int{}
	var out []retentionItem
	for _, it := range items {
		limit, ok := keep[it.tier]
		if !ok || limit < 1 {
			continue
		}
		if it.accountID == 0 {
			newer := 0
			for d := range runs[it.tier] {
				if d > day(it.created) {
					newer++
				}
			}
			if p, ok := period[it.tier]; newer >= limit || (ok && now.Sub(it.created) >= time.Duration(limit)*p) {
				out = append(out, it)
			}
			continue
		}
		k := key{it.accountID, it.tier}
		seen[k]++
		if seen[k] > limit {
			out = append(out, it)
		}
	}
	return out
}

// queueBackupUploads queues one upload of a finished backup per enabled off-site destination.
// dropArchive: the local archive goes once every upload has succeeded.
func (w *Worker) queueBackupUploads(backupID int64, dropArchive bool) {
	rows, err := w.Store.DB.Query("SELECT id FROM backup_destinations WHERE enabled=1")
	if err != nil {
		return
	}
	ids := []int64{}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	// Every row before the first job: an upload that finished early would otherwise see no
	// other one waiting and delete the archive the next needs.
	uploads := []int64{}
	for _, destinationID := range ids {
		res, err := w.Store.DB.Exec("INSERT INTO backup_uploads(backup_id,destination_id,status) VALUES (?,?,'queued')", backupID, destinationID)
		if err != nil {
			continue
		}
		uploadID, _ := res.LastInsertId()
		uploads = append(uploads, uploadID)
	}
	for _, uploadID := range uploads {
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('backup.upload','queued',?)`, fmt.Sprintf(`{"uploadId":%d,"dropArchive":%t}`, uploadID, dropArchive))
	}
}

// dropUploadedArchive deletes a backup's local archive once all its uploads have succeeded; a
// failed one keeps it for a retry. The snapshot stays: restores and downloads use that.
// shortcut: a destination that stays down keeps every archive until retention, add a limit
// when that fills a disk.
func (w *Worker) dropUploadedArchive(endpoint string, backupID int64) error {
	var open int
	if err := w.Store.DB.QueryRow("SELECT COUNT(*) FROM backup_uploads WHERE backup_id=? AND status<>'completed'", backupID).Scan(&open); err != nil || open > 0 {
		return err
	}
	var archive, encrypted string
	if err := w.Store.DB.QueryRow("SELECT archive_path,encrypted_path FROM backups WHERE id=?", backupID).Scan(&archive, &encrypted); err != nil {
		return err
	}
	// One at a time, so a column never names a file that is gone: the download looks at both.
	for column, path := range map[string]string{"archive_path": archive, "encrypted_path": encrypted} {
		if path == "" {
			continue
		}
		result, err := w.Agent.Call(endpoint, "backup.prune", map[string]any{"paths": []any{path}})
		if err != nil {
			return err
		}
		if removed, _ := result["removed"].([]any); len(removed) != 1 {
			return fmt.Errorf("%s could not be removed", path)
		}
		if _, err := w.Store.DB.Exec("UPDATE backups SET "+column+"='' WHERE id=?", backupID); err != nil {
			return err
		}
	}
	return nil
}

// jobBackupSchedule queues one backup for every account due today, then the retention job.
func (w *Worker) jobBackupSchedule(j *job) {
	var enabled, includeSuspended int
	var mode string
	if err := w.Store.DB.QueryRow("SELECT enabled,include_suspended,mode FROM backup_settings WHERE id=1").Scan(&enabled, &includeSuspended, &mode); err != nil {
		j.fail(err.Error())
		return
	}
	if enabled == 0 {
		j.done()
		return
	}
	tier := j.payload.Tier
	if tier != "weekly" && tier != "monthly" {
		tier = "daily"
	}
	// Accounts switched off (accounts.backup_enabled) are left out; suspended ones only
	// when the settings include them.
	statuses := "'active'"
	if includeSuspended != 0 {
		statuses = "'active','suspended'"
	}
	rows, err := w.Store.DB.Query("SELECT id FROM accounts WHERE status IN (" + statuses + ") AND backup_enabled=1 ORDER BY id")
	if err != nil {
		j.fail(err.Error())
		return
	}
	ids := []int64{}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	queued := 0
	for _, accountID := range ids {
		var previous int
		_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM backups WHERE account_id=? AND status='completed'", accountID).Scan(&previous)
		// The first backup of an account is always full: an incremental one needs a
		// snapshot to build on.
		kind := "incremental"
		if mode == "full" || previous == 0 {
			kind = "full"
		}
		res, err := w.Store.DB.Exec("INSERT INTO backups(account_id,type,kind,status,tier) VALUES (?,'account',?,'queued',?)", accountID, kind, tier)
		if err != nil {
			continue
		}
		backupID, _ := res.LastInsertId()
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('backup.create','queued',?)`, fmt.Sprintf(`{"backupId":%d,"snapshot":true,"incremental":%t}`, backupID, kind == "incremental"))
		queued++
	}
	_, _ = w.Store.DB.Exec("UPDATE backup_settings SET last_run=UTC_TIMESTAMP(3), last_result=? WHERE id=1", fmt.Sprintf("queued %d %s account backup(s)", queued, tier))
	_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('backup.retention','queued','{}')`)
	j.done()
}

// jobPanelBackupUpload copies the panel's own backup to the destinations.
func (w *Worker) jobPanelBackupUpload(j *job) {
	if err := w.uploadPanelBackup(); err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}

// jobBackupRetention deletes the backups beyond the daily, weekly and monthly counts.
func (w *Worker) jobBackupRetention(j *job) {
	keep := map[string]int{}
	var daily, weekly, monthly int
	if err := w.Store.DB.QueryRow("SELECT daily_keep,weekly_keep,monthly_keep FROM backup_settings WHERE id=1").Scan(&daily, &weekly, &monthly); err != nil {
		j.fail(err.Error())
		return
	}
	keep["daily"], keep["weekly"], keep["monthly"] = daily, weekly, monthly
	rows, err := w.Store.DB.Query(`SELECT b.id,COALESCE(b.account_id,0),b.username,b.tier,b.created_at,b.path,b.encrypted_path,b.archive_path,n.endpoint
			FROM backups b LEFT JOIN accounts a ON a.id=b.account_id JOIN nodes n ON n.id=` + store.BackupNode + ` WHERE b.status='completed' AND b.pinned=0 AND b.path LIKE '/var/backups/otono/snapshots/%'
			AND NOT EXISTS (SELECT 1 FROM backup_uploads u WHERE u.backup_id=b.id AND u.status IN ('queued','running'))
			AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.status IN ('queued','running') AND ((j.type='backup.restore' AND JSON_VALUE(j.payload,'$.backupId')=b.id) OR (j.type='account.provision' AND JSON_VALUE(j.payload,'$.restoreBackupId')=b.id)))
			ORDER BY b.account_id,b.id DESC`)
	if err != nil {
		j.fail(err.Error())
		return
	}
	items := []retentionItem{}
	for rows.Next() {
		var it retentionItem
		if rows.Scan(&it.id, &it.accountID, &it.username, &it.tier, &it.created, &it.path, &it.encrypted, &it.archive, &it.endpoint) == nil {
			items = append(items, it)
		}
	}
	rows.Close()
	remove := map[string][]map[string]any{} // by server: each deletes its own files
	type goneAccount struct{ username, endpoint string }
	gone := map[goneAccount]bool{} // terminated accounts that lost a backup now, and the server
	for _, it := range retentionExpired(items, keep, time.Now()) {
		remove[it.endpoint] = append(remove[it.endpoint], map[string]any{"id": it.id, "path": it.path, "encrypted": it.encrypted, "archive": it.archive})
		if it.accountID == 0 && it.username != "" {
			gone[goneAccount{it.username, it.endpoint}] = true
		}
	}
	if len(remove) > 0 {
		// One server that fails does not keep the others' old backups: the job fails at the end.
		failed := ""
		for endpoint, list := range remove {
			if err := w.pruneBackups(endpoint, list); err != nil {
				failed = err.Error()
			}
		}
		if failed != "" {
			j.fail(failed)
			return
		}
		// A terminated account's last backup gone: its restic repository and snapshots
		// folder go too, unless an account of that name exists again (it uses them).
		for g := range gone {
			left, live := 1, 1 // a count that fails must not delete a repository
			_ = w.Store.DB.QueryRow(`SELECT COUNT(*) FROM backups b LEFT JOIN accounts a ON a.id=b.account_id JOIN nodes n ON n.id=`+store.BackupNode+`
				WHERE b.username=? AND n.endpoint=? AND b.path LIKE '/var/backups/otono/snapshots/%'`, g.username, g.endpoint).Scan(&left)
			_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM accounts WHERE username=?", g.username).Scan(&live)
			if left == 0 && live == 0 {
				if err := w.pruneBackupsWith(g.endpoint, nil, map[string]any{"terminate": true, "username": g.username}); err != nil {
					log.Printf("retention: restic repository of %s: %v", g.username, err)
				}
			}
		}
	}
	j.done()
}

// jobBackupRestore puts a backup back into its account.
func (w *Worker) jobBackupRestore(j *job) {
	var username, home, path, endpoint, backupType, checksum, status string
	var accountID int64
	if err := w.Store.DB.QueryRow(`SELECT a.id,a.username,a.home_dir,b.path,n.endpoint,b.type,b.checksum,b.status FROM backups b JOIN accounts a ON a.id=b.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=?`, j.payload.BackupID).Scan(&accountID, &username, &home, &path, &endpoint, &backupType, &checksum, &status); err != nil {
		_, _ = w.Store.DB.Exec("UPDATE backups SET status='completed', error=? WHERE id=? AND status='restoring'", "restore not started: "+err.Error(), j.payload.BackupID)
		j.fail(err.Error())
		return
	}
	if j.payload.Recreate {
		w.restoreTerminatedAccount(j.id, accountID, username, home, path, endpoint, j.payload.BackupID, j.finish)
		return
	}
	if done := w.restoreFromOldServer(j, accountID, username, home, path, backupType, status); done {
		return
	}
	// Only the account's current databases are restored (agent backup_home.go).
	dbs, dbErr := w.accountDatabases(accountID)
	if dbErr != nil {
		_, _ = w.Store.DB.Exec("UPDATE backups SET status='completed', error=? WHERE id=? AND status='restoring'", "restore not started: "+dbErr.Error(), j.payload.BackupID)
		j.fail(dbErr.Error())
		return
	}
	// The domains the account owns now: a snapshot's mail, certificates and zones of other
	// domains (since moved to another account) are not written back.
	op, args := "backup.restore", map[string]any{"username": username, "homeDir": home, "path": path, "databases": dbs, "domains": w.accountDomains(accountID), "quota": w.quotaLimits(accountID)}
	if status == "restoring" {
		// Started by the account (account_portal.go): files and databases only, as the user.
		op, args = "backup.account.restore", map[string]any{"username": username, "homeDir": home, "path": path, "databases": dbs, "ioPriority": w.Store.TweakString("system.background_io")}
		// Restore by date: only the chosen paths, and the chosen databases the account
		// still has.
		var chosen struct {
			Selective bool     `json:"selective"`
			Paths     []string `json:"paths"`
			Databases []string `json:"databases"`
		}
		if json.Unmarshal(j.raw, &chosen) == nil && chosen.Selective {
			keep := []any{}
			for _, db := range dbs {
				if slices.Contains(chosen.Databases, fmt.Sprint(db)) {
					keep = append(keep, db)
				}
			}
			args["selective"], args["paths"], args["databases"] = true, chosen.Paths, keep
		}
	}
	if backupType == "home" {
		// A backup in ~/backups: the agent checks its checksum first.
		op, args = "backup.home.restore", map[string]any{"username": username, "homeDir": home, "path": path, "checksum": checksum, "databases": dbs, "ioPriority": w.Store.TweakString("system.background_io")}
	}
	_, err := w.Agent.Call(endpoint, op, args)
	message := ""
	if err != nil {
		message = err.Error()
	}
	// A restore the account started set the row to restoring; an admin restore did not.
	_, _ = w.Store.DB.Exec("UPDATE backups SET status='completed', error=? WHERE id=? AND status='restoring'", message, j.payload.BackupID)
	if err != nil {
		j.fail(err.Error())
		return
	}
	_ = w.Store.Audit(0, "system", "backup.restored", "backup", strconv.FormatInt(j.payload.BackupID, 10), map[string]any{"account": username})
	j.done()
}

// previousSnapshotSQL is an account's newest snapshot on the server it is on: the next one links the
// files that did not change.
const previousSnapshotSQL = `SELECT b.path FROM backups b JOIN accounts a ON a.id=b.account_id WHERE b.account_id=? AND b.status='completed' AND b.path LIKE '/var/backups/otono/snapshots/%' AND b.archive_format<>'offsite'
	AND (b.node_id IS NULL OR b.node_id=a.node_id) ORDER BY b.id DESC LIMIT 1`

// backupRequest is what the agent needs for a backup of everything an account has (backup.create);
// how the backup is made is added by the caller.
func (w *Worker) backupRequest(accountID int64, endpoint, username, home string) (map[string]any, error) {
	// App databases (WordPress, staging, catalog) live on the app rows.
	dbs, dbUsers, err := w.databasesWithUsers(accountID)
	if err != nil {
		return nil, err
	}
	request := map[string]any{"username": username, "homeDir": home, "databases": dbs, "dbUsers": dbUsers, "snapshot": true}
	for key, table := range map[string]string{"mailDomains": "mail_domains", "sslDomains": "sites", "dnsDomains": "dns_zones"} {
		list, err := w.backupDomains("SELECT domain FROM "+table+" WHERE account_id=?", accountID)
		if err != nil {
			return nil, err
		}
		request[key] = list
	}
	if request["panel"], err = w.backupPanelRecords(accountID, endpoint); err != nil {
		return nil, err
	}
	return request, nil
}

// restoreFromOldServer restores a backup that is on another server than its account, which has moved
// since (transfer.go). It reports whether the job is done with.
func (w *Worker) restoreFromOldServer(j *job, accountID int64, username, home, path, backupType, status string) bool {
	var from, to, name string
	if backupType == "home" || w.Store.DB.QueryRow(`SELECT f.endpoint,n.endpoint,f.name FROM backups b JOIN accounts a ON a.id=b.account_id JOIN nodes n ON n.id=a.node_id JOIN nodes f ON f.id=b.node_id
		WHERE b.id=? AND b.node_id<>a.node_id`, j.payload.BackupID).Scan(&from, &to, &name) != nil {
		return false
	}
	fail := func(message string) bool {
		_, _ = w.Store.DB.Exec("UPDATE backups SET status='completed', error=? WHERE id=? AND status='restoring'", message, j.payload.BackupID)
		j.fail(message)
		return true
	}
	if status == "restoring" { // the account's own restore, of files and databases it chose
		return fail("this backup is on the server the account was on before: ask the administrator to restore it")
	}
	made, err := w.Agent.Call(from, "backup.archive", map[string]any{"path": path})
	if err != nil {
		return fail(name + ": " + err.Error())
	}
	archive, _ := made["archive"].(string)
	defer func() { _, _ = w.Agent.Call(from, "backup.prune", map[string]any{"paths": []any{archive}}) }()
	copied, err := w.copyArchive(from, to, archive, username, func(step string, percent int) {
		jobActive(j.id, 0)
		if percent%5 == 0 {
			j.log.agentLines([]string{time.Now().Format("15:04:05") + " " + step}, percent)
		}
	})
	if err != nil {
		return fail(err.Error())
	}
	defer w.dropFetched(to, copied)
	notes, err := w.restoreArchive(accountID, username, home, copied, to, true)
	if err != nil {
		return fail(err.Error())
	}
	_ = w.Store.Audit(0, "system", "backup.restored", "backup", strconv.FormatInt(j.payload.BackupID, 10), map[string]any{"account": username, "notRestored": shortNotes(notes)})
	j.finish("completed", strings.Join(shortNotes(notes), "; "))
	return true
}

// jobBackupCreate backs up one account.
func (w *Worker) jobBackupCreate(j *job) {
	var username, home, endpoint string
	var accountID int64
	if err := w.Store.DB.QueryRow(`SELECT b.account_id,a.username,a.home_dir,n.endpoint FROM backups b JOIN accounts a ON a.id=b.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=?`, j.payload.BackupID).Scan(&accountID, &username, &home, &endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	// Where its files will be: read again after the account is gone (retention, download).
	_, _ = w.Store.DB.Exec("UPDATE backups SET node_id=(SELECT node_id FROM accounts WHERE id=?) WHERE id=?", accountID, j.payload.BackupID)
	request, err := w.backupRequest(accountID, endpoint, username, home)
	if err != nil {
		// A backup without some of the parts must not count as complete.
		_, _ = w.Store.DB.Exec("UPDATE backups SET status='failed', error=?, finished_at=UTC_TIMESTAMP(3) WHERE id=?", err.Error(), j.payload.BackupID)
		j.fail(err.Error())
		return
	}
	var backupType string
	_ = w.Store.DB.QueryRow("SELECT type FROM backups WHERE id=?", j.payload.BackupID).Scan(&backupType)
	if backupType == "home" {
		// An account's own backup into ~/backups, limited to the package's disk space
		// (agent backup_home.go). No snapshot, upload, encryption or retention.
		var limitMB int64
		var mainDomain string
		_ = w.Store.DB.QueryRow("SELECT p.disk_mb,a.domain FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?", accountID).Scan(&limitMB, &mainDomain)
		_, _ = w.Store.DB.Exec("UPDATE backups SET status='running' WHERE id=?", j.payload.BackupID)
		result, err := w.Agent.Call(endpoint, "backup.home", map[string]any{"username": username, "homeDir": home, "domain": mainDomain, "databases": request["databases"], "limitMb": limitMB, "ioPriority": w.Store.TweakString("system.background_io")})
		if err != nil {
			_, _ = w.Store.DB.Exec("UPDATE backups SET status='failed', error=?, finished_at=UTC_TIMESTAMP(3) WHERE id=?", err.Error(), j.payload.BackupID)
			j.fail(err.Error())
			return
		}
		_, _ = w.Store.DB.Exec("UPDATE backups SET status='completed', path=?, size_mb=?, checksum=?, kind='full', finished_at=UTC_TIMESTAMP(3) WHERE id=?",
			result["path"], result["sizeMb"], result["checksum"], j.payload.BackupID)
		_ = w.Store.Audit(0, "system", "backup.created", "backup", strconv.FormatInt(j.payload.BackupID, 10), map[string]any{"account": username, "type": "home"})
		j.done()
		return
	}
	var raw map[string]any
	_ = json.Unmarshal(j.raw, &raw)
	incremental, _ := raw["incremental"].(bool)
	previous := ""
	_ = w.Store.DB.QueryRow(previousSnapshotSQL, accountID).Scan(&previous)
	var encrypt, compressed, destinations, includeLogs int
	var databaseMode, engine string
	_ = w.Store.DB.QueryRow("SELECT encrypt,compressed,database_mode,engine,include_logs FROM backup_settings WHERE id=1").Scan(&encrypt, &compressed, &databaseMode, &engine, &includeLogs)
	logDomains := []any{}
	if includeLogs != 0 {
		logDomains, _ = request["sslDomains"].([]any) // every site of the account has its own access log
	}
	// restic makes the portable archive only when it will be uploaded (agent backup_restic.go).
	_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM backup_destinations WHERE enabled=1").Scan(&destinations)
	j.log.step("backing up %s (%d databases)", username, len(anyList(request["databases"])))
	maps.Copy(request, map[string]any{"compressed": compressed != 0, "incremental": incremental, "previousPath": previous, "logDomains": logDomains, "encrypt": encrypt != 0, "databaseMode": databaseMode, "engine": engine, "portable": destinations > 0, "offsite": w.offsiteTargets(), "ioPriority": w.Store.TweakString("system.background_io")})
	result, err := w.Agent.Call(endpoint, "backup.create", request)
	if err != nil {
		_, _ = w.Store.DB.Exec("UPDATE backups SET status='failed', error=?, finished_at=UTC_TIMESTAMP(3) WHERE id=?", err.Error(), j.payload.BackupID)
		j.fail(err.Error())
		return
	}
	kind, _ := result["kind"].(string)
	if kind == "" {
		kind = "full"
	}
	encryptedPath, _ := result["encryptedPath"].(string)
	archivePath, _ := result["archivePath"].(string)
	archiveFormat, _ := result["archiveFormat"].(string)
	_, saveErr := w.Store.DB.Exec("UPDATE backups SET status='completed', path=?, encrypted_path=?, archive_path=?, archive_format=?, size_mb=?, checksum=?, kind=?, finished_at=UTC_TIMESTAMP(3) WHERE id=?",
		result["path"], encryptedPath, archivePath, archiveFormat, result["sizeMb"], result["checksum"], kind, j.payload.BackupID)
	note := ""
	if stored, ok := result["offsite"].(map[string]any); ok {
		// Recorded or not, the job must say so: retention deletes the copy by this row.
		if note, err = w.recordOffsite(j, endpoint, stored); err != nil {
			saveErr = fmt.Errorf("%w; its file is %v", err, stored["remotePath"])
			_, _ = w.Store.DB.Exec("UPDATE backups SET status='failed', error=? WHERE id=?", saveErr.Error(), j.payload.BackupID)
		}
	} else if path, ok := result["path"].(string); ok && path != "" {
		// rsync snapshots keep their archive: there it is a setting of its own, not made for the upload.
		w.queueBackupUploads(j.payload.BackupID, engine == "restic")
	}
	_ = w.Store.Audit(0, "system", "backup.created", "backup", strconv.FormatInt(j.payload.BackupID, 10), map[string]any{"account": username})
	// "Back up first" on a terminate: only a completed backup lets it go on. When this cannot be
	// queued the job fails, and releaseHomeBackups frees the account.
	if next, ok := raw["thenTerminate"].(map[string]any); ok {
		if saveErr != nil {
			j.fail("the account was not terminated, its backup could not be recorded: " + saveErr.Error())
			return
		}
		if warning, _ := result["warning"].(string); warning != "" {
			j.fail("the account was not terminated, its backup is incomplete (try again, or terminate without a backup): " + warning)
			return
		}
		job, _ := json.Marshal(next)
		if _, err := w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.terminate','queued',?)`, job); err != nil {
			j.fail(err.Error())
			return
		}
	}
	if saveErr != nil {
		j.fail("the backup was made but could not be recorded: " + saveErr.Error())
		return
	}
	j.finish("completed", note)
}

// offsiteTargets are the enabled destinations that a backup can be written to straight away, when it
// does not fit on the account's server (agent backup_direct.go).
func (w *Worker) offsiteTargets() []any {
	targets := []any{}
	rows, err := w.Store.DB.Query("SELECT id,type,name,config FROM backup_destinations WHERE enabled=1 AND type IN ('nfs','local') ORDER BY id")
	if err != nil {
		return targets
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var typ, name string
		var raw []byte
		var config map[string]any
		if rows.Scan(&id, &typ, &name, &raw) == nil && json.Unmarshal(raw, &config) == nil {
			targets = append(targets, map[string]any{"id": id, "type": typ, "name": name, "config": config})
		}
	}
	return targets
}

// recordOffsite lists the copy that the agent wrote straight to a destination as an upload, and says
// which destinations got none.
func (w *Worker) recordOffsite(j *job, endpoint string, stored map[string]any) (note string, err error) {
	id, _ := stored["id"].(float64)
	remote, _ := stored["remotePath"].(string)
	res, err := w.Store.DB.Exec("INSERT INTO backup_uploads(backup_id,destination_id,status,remote_path,finished_at) VALUES (?,?,'completed',?,UTC_TIMESTAMP(3))", j.payload.BackupID, int64(id), remote)
	if err != nil {
		return "", err
	}
	keyNote := ""
	if uploadID, _ := res.LastInsertId(); strings.HasSuffix(remote, ".enc") {
		if err := w.keepBackupKey(endpoint, uploadID); err != nil {
			keyNote = "; " + noBackupKey(err)
		}
	}
	var name, others string
	_ = w.Store.DB.QueryRow("SELECT name FROM backup_destinations WHERE id=?", int64(id)).Scan(&name)
	_ = w.Store.DB.QueryRow("SELECT COALESCE(GROUP_CONCAT(name SEPARATOR ', '),'') FROM backup_destinations WHERE enabled=1 AND id<>?", int64(id)).Scan(&others)
	note = "stored only at the destination " + name + ": it did not fit on the server"
	if others != "" {
		note += "; no copy at " + others
	}
	return note + keyNote, nil
}

// jobBackupUpload copies a finished backup to one destination.
func (w *Worker) jobBackupUpload(j *job) {
	var backupID int64
	var backupPath, typ, name, endpoint string
	var config, secret []byte
	if err := w.Store.DB.QueryRow(`SELECT b.id,COALESCE(NULLIF(b.encrypted_path,''),NULLIF(b.archive_path,''),b.path),d.type,d.name,d.config,d.secret ,n.endpoint FROM backup_uploads u JOIN backups b ON b.id=u.backup_id JOIN backup_destinations d ON d.id=u.destination_id
		LEFT JOIN accounts a ON a.id=b.account_id JOIN nodes n ON n.id=`+store.BackupNode+` WHERE u.id=?`, j.payload.UploadID).Scan(&backupID, &backupPath, &typ, &name, &config, &secret, &endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	var cfg map[string]any
	_ = json.Unmarshal(config, &cfg)
	sec, err := security.OpenDestination(secret)
	if err != nil {
		message := "the destination's login does not open: " + err.Error()
		_, _ = w.Store.DB.Exec("UPDATE backup_uploads SET status='failed',error=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", message, j.payload.UploadID)
		j.fail(message)
		return
	}
	// Also on a retry: retention leaves a backup alone while an upload of it runs.
	_, _ = w.Store.DB.Exec("UPDATE backup_uploads SET status='running',error='',finished_at=NULL WHERE id=?", j.payload.UploadID)
	j.log.step("uploading to destination %s (%s)", name, typ)
	result, err := w.Agent.Call(endpoint, "backup.destination", map[string]any{"action": "upload", "type": typ, "config": cfg, "secret": sec, "path": backupPath, "name": name})
	if err != nil {
		_, _ = w.Store.DB.Exec("UPDATE backup_uploads SET status='failed',error=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", err.Error(), j.payload.UploadID)
		j.fail(err.Error())
		return
	}
	remote, _ := result["remotePath"].(string)
	if how, _ := result["verified"].(string); how != "" {
		j.log.step("the copy at the destination is the same (checked by %s)", how)
	}
	// Completed first: keepBackupKey gives the key to the server's completed uploads.
	_, _ = w.Store.DB.Exec("UPDATE backup_uploads SET status='completed',remote_path=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", remote, j.payload.UploadID)
	keyNote := ""
	if strings.HasSuffix(remote, ".enc") {
		if err := w.keepBackupKey(endpoint, j.payload.UploadID); err != nil {
			keyNote = noBackupKey(err) // on the Jobs page, not only in the job's log
		}
	}
	if j.payload.DropArchive {
		// The upload is done either way; retention deletes the file later.
		if err := w.dropUploadedArchive(endpoint, backupID); err != nil {
			log.Printf("backup %d: local archive kept: %v", backupID, err)
		}
	}
	if keyNote != "" {
		j.finish("completed", keyNote)
		return
	}
	j.done()
}

// pruneBackups deletes the off-site copies and local files of the given backups, then
// their rows. Each item has id, path, encrypted and archive.
func (w *Worker) pruneBackups(endpoint string, remove []map[string]any) error {
	return w.pruneBackupsWith(endpoint, remove, nil)
}

// pruneBackupsWith is pruneBackups with more fields for the agent's backup.prune.
func (w *Worker) pruneBackupsWith(endpoint string, remove []map[string]any, extra map[string]any) error {
	paths, leftover := []any{}, []string{}
	removed := remove[:0:0]
	for _, r := range remove {
		// Pinned since retention chose it: deleting the copies before it may have taken minutes.
		var pinned bool
		if err := w.Store.DB.QueryRow("SELECT pinned FROM backups WHERE id=?", r["id"]).Scan(&pinned); err != nil || pinned {
			continue
		}
		removed = append(removed, r)
		paths = append(paths, r["path"])
		if encrypted, _ := r["encrypted"].(string); encrypted != "" {
			paths = append(paths, encrypted)
		}
		if archive, _ := r["archive"].(string); archive != "" {
			paths = append(paths, archive)
		}
		backupID, _ := r["id"].(int64)
		uploads, _ := w.Store.DB.Query(`SELECT u.remote_path,d.type,d.config,d.secret FROM backup_uploads u JOIN backup_destinations d ON d.id=u.destination_id WHERE u.backup_id=? AND u.remote_path<>''`, backupID)
		if uploads != nil {
			for uploads.Next() {
				var remote, typ string
				var config, secret []byte
				if uploads.Scan(&remote, &typ, &config, &secret) == nil {
					var cfg map[string]any
					_ = json.Unmarshal(config, &cfg)
					sec, err := security.OpenDestination(secret)
					if err != nil {
						log.Printf("retention: a destination's login does not open: %v", err)
						continue
					}
					if _, err := w.Agent.Call(endpoint, "backup.destination", map[string]any{"action": "delete", "type": typ, "config": cfg, "secret": sec, "remotePath": remote}); err != nil {
						// The copy on the server goes all the same (a dead destination must not fill
						// the disk); the one left behind is named, since its row goes too.
						leftover = append(leftover, typ+": "+remote)
						log.Printf("retention: remote copy %s (%s) not deleted: %v", remote, typ, err)
					}
				}
			}
			uploads.Close()
		}
	}
	args := map[string]any{"paths": paths}
	for k, v := range extra {
		args[k] = v
	}
	if _, err := w.Agent.Call(endpoint, "backup.prune", args); err != nil {
		return err
	}
	for _, r := range removed {
		_, _ = w.Store.DB.Exec("DELETE FROM backups WHERE id=?", r["id"])
	}
	if len(leftover) > 0 {
		notify.Admin(w.Store.DB, "job_failed", fmt.Sprintf("%d old backup copies could not be deleted on a destination", len(leftover)),
			"These copies are past their retention and no longer listed in the panel. Delete them on the destination by hand:\n"+strings.Join(leftover[:min(len(leftover), 50)], "\n"))
	}
	return nil
}

// backupDomains runs one of backup.create's domain queries.
func (w *Worker) backupDomains(query string, accountID int64) ([]any, error) {
	rows, err := w.Store.DB.Query(query, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	domains := []any{}
	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err != nil {
			return nil, err
		}
		domains = append(domains, domain)
	}
	return domains, rows.Err()
}

// databasesWithUsers lists the databases backup.create saves, and every database user of the account.
// Never a PostgreSQL row from before: a MariaDB database of that name is not this account's.
func (w *Worker) databasesWithUsers(accountID int64) (names, users []any, err error) {
	rows, err := w.Store.DB.Query("SELECT name,username FROM account_databases WHERE account_id=? AND status='active' AND engine<>'postgres' UNION SELECT db_name,db_user FROM app_services WHERE account_id=? AND db_name<>''", accountID, accountID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	names, users = []any{}, []any{}
	for rows.Next() {
		var name, user string
		if err := rows.Scan(&name, &user); err != nil {
			return nil, nil, err
		}
		names = append(names, name)
		users = append(users, user)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	// The account's further users: their rights belong in the backup too.
	more, err := w.Store.DB.Query("SELECT username FROM account_database_users WHERE account_id=? ORDER BY username", accountID)
	if err != nil {
		return nil, nil, err
	}
	defer more.Close()
	for more.Next() {
		var user string
		if err := more.Scan(&user); err != nil {
			return nil, nil, err
		}
		users = append(users, user)
	}
	return names, users, more.Err()
}

// accountDatabases lists an account's databases, app databases included (as backup.create).
func (w *Worker) accountDatabases(accountID int64) ([]any, error) {
	rows, err := w.Store.DB.Query("SELECT name FROM account_databases WHERE account_id=? AND status='active' AND engine<>'postgres' UNION SELECT db_name FROM app_services WHERE account_id=? AND db_name<>''", accountID, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	dbs := []any{}
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil {
			dbs = append(dbs, name)
		}
	}
	return dbs, rows.Err()
}
