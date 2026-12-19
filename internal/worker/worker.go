// Package worker runs the job queue. The API inserts rows into the jobs table; the
// worker takes them one at a time, asks the node agent to do the work, and records
// the result. A few long customer jobs run beside the queue in background slots.
package worker

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/autossl"
	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/phprt"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
	"otonopanel/v3/internal/updatesched"
)

// Worker holds what a job needs: the database and the agent client.
type Worker struct {
	Store *store.Store
	Agent agent.Client
}

// longJobSlots bounds the customer jobs that run beside the queue (module installs,
// WordPress updates and copies, catalog downloads). They can take minutes.
var longJobSlots = make(chan struct{}, 4)

// updateHandedOff stops the job loop while a panel update is prepared and after it is
// handed to the agent: the update restarts the agent and otonod, which would cut a job
// in the middle. The restart clears it.
var updateHandedOff atomic.Bool

// webConfigLevel is raised when site.apply writes vhosts or pools that existing sites
// must get too; Start queues site.apply for every live site once per level.
const webConfigLevel = "4" // 3: OpenLiteSpeed proxy secret; 4: web stack (Listen lines in 00-otono-stack.conf)

// background runs fn off the job loop. processOne only picks a long job when a slot is
// free (and only this loop takes slots), so the inline fallback is a safety net. A panic
// in fn fails the job through finish.
func (w *Worker) background(finish func(status, message string), fn func()) {
	select {
	case longJobSlots <- struct{}{}:
		go func() {
			defer func() { <-longJobSlots }()
			// A panic here would stop otonod; it fails the job instead, so its
			// "queued or running" guard does not block until the next start.
			defer func() {
				if r := recover(); r != nil {
					log.Printf("worker: background job panic: %v", r)
					finish("failed", fmt.Sprintf("internal error: %v", r))
				}
			}()
			fn()
		}()
	default:
		fn()
	}
}

// updateSettled asks the local agent whether no panel update is being applied; an agent
// that does not answer counts as not settled.
func (w *Worker) updateSettled() bool {
	var endpoint string
	if w.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint) != nil {
		return true
	}
	result, err := w.Agent.Call(endpoint, "panel.update.status", map[string]any{})
	if err != nil {
		return false
	}
	status, _ := result["status"].(map[string]any)
	state, _ := status["state"].(string)
	return state != "applying"
}

// Start cleans up after a restart, queues the one-time catch-up jobs, and starts the
// job loop. The loop takes one job every 2 seconds and polls account moves every 15.
// Both run on one goroutine, so a slow job delays the jobs behind it.
func (w *Worker) Start(ctx context.Context) {
	// A job that is safe to run twice (store.RetryableJobs) goes back to the queue, up to 3
	// starts in all, so a restart does not lose it.
	requeue := []string{}
	for jobType := range store.RetryableJobs {
		requeue = append(requeue, "'"+jobType+"'") // constants from store, not input
	}
	if res, err := w.Store.DB.Exec(`UPDATE jobs SET status='queued', started_at=NULL, error=NULL WHERE status='running' AND attempts < 3 AND type IN (` + strings.Join(requeue, ",") + `)`); err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			log.Printf("job worker: %d interrupted jobs queued again", n)
		}
	}
	// No other job survives a restart: report it instead of leaving it running, where it would
	// block its own "queued or running" guard for good. account.move is the exception:
	// pollMoves picks it up again.
	if res, err := w.Store.DB.Exec(`UPDATE jobs SET status='failed', finished_at=UTC_TIMESTAMP(3), error='interrupted by a panel restart; start it again', payload=JSON_REMOVE(payload,'$.adminPassword') WHERE status='running' AND type <> 'account.move'`); err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			notify.Admin(w.Store.DB, "job_failed", fmt.Sprintf("%d jobs interrupted by a panel restart", n), fmt.Sprintf("%d running jobs were marked failed after a panel restart. See the Jobs page.", n))
		}
	}
	w.releaseHomeBackups()
	_, _ = w.Store.DB.Exec(`UPDATE migrations SET status='failed',message='interrupted by a panel restart; start it again',finished_at=UTC_TIMESTAMP(3) WHERE status IN ('queued','running') AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.status='queued' AND JSON_VALUE(j.payload,'$.migrationId')=migrations.id)`)
	// Rows from older builds still hold passwords and keys (finish removes them now).
	_, _ = w.Store.DB.Exec(`UPDATE jobs SET payload=JSON_REMOVE(payload,'$.password','$.passwordHash','$.privateKey','$.key','$.token','$.adminPassword') WHERE status IN ('completed','failed') AND JSON_VALID(payload) AND (JSON_EXISTS(payload,'$.password') OR JSON_EXISTS(payload,'$.passwordHash') OR JSON_EXISTS(payload,'$.privateKey') OR JSON_EXISTS(payload,'$.key') OR JSON_EXISTS(payload,'$.token') OR JSON_EXISTS(payload,'$.adminPassword'))`)
	_, _ = w.Store.DB.Exec(`UPDATE app_services SET status='failed', last_error='interrupted by a panel restart' WHERE status='queued' AND id IN (SELECT CAST(JSON_VALUE(payload,'$.appId') AS UNSIGNED) FROM jobs WHERE status='failed' AND type IN ('wordpress.install','wordpress.staging','catalog.install') AND error LIKE 'interrupted by a panel restart%')`)
	// Archives made from now on never hold mysql-data; backup_download.go probes only older
	// ones. shortcut: a remote node still on an older agent would make archives with it
	// after this stamp; upgrade nodes together with the panel.
	if since, _ := w.Store.Setting("backup.archiveCleanSince", "").(string); since == "" {
		_ = w.Store.SetSetting("backup.archiveCleanSince", time.Now().UTC().Format(time.RFC3339))
	}
	// Every domain of an active account is a mail domain; domains from before that rule get one now.
	w.ensureMailDomains(0)
	// Mailboxes from before mail lived in the account home move there once (agent mail_home.go).
	// Suspended accounts' mailboxes move when they are unsuspended (account.unsuspend below).
	if done, _ := w.Store.Setting("mail.homeMoveQueued", "").(string); done == "" {
		if _, err := w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'mail.home.move','queued',JSON_OBJECT('mailboxId',b.id)
			FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id WHERE a.status='active' AND b.status='active' ORDER BY b.id`); err != nil {
			log.Printf("mail home move: %v", err)
		} else {
			_ = w.Store.SetSetting("mail.homeMoveQueued", time.Now().UTC().Format(time.RFC3339))
		}
	}
	// Mail domains from before automatic DKIM/SPF/DMARC get it once (unless Tweak settings turned DKIM off).
	if w.Store.TweakBool("mail.dkim_new_domains") {
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'mail.auth','queued',CONCAT('{"mailDomainId":',m.id,'}') FROM mail_domains m JOIN dns_zones z ON z.account_id=m.account_id AND z.domain=m.domain
			WHERE m.status='active' AND NOT EXISTS (SELECT 1 FROM dns_records r WHERE r.zone_id=z.id AND r.name='otono._domainkey' AND r.type='TXT')
			AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.type='mail.auth' AND j.status IN ('queued','running') AND JSON_VALUE(j.payload,'$.mailDomainId')=m.id)`)
	}
	// Web server config generated by site.apply changed in a way existing sites need
	// (Phase 6 hardening): re-apply every live site once per level.
	if level, _ := w.Store.Setting("web.configLevel", "").(string); level != webConfigLevel {
		if _, err := w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',CONCAT('{"siteId":',s.id,'}') FROM sites s JOIN accounts a ON a.id=s.account_id WHERE a.status='active' AND s.status NOT IN ('suspended','terminated')`); err == nil {
			_ = w.Store.SetSetting("web.configLevel", webConfigLevel)
		}
	}
	// While a panel update is applied the helper may still roll back and restore the
	// database dump: jobs run now would vanish from the database but not from the system.
	// Jobs wait until the agent answers that none is; checked in the background so
	// otonod starts serving at once (the helper's health check needs it).
	updateHandedOff.Store(true)
	go func() {
		deadline := time.Now().Add(45 * time.Minute)
		for !w.updateSettled() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Second)
		}
		updateHandedOff.Store(false)
	}()
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		var lastMovePoll time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := w.processOne(); err != nil {
					log.Printf("job worker: %v", err)
				}
				if time.Since(lastMovePoll) >= 15*time.Second {
					lastMovePoll = time.Now()
					w.pollMoves()
					w.reapStuck()
					w.queueDriftCheck()
					w.pruneJobLogs()
					w.pruneSiteLogs()
				}
			}
		}
	}()
}

// jobTimeout is how long a job may stay running before reapStuck fails it. Agent calls end
// after 10 minutes at most, so only a lost goroutine or a handler that never calls finish
// gets this old. account.move is left to pollMoves.
const jobTimeout = 6 * time.Hour

// jobLog writes one job's progress lines; it keeps at most jobLogMax of them.
type jobLog struct {
	db *sql.DB
	id int64
	mu sync.Mutex
	n  int
}

const jobLogMax = 500

func (w *Worker) jobLogger(id int64) *jobLog { return &jobLog{db: w.Store.DB, id: id} }

// step adds a timestamped line.
func (l *jobLog) step(format string, args ...any) {
	l.add([]string{time.Now().Format("15:04:05") + " " + fmt.Sprintf(format, args...)})
}

// agentLines takes the agent's lines (already timestamped) and its percentage.
func (l *jobLog) agentLines(lines []string, percent int) {
	l.add(lines)
	if percent >= 0 && percent <= 100 {
		_, _ = l.db.Exec("UPDATE jobs SET progress=? WHERE id=?", percent, l.id)
	}
}

func (l *jobLog) add(lines []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range lines {
		if l.n >= jobLogMax-1 && !strings.HasSuffix(line, " done") && !strings.HasSuffix(line, " failed") {
			continue // the last slot stays for the end line
		}
		if len(line) > 1000 {
			line = line[:1000]
		}
		if _, err := l.db.Exec("INSERT INTO job_log(job_id,line) VALUES (?,?)", l.id, line); err == nil {
			l.n++
		}
	}
}

// pruneJobLogs drops the progress lines of jobs that ended more than 30 days ago.
func (w *Worker) pruneJobLogs() {
	if time.Now().Minute() != 7 { // shortcut: a few runs in one minute of the hour, without a separate timer
		return
	}
	_, _ = w.Store.DB.Exec(`DELETE l FROM job_log l JOIN jobs j ON j.id=l.job_id WHERE j.finished_at < UTC_TIMESTAMP() - INTERVAL 30 DAY`)
}

// reapStuck fails jobs that have been running longer than jobTimeout, so they stop
// blocking their "queued or running" guards, and tells the administrator. It runs on the
// job loop, so it catches lost background jobs, not a handler that hangs the loop itself.
// shortcut: a reaped job that still ends later overwrites this result with its own (finish
// has no status check); add a run token to the row if that ever matters.
func (w *Worker) reapStuck() {
	rows, err := w.Store.DB.Query(`SELECT id,type FROM jobs WHERE status='running' AND type <> 'account.move' AND started_at < UTC_TIMESTAMP(3) - INTERVAL 6 HOUR`)
	if err != nil {
		return
	}
	type stuck struct {
		id  int64
		typ string
	}
	jobs := []stuck{}
	for rows.Next() {
		var j stuck
		if rows.Scan(&j.id, &j.typ) == nil {
			jobs = append(jobs, j)
		}
	}
	rows.Close()
	for _, j := range jobs {
		res, err := w.Store.DB.Exec(`UPDATE jobs SET status='failed', finished_at=UTC_TIMESTAMP(3), error='timed out: running for more than 6 hours; start it again', payload=JSON_REMOVE(payload,'$.password','$.passwordHash','$.privateKey','$.key','$.token','$.adminPassword') WHERE id=? AND status='running'`, j.id)
		if err != nil {
			continue
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		_, _ = w.Store.DB.Exec(`UPDATE app_services SET status='failed', last_error='timed out' WHERE status='queued' AND id=(SELECT CAST(JSON_VALUE(payload,'$.appId') AS UNSIGNED) FROM jobs WHERE id=? AND type IN ('wordpress.install','wordpress.staging','catalog.install'))`, j.id)
		notify.Admin(w.Store.DB, "job_failed", fmt.Sprintf("job %d (%s) timed out", j.id, j.typ), fmt.Sprintf("Job %d (%s) ran for more than 6 hours and was marked failed. See the Jobs page.", j.id, j.typ))
	}
	w.releaseHomeBackups()
}

// releaseHomeBackups frees account backups whose job ended without updating them (a panel
// restart, a timeout, a failure before the agent call): a row left queued, running or
// restoring would block the account's next backup or restore for good.
func (w *Worker) releaseHomeBackups() {
	active := `EXISTS (SELECT 1 FROM jobs j WHERE j.type IN ('backup.create','backup.restore') AND j.status IN ('queued','running') AND JSON_VALUE(j.payload,'$.backupId')=b.id)`
	_, _ = w.Store.DB.Exec(`UPDATE backups b SET b.status='failed', b.error='interrupted; create it again', b.finished_at=UTC_TIMESTAMP(3) WHERE b.type='home' AND b.status IN ('queued','running') AND NOT ` + active)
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
	if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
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
	rows, err := w.Store.DB.Query("SELECT id,type,config,secret FROM backup_destinations WHERE enabled=1")
	if err != nil {
		return err
	}
	for rows.Next() {
		var d destination
		var config, secret []byte
		if rows.Scan(&d.id, &d.typ, &config, &secret) == nil {
			_ = json.Unmarshal(config, &d.config)
			_ = json.Unmarshal(secret, &d.secret)
			dests = append(dests, d)
		}
	}
	rows.Close()
	var problems []string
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
func (w *Worker) queueBackupUploads(backupID int64, path string) {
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
	for _, destinationID := range ids {
		res, err := w.Store.DB.Exec("INSERT INTO backup_uploads(backup_id,destination_id,status) VALUES (?,?,'queued')", backupID, destinationID)
		if err != nil {
			continue
		}
		uploadID, _ := res.LastInsertId()
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('backup.upload','queued',?)`, fmt.Sprintf(`{"uploadId":%d}`, uploadID))
	}
}

// longJobTypesSQL are the job types that take a long-job slot (processOne).
const longJobTypesSQL = `'wordpress.install','wordpress.update','wordpress.staging','catalog.install','software.module','mail.scanners','web.stack','migration.transfer','account.convert','mail.import'`

// importBlocksSQL are the jobs of an account that wait for its running mailbox import. The import
// can take an hour, and the customer picks the server it reads from, so the account's other jobs
// (its suspension too) do not.
const importBlocksSQL = `'mail.import','mail.mailbox.delete','mail.home.move','account.terminate','account.move','account.convert','backup.restore','migration.restore'`

// JobAccountSQL is the account a job's payload concerns, from whichever id it carries, or
// NULL (server-wide jobs, which are never held back). col is a trusted column name.
func JobAccountSQL(col string) string {
	v := func(key string) string { return "JSON_VALUE(" + col + ",'$." + key + "')" }
	return `COALESCE(CAST(` + v("accountId") + ` AS UNSIGNED),
		(SELECT account_id FROM sites WHERE id=` + v("siteId") + `),
		(SELECT account_id FROM backups WHERE id=` + v("backupId") + `),
		(SELECT account_id FROM dns_zones WHERE id=` + v("zoneId") + `),
		(SELECT account_id FROM mail_domains WHERE id=` + v("mailDomainId") + `),
		(SELECT d.account_id FROM mailboxes b JOIN mail_domains d ON d.id=b.domain_id WHERE b.id=` + v("mailboxId") + `),
		(SELECT account_id FROM app_services WHERE id=` + v("appId") + `),
		(SELECT account_id FROM git_deployments WHERE id=` + v("deploymentId") + `))`
}

// processOne takes the oldest queued job, marks it running, and runs its handler.
// Most handlers end with finish(). A returned error means the queue itself failed
// (database trouble), not the job. Handlers that call background() return at once
// and finish from their goroutine. account.move stays running until pollMoves ends
// it, and panel.update can put itself back in the queue.
func (w *Worker) processOne() error {
	if updateHandedOff.Load() {
		return nil
	}
	var id int64
	var jobType string
	var payloadRaw []byte
	// One account, one job at a time: a job waits while a background job of the same account
	// runs (a terminate must not delete a home a WordPress install is writing to). Jobs of
	// other accounts move on meanwhile. account.move runs for hours and is not counted.
	sameAccountRunning := `NOT EXISTS (SELECT 1 FROM jobs r WHERE r.status='running' AND r.type<>'account.move' AND (r.type<>'mail.import' OR q.type IN (` + importBlocksSQL + `)) AND ` +
		JobAccountSQL("r.payload") + ` = ` + JobAccountSQL("q.payload") + `)` +
		// Two imports at a time on the server: each can hold a long-job slot for an hour.
		` AND (q.type<>'mail.import' OR (SELECT COUNT(*) FROM jobs m WHERE m.type='mail.import' AND m.status='running')<2)`
	// A panel update restarts the panel, so it waits for the running long jobs; the short jobs
	// behind it keep moving, but no new long one starts, or the update would never get its turn.
	slotsBusy := len(longJobSlots) == cap(longJobSlots)
	if len(longJobSlots) > 0 {
		sameAccountRunning += ` AND q.type<>'panel.update'`
		var update int
		if err := w.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='panel.update' AND status='queued'").Scan(&update); err != nil {
			return err
		}
		slotsBusy = slotsBusy || update > 0
	}
	query := `SELECT id,type,payload FROM jobs q WHERE status='queued' AND ` + sameAccountRunning + ` ORDER BY id LIMIT 1`
	if slotsBusy {
		// Every slot is busy (or kept for the update): long customer jobs wait, the rest of the queue keeps moving.
		// An account's jobs still run in order: one queued behind its own waiting long job waits too.
		query = `SELECT id,type,payload FROM jobs q WHERE status='queued' AND type NOT IN (` + longJobTypesSQL + `) AND ` + sameAccountRunning +
			` AND NOT EXISTS (SELECT 1 FROM jobs o WHERE o.status='queued' AND o.id<q.id AND o.type<>'mail.import' AND o.type IN (` + longJobTypesSQL + `) AND ` +
			JobAccountSQL("o.payload") + ` = ` + JobAccountSQL("q.payload") + `) ORDER BY id LIMIT 1`
	}
	err := w.Store.DB.QueryRow(query).Scan(&id, &jobType, &payloadRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	// Claim the job. The status check makes a second claim of the same row change nothing.
	res, err := w.Store.DB.Exec(`UPDATE jobs SET status='running', started_at=UTC_TIMESTAMP(3), attempts=attempts+1 WHERE id=? AND status='queued'`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	// The job's progress log (job_log): its own steps, and the agent's while a call runs.
	jl := w.jobLogger(id)
	jl.step("started")
	// finish records the result. The message of a completed job (a step that did not work) goes
	// into the error column too: only administrators see it there.
	finish := func(status, message string) {
		if status == "completed" {
			jl.step("done")
		} else {
			jl.step("failed") // the error text can hold secrets: it stays in the job's error column
		}
		// Passwords, private keys (privateKey, key) and the cPanel token are needed only by this run; a job
		// row is kept for the Jobs page, so they must not stay in it. MariaDB ignores
		// paths that are not there.
		_, _ = w.Store.DB.Exec(`UPDATE jobs SET payload=JSON_REMOVE(payload,'$.password','$.passwordHash','$.privateKey','$.key','$.token','$.adminPassword') WHERE id=? AND JSON_VALID(payload)`, id)
		if status == "completed" {
			_, _ = w.Store.DB.Exec(`UPDATE jobs SET status='completed', finished_at=UTC_TIMESTAMP(3), error=NULLIF(?,'') WHERE id=?`, message, id)
		} else {
			_, _ = w.Store.DB.Exec(`UPDATE jobs SET status='failed', finished_at=UTC_TIMESTAMP(3), error=? WHERE id=?`, message, id)
			// The error text can hold secrets (e.g. a failed wp-cli command line), so it stays on the Jobs page.
			notify.Admin(w.Store.DB, "job_failed", fmt.Sprintf("job %d (%s) failed", id, jobType), fmt.Sprintf("Job %d (%s) failed. See the Jobs page for details.", id, jobType))
		}
	}
	// From here the agent calls of this job carry its id, and their progress lines land in
	// its log (agent jobs.go).
	w = &Worker{Store: w.Store, Agent: agent.Client{Job: id, Progress: jl.agentLines}}
	// A panic in a handler fails this job instead of stopping otonod.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("worker: job %d (%s) panic: %v", id, jobType, r)
			finish("failed", fmt.Sprintf("internal error: %v", r))
		}
	}()
	// payload is the union of the fields of every job type; each handler reads its own.
	var payload struct {
		AccountID      int64          `json:"accountId"`
		BackupID       int64          `json:"backupId"`
		Recreate       bool           `json:"recreate"`
		RestoreBackup  int64          `json:"restoreBackupId"`
		Tier           string         `json:"tier"`
		ZoneID         int64          `json:"zoneId"`
		CertificateID  int64          `json:"certificateId"`
		FTPID          int64          `json:"ftpId"`
		Password       string         `json:"password"`
		PasswordHash   string         `json:"passwordHash"`
		MailDomainID   int64          `json:"mailDomainId"`
		MailboxID      int64          `json:"mailboxId"`
		ForwarderID    int64          `json:"forwarderId"`
		Script         string         `json:"script"`
		Source         string         `json:"source"`
		Destination    string         `json:"destination"`
		Remove         bool           `json:"remove"`
		Spamassassin   bool           `json:"spamassassin"`
		Greylisting    bool           `json:"greylisting"`
		Boxtrapper     bool           `json:"boxtrapper"`
		Mailscanner    bool           `json:"mailscanner"`
		Spam           *bool          `json:"spam"`
		Antivirus      *bool          `json:"antivirus"`
		Stack          string         `json:"stack"`
		ArchiveAddress string         `json:"archiveAddress"`
		MaxClients     int            `json:"maxClients"`
		MaxPerIP       int            `json:"maxPerIP"`
		PassiveMin     int            `json:"passiveMin"`
		PassiveMax     int            `json:"passiveMax"`
		Banner         string         `json:"banner"`
		Staging        bool           `json:"staging"`
		SiteID         int64          `json:"siteId"`
		DatabaseID     int64          `json:"databaseId"`
		RemoteHosts    []string       `json:"remoteHosts"`
		Enabled        bool           `json:"enabled"`
		UploadID       int64          `json:"uploadId"`
		MigrationID    int64          `json:"migrationId"`
		Existing       bool           `json:"existing"`
		Rebuild        bool           `json:"rebuild"`
		DeploymentID   int64          `json:"deploymentId"`
		Challenge      string         `json:"challenge"`
		Version        string         `json:"version"`
		Handler        string         `json:"handler"`
		INI            map[string]any `json:"ini"`
		Extension      string         `json:"extension"`
		Enable         bool           `json:"enable"`
		Username       string         `json:"username"`
		HomeDir        string         `json:"homeDir"`
		Compressed     bool           `json:"compressed"`
		Email          string         `json:"email"`
		Certificate    string         `json:"certificate"`
		PrivateKey     string         `json:"privateKey"`
		PreviousStatus string         `json:"previousStatus"`
		AppID          int64          `json:"appId"`
		Title          string         `json:"title"`
		AdminUser      string         `json:"adminUser"`
		AdminPassword  string         `json:"adminPassword"`
		AdminEmail     string         `json:"adminEmail"`
		Domain         string         `json:"domain"`
		IPAddress      string         `json:"ipAddress"`
		PackageID      int64          `json:"packageId"`
		QuotaMB        *int64         `json:"quotaMb"`
		Sites          bool           `json:"sites"`
		Base           string         `json:"base"`
		Mode           string         `json:"mode"`
		Days           int            `json:"days"`
		Folder         string         `json:"folder"`
		ListID         int64          `json:"listId"`
		SourceAppID    int64          `json:"sourceAppId"`
		Core           bool           `json:"core"`
		Plugins        bool           `json:"plugins"`
		Themes         bool           `json:"themes"`
		Kind           string         `json:"kind"`
		Name           string         `json:"name"`
		Action         string         `json:"action"`
	}
	// A payload that does not parse is not an error here: the handler runs with zero values.
	_ = json.Unmarshal(payloadRaw, &payload)
	switch jobType {
	case "migration.transfer":
		var host, account, endpoint string
		if err := w.Store.DB.QueryRow(`SELECT source_host,source_account,(SELECT endpoint FROM nodes ORDER BY id LIMIT 1) FROM migrations WHERE id=?`, payload.MigrationID).Scan(&host, &account, &endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		var raw map[string]any
		_ = json.Unmarshal(payloadRaw, &raw)
		raw["action"] = "start"
		migrationID := payload.MigrationID
		fail := func(message string) {
			_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", message, migrationID)
			finish("failed", message)
		}
		// The remote backup and the download can take hours, longer than one agent call:
		// the agent runs it in the background and this loop asks for its state.
		w.background(finish, func() {
			if _, err := w.Agent.Call(endpoint, "migration.transfer", raw); err != nil {
				fail(err.Error())
				return
			}
			_, _ = w.Store.DB.Exec("UPDATE migrations SET status='running',progress=10,message='connecting' WHERE id=?", migrationID)
			deadline := time.Now().Add(4 * time.Hour)
			for time.Now().Before(deadline) {
				time.Sleep(15 * time.Second)
				state, err := w.Agent.Call(endpoint, "migration.transfer", map[string]any{"action": "status", "migrationId": migrationID})
				if err != nil {
					fail(err.Error())
					return
				}
				phase, _ := state["phase"].(string)
				if done, _ := state["done"].(bool); done {
					if message, _ := state["error"].(string); message != "" {
						fail(message)
						return
					}
					archive, _ := state["archivePath"].(string)
					_, _ = w.Store.DB.Exec("UPDATE migrations SET status='completed',progress=100,message='archive downloaded; restore it from Restore archive',archive_path=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", archive, migrationID)
					finish("completed", "")
					return
				}
				progress := 20
				if strings.HasPrefix(phase, "downloading") {
					progress = 60
					if mb, ok := state["bytesDone"].(float64); ok {
						phase += fmt.Sprintf(" (%.0f MB)", mb/1024/1024)
					}
				}
				_, _ = w.Store.DB.Exec("UPDATE migrations SET progress=?,message=? WHERE id=?", progress, phase, migrationID)
			}
			fail("the transfer did not finish within 4 hours")
		})
		return nil
	case "migration.restore":
		var archive, username, home, domain, endpoint, accountStatus string
		var accountID int64
		if err := w.Store.DB.QueryRow(`SELECT m.archive_path,a.username,a.home_dir,a.domain,n.endpoint,a.status,a.id FROM migrations m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.id=?`, payload.MigrationID).Scan(&archive, &username, &home, &domain, &endpoint, &accountStatus, &accountID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message='target account no longer exists',finished_at=UTC_TIMESTAMP(3) WHERE id=? AND status IN ('queued','running')", payload.MigrationID)
			}
			finish("failed", err.Error())
			return nil
		}
		if accountStatus != "active" {
			message := "target account is not active (" + accountStatus + "); provision it before restoring"
			_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", message, payload.MigrationID)
			finish("failed", message)
			return nil
		}
		_, _ = w.Store.DB.Exec("UPDATE migrations SET progress=25,message='extracting archive' WHERE id=?", payload.MigrationID)
		failMigration := func(message string) {
			_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", message, payload.MigrationID)
			finish("failed", message)
		}
		info, err := w.Agent.Call(endpoint, "migration.inspect", map[string]any{"archivePath": archive, "username": username})
		if err != nil {
			failMigration(err.Error())
			return nil
		}
		if exists, known := info["userExists"].(bool); known && !exists {
			// A rebuilt server: the panel database came back from its backup, the account's Linux
			// user, home and web server files did not. Set them up, then run this restore again.
			if payload.Rebuild {
				failMigration("the account's Linux user is still missing after it was set up again")
				return nil
			}
			_, _ = w.Store.DB.Exec("UPDATE migrations SET message='setting the account up on this server again' WHERE id=?", payload.MigrationID)
			if _, err := w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.provision','queued',?)`, fmt.Sprintf(`{"accountId":%d,"rebuild":true,"migrationId":%d}`, accountID, payload.MigrationID)); err != nil {
				failMigration(err.Error())
				return nil
			}
			finish("completed", "")
			return nil
		}
		if own, _ := info["snapshot"].(bool); own {
			notes, err := w.restoreArchive(accountID, username, home, archive, endpoint, payload.Existing)
			if err != nil {
				failMigration(err.Error())
				return nil
			}
			message := "restore completed"
			if len(notes) > 0 {
				message += "; not restored: " + strings.Join(notes, "; ")
				if r := []rune(message); len(r) > 900 {
					message = string(r[:900]) + " (audit log)"
				}
			}
			_ = w.Store.Audit(0, "system", "account.restored", "migration", strconv.FormatInt(payload.MigrationID, 10), map[string]any{"account": username, "notRestored": notes})
			_, _ = w.Store.DB.Exec("UPDATE migrations SET status='completed',progress=100,message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", message, payload.MigrationID)
			finish("completed", "")
			return nil
		}
		// A restore over an account replaces the databases it owns (agent migration.go).
		owned, _ := w.accountDatabases(accountID)
		result, err := w.Agent.Call(endpoint, "migration.restore", map[string]any{"archivePath": archive, "username": username, "homeDir": home, "domain": domain, "domains": w.accountDomains(accountID), "ownedDatabases": owned})
		if err != nil {
			_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", err.Error(), payload.MigrationID)
			finish("failed", err.Error())
			return nil
		}
		mapped := 0
		if raw, ok := result["databases"].([]any); ok {
			users := map[string]any{}
			if u, ok := result["databaseUsers"].(map[string]any); ok {
				users = u
			}
			for _, item := range raw {
				db := fmt.Sprint(item)
				dbUser := username
				if u, ok := users[db].(string); ok && u != "" {
					dbUser = u
				}
				res, err := w.Store.DB.Exec(`INSERT IGNORE INTO account_databases(account_id,engine,name,username,status,charset,remote_hosts) VALUES (?,'mariadb',?,?,'active','utf8mb4','[]')`, accountID, db, dbUser)
				if err == nil {
					if n, _ := res.RowsAffected(); n > 0 {
						mapped++
					}
				}
			}
		}
		message := "restore completed"
		if mapped > 0 {
			message = fmt.Sprintf("restore completed; %d databases mapped", mapped)
		}
		if moved := anyList(result["phpDirectivesMoved"]); len(moved) > 0 {
			names := make([]string, 0, 20)
			for _, item := range moved {
				if len(names) == 20 { // the names come from the archive: keep the message short
					names = append(names, fmt.Sprintf("and %d more", len(moved)-20))
					break
				}
				names = append(names, fmt.Sprint(item))
			}
			message += "; php_flag/php_value moved from .htaccess to .user.ini in: " + strings.Join(names, ", ")
		}
		if replaced := anyList(result["replacedDatabases"]); len(replaced) > 0 {
			message += fmt.Sprintf("; %d databases replaced", len(replaced))
		}
		if skipped, ok := result["skippedDatabases"].([]any); ok && len(skipped) > 0 {
			names := make([]string, 0, len(skipped))
			for _, item := range skipped {
				names = append(names, fmt.Sprint(item))
			}
			message += "; skipped (exist already or system schema): " + strings.Join(names, ", ")
		}
		if notImported := w.importCPanelParts(endpoint, accountID, domain, result); len(notImported) > 0 {
			message += "; not imported: " + strings.Join(notImported, "; ")
			_ = w.Store.Audit(0, "system", "migration.not_imported", "migration", strconv.FormatInt(payload.MigrationID, 10), map[string]any{"items": notImported})
		}
		if len(message) > 1000 {
			message = message[:990] + " (audit log)"
		}
		_, _ = w.Store.DB.Exec("UPDATE migrations SET status='completed',progress=100,message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", message, payload.MigrationID)
		// Imported mail lands in /var/vmail; it moves into the account home like all mail.
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'mail.home.move','queued',JSON_OBJECT('mailboxId',b.id)
			FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=?`, accountID)
		finish("completed", "")
		return nil
	case "git.deploy":
		var repo, branch, path, username, home, endpoint string
		if err := w.Store.DB.QueryRow(`SELECT g.repo_url,g.branch,g.path,a.username,a.home_dir,n.endpoint FROM git_deployments g JOIN accounts a ON a.id=g.account_id JOIN nodes n ON n.id=a.node_id WHERE g.id=?`, payload.DeploymentID).Scan(&repo, &branch, &path, &username, &home, &endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		_, _ = w.Store.DB.Exec("UPDATE git_deployments SET status='deploying' WHERE id=?", payload.DeploymentID)
		result, err := w.Agent.Call(endpoint, "git.deploy", map[string]any{"username": username, "homeDir": home, "repoUrl": repo, "branch": branch, "path": path})
		if err != nil {
			_, _ = w.Store.DB.Exec("UPDATE git_deployments SET status='failed',last_error=? WHERE id=?", err.Error(), payload.DeploymentID)
			finish("failed", err.Error())
			return nil
		}
		commit, _ := result["commit"].(string)
		_, _ = w.Store.DB.Exec("UPDATE git_deployments SET status='active',last_commit=?,last_error='',last_deployed_at=UTC_TIMESTAMP(3) WHERE id=?", commit, payload.DeploymentID)
		finish("completed", "")
		return nil
	case "backup.schedule":
		var enabled, includeSuspended int
		var mode string
		if err := w.Store.DB.QueryRow("SELECT enabled,include_suspended,mode FROM backup_settings WHERE id=1").Scan(&enabled, &includeSuspended, &mode); err != nil {
			finish("failed", err.Error())
			return nil
		}
		if enabled == 0 {
			finish("completed", "")
			return nil
		}
		tier := payload.Tier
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
			finish("failed", err.Error())
			return nil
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
		finish("completed", "")
		return nil
	case "panel.backup.upload":
		if err := w.uploadPanelBackup(); err != nil {
			finish("failed", err.Error())
			return nil
		}
		finish("completed", "")
		return nil
	case "backup.retention":
		keep := map[string]int{}
		var daily, weekly, monthly int
		if err := w.Store.DB.QueryRow("SELECT daily_keep,weekly_keep,monthly_keep FROM backup_settings WHERE id=1").Scan(&daily, &weekly, &monthly); err != nil {
			finish("failed", err.Error())
			return nil
		}
		keep["daily"], keep["weekly"], keep["monthly"] = daily, weekly, monthly
		rows, err := w.Store.DB.Query(`SELECT id,COALESCE(account_id,0),username,tier,created_at,path,encrypted_path,archive_path FROM backups b WHERE status='completed' AND path LIKE '/var/backups/otono/snapshots/%'
			AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.status IN ('queued','running') AND ((j.type='backup.restore' AND JSON_VALUE(j.payload,'$.backupId')=b.id) OR (j.type='account.provision' AND JSON_VALUE(j.payload,'$.restoreBackupId')=b.id)))
			ORDER BY account_id,id DESC`)
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		items := []retentionItem{}
		for rows.Next() {
			var it retentionItem
			if rows.Scan(&it.id, &it.accountID, &it.username, &it.tier, &it.created, &it.path, &it.encrypted, &it.archive) == nil {
				items = append(items, it)
			}
		}
		rows.Close()
		remove := []map[string]any{}
		gone := map[string]bool{} // terminated accounts that lost a backup now
		for _, it := range retentionExpired(items, keep, time.Now()) {
			remove = append(remove, map[string]any{"id": it.id, "path": it.path, "encrypted": it.encrypted, "archive": it.archive})
			if it.accountID == 0 && it.username != "" {
				gone[it.username] = true
			}
		}
		if len(remove) > 0 {
			var endpoint string
			_ = w.Store.DB.QueryRow("SELECT endpoint FROM nodes ORDER BY id LIMIT 1").Scan(&endpoint)
			if err := w.pruneBackups(endpoint, remove); err != nil {
				finish("failed", err.Error())
				return nil
			}
			// A terminated account's last backup gone: its restic repository and snapshots
			// folder go too, unless an account of that name exists again (it uses them).
			for username := range gone {
				var left, live int
				_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM backups WHERE username=? AND path LIKE '/var/backups/otono/snapshots/%'", username).Scan(&left)
				_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM accounts WHERE username=?", username).Scan(&live)
				if left == 0 && live == 0 {
					if err := w.pruneBackupsWith(endpoint, nil, map[string]any{"terminate": true, "username": username}); err != nil {
						log.Printf("retention: restic repository of %s: %v", username, err)
					}
				}
			}
		}
		finish("completed", "")
		return nil
	case "database.remote-service":
		var endpoint string
		if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		if _, err := w.Agent.Call(endpoint, "database.remote-service", map[string]any{"enabled": payload.Enabled}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		finish("completed", "")
		return nil
	case "php.configure":
		var endpoint string
		if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		if _, err := w.Agent.Call(endpoint, "php.configure", map[string]any{"version": payload.Version, "handler": payload.Handler, "ini": payload.INI}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		finish("completed", "")
		return nil
	case "php.extension":
		var endpoint string
		if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		if _, err := w.Agent.Call(endpoint, "php.extension", map[string]any{"version": payload.Version, "handler": payload.Handler, "extension": payload.Extension, "enable": payload.Enable}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		// Sites that load it per pool drop it (now on server-wide) or may load it again (now off).
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',CONCAT('{"siteId":',site_id,'}') FROM site_php_settings WHERE extensions<>'[]'`)
		finish("completed", "")
		return nil
	case "site.apply":
		endpoint, call, skip, err := w.sitePayload(payload.SiteID)
		if errors.Is(err, sql.ErrNoRows) {
			finish("completed", "")
			return nil
		} // site or account deleted meanwhile
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		if skip {
			finish("completed", "")
			return nil
		} // applied again on unsuspend
		if _, err := w.Agent.Call(endpoint, "site.apply", call); err != nil {
			_, _ = w.Store.DB.Exec("UPDATE sites SET status='failed' WHERE id=? AND status NOT IN ('suspended','terminated')", payload.SiteID)
			finish("failed", err.Error())
			return nil
		}
		_, _ = w.Store.DB.Exec("UPDATE sites SET status='active' WHERE id=? AND status NOT IN ('suspended','terminated')", payload.SiteID)
		w.selfSignedFallback(endpoint, payload.SiteID)
		var siteAccount int64
		if w.Store.DB.QueryRow("SELECT account_id FROM sites WHERE id=?", payload.SiteID).Scan(&siteAccount) == nil {
			w.ensureMailDomains(siteAccount)
		}
		finish("completed", "")
		return nil
	case "site.delete":
		var domain, endpoint, username string
		if err := w.Store.DB.QueryRow(`SELECT s.domain,n.endpoint,a.username FROM sites s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=a.node_id WHERE s.id=?`, payload.SiteID).Scan(&domain, &endpoint, &username); err != nil {
			finish("failed", err.Error())
			return nil
		}
		// On an error the row stays, so the site can be deleted again: without it the web server
		// would keep serving a site the panel does not know.
		if _, err := w.Agent.Call(endpoint, "site.remove", map[string]any{"domain": domain, "account": username}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		var accountID int64
		_ = w.Store.DB.QueryRow("SELECT account_id FROM sites WHERE id=?", payload.SiteID).Scan(&accountID)
		_, _ = w.Store.DB.Exec("DELETE FROM sites WHERE id=?", payload.SiteID)
		// Its domain may be a mail.force_extra_parameters address of a sibling site.
		if accountID > 0 {
			w.Store.QueuePHPSiteApply(accountID)
		}
		finish("completed", "")
		return nil
	case "app.deploy":
		var name, runtime, command, root, username, home, endpoint string
		var port int
		if err := w.Store.DB.QueryRow(`SELECT s.name,s.runtime,s.command,s.port,s.app_root,a.username,a.home_dir,n.endpoint
			FROM app_services s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=a.node_id WHERE s.id=?`, payload.AppID).Scan(
			&name, &runtime, &command, &port, &root, &username, &home, &endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		if _, err := w.Agent.Call(endpoint, "app.deploy", map[string]any{"username": username, "homeDir": home, "name": name, "runtime": runtime, "command": command, "port": port, "appRoot": root}); err != nil {
			_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error=? WHERE id=?", err.Error(), payload.AppID)
			finish("failed", err.Error())
			return nil
		}
		_, _ = w.Store.DB.Exec("UPDATE app_services SET status='active',last_error='' WHERE id=?", payload.AppID)
		finish("completed", "")
		return nil
	case "wordpress.update", "wordpress.staging":
		sourceID := payload.AppID
		if jobType == "wordpress.staging" {
			sourceID = payload.SourceAppID
		}
		var root, domain, username, home, endpoint, dbName string
		if err := w.Store.DB.QueryRow(`SELECT s.app_root,s.domain,a.username,a.home_dir,n.endpoint,s.db_name FROM app_services s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=a.node_id
			WHERE s.id=? AND s.runtime='wordpress' AND a.status='active'`, sourceID).Scan(&root, &domain, &username, &home, &endpoint, &dbName); err != nil {
			if jobType == "wordpress.staging" {
				_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error='source site not found' WHERE id=?", payload.AppID)
			}
			finish("failed", "WordPress site not found")
			return nil
		}
		agentPayload := map[string]any{"username": username, "homeDir": home, "path": root, "domain": domain, "action": "update", "core": payload.Core, "plugins": payload.Plugins, "themes": payload.Themes}
		if jobType == "wordpress.staging" {
			var target string
			_ = w.Store.DB.QueryRow("SELECT app_root FROM app_services WHERE id=?", payload.AppID).Scan(&target)
			agentPayload = map[string]any{"username": username, "homeDir": home, "path": root, "domain": domain, "action": "staging", "target": target, "sourceDb": dbName}
		}
		appID := payload.AppID
		w.background(finish, func() {
			result, err := w.Agent.Call(endpoint, "wordpress.manage", agentPayload)
			if jobType == "wordpress.staging" {
				if err != nil {
					_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error=? WHERE id=?", err.Error(), appID)
					finish("failed", err.Error())
					return
				}
				stagingDB, _ := result["dbName"].(string)
				stagingUser, _ := result["dbUser"].(string)
				stagingURL, _ := result["url"].(string)
				_, _ = w.Store.DB.Exec("UPDATE app_services SET status='active',last_error='',db_name=?,db_user=?,url=? WHERE id=?", stagingDB, stagingUser, stagingURL, appID)
			} else if err != nil {
				finish("failed", err.Error())
				return
			}
			finish("completed", "")
		})
		return nil
	case "catalog.install":
		var key, root, domain, name, username, home, endpoint string
		if err := w.Store.DB.QueryRow(`SELECT s.runtime,s.app_root,s.domain,s.name,a.username,a.home_dir,n.endpoint FROM app_services s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=a.node_id
			WHERE s.id=? AND a.status='active'`, payload.AppID).Scan(&key, &root, &domain, &name, &username, &home, &endpoint); err != nil {
			_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error='the account is not active' WHERE id=?", payload.AppID)
			finish("failed", err.Error())
			return nil
		}
		app, found := w.Store.CatalogEntry(key)
		if !found {
			_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error='not in the catalog any more' WHERE id=?", payload.AppID)
			finish("failed", key+" is not in the catalog")
			return nil
		}
		appID := payload.AppID
		w.background(finish, func() {
			result, err := w.Agent.Call(endpoint, "catalog.install", map[string]any{"username": username, "homeDir": home, "domain": domain, "path": root, "url": app.URL, "sha256": app.SHA256, "strip": app.Strip, "database": app.Database, "appName": name})
			if err != nil {
				_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error=? WHERE id=?", err.Error(), appID)
				finish("failed", err.Error())
				return
			}
			dbName, _ := result["dbName"].(string)
			dbUser, _ := result["dbUser"].(string)
			_, _ = w.Store.DB.Exec("UPDATE app_services SET status='active',last_error='',db_name=?,db_user=? WHERE id=?", dbName, dbUser, appID)
			finish("completed", "")
		})
		return nil
	case "software.module":
		var username, home, endpoint string
		if err := w.Store.DB.QueryRow(`SELECT a.username,a.home_dir,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status='active'`, payload.AccountID).Scan(&username, &home, &endpoint); err != nil {
			finish("failed", "active account not found")
			return nil
		}
		agentPayload := map[string]any{"username": username, "homeDir": home, "kind": payload.Kind, "action": payload.Action, "name": payload.Name}
		w.background(finish, func() {
			if _, err := w.Agent.Call(endpoint, "software.modules", agentPayload); err != nil {
				finish("failed", err.Error())
				return
			}
			finish("completed", "")
		})
		return nil
	case "wordpress.install":
		var root, domain, username, home, endpoint string
		if err := w.Store.DB.QueryRow(`SELECT s.app_root,s.domain,a.username,a.home_dir,n.endpoint
			FROM app_services s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=a.node_id WHERE s.id=?`, payload.AppID).Scan(
			&root, &domain, &username, &home, &endpoint); err != nil {
			_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error='account not found' WHERE id=?", payload.AppID)
			_, _ = w.Store.DB.Exec("UPDATE jobs SET payload=JSON_REMOVE(payload,'$.adminPassword') WHERE id=?", id)
			finish("failed", err.Error())
			return nil
		}
		agentPayload := map[string]any{"username": username, "homeDir": home, "domain": domain, "path": root, "title": payload.Title, "adminUser": payload.AdminUser, "adminPassword": payload.AdminPassword, "adminEmail": payload.AdminEmail}
		appID := payload.AppID
		w.background(finish, func() {
			result, err := w.Agent.Call(endpoint, "wordpress.install", agentPayload)
			// The admin password is only needed for the call: it does not stay in the jobs table.
			_, _ = w.Store.DB.Exec("UPDATE jobs SET payload=JSON_REMOVE(payload,'$.adminPassword') WHERE id=?", id)
			if err != nil {
				_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error=? WHERE id=?", err.Error(), appID)
				finish("failed", err.Error())
				return
			}
			dbName, _ := result["dbName"].(string)
			dbUser, _ := result["dbUser"].(string)
			appURL, _ := result["url"].(string)
			_, _ = w.Store.DB.Exec("UPDATE app_services SET status='active',last_error='',db_name=?,db_user=?,url=? WHERE id=?", dbName, dbUser, appURL, appID)
			finish("completed", "")
		})
		return nil
	case "geoip.update":
		var endpoint string
		if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		result, err := w.Agent.Call(endpoint, "geoip.update", map[string]any{})
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		_ = w.Store.SetSetting("geoip.last_update", time.Now().UTC().Format(time.RFC3339))
		if source, ok := result["url"].(string); ok {
			_ = w.Store.SetSetting("geoip.last_source", source)
		}
		_ = w.Store.Audit(0, "system", "geoip.updated", "geoip", "database", result)
		finish("completed", "")
		return nil
	case "autossl.scan":
		count, message, err := autossl.QueueIssues(w.Store.DB)
		if err != nil {
			_, _ = w.Store.DB.Exec("UPDATE ssl_settings SET last_run=UTC_TIMESTAMP(3), last_result=? WHERE id=1", err.Error())
			finish("failed", err.Error())
			return nil
		}
		result := fmt.Sprintf("queued %d issuance job(s)", count)
		if message != "" {
			result += ": " + message
		}
		_, _ = w.Store.DB.Exec("UPDATE ssl_settings SET last_run=UTC_TIMESTAMP(3), last_result=? WHERE id=1", result)
		finish("completed", "")
		return nil
	case "webdisk.sync":
		var username, home, status, endpoint string
		var port int
		if err := w.Store.DB.QueryRow(`SELECT a.username,a.home_dir,a.status,n.endpoint,COALESCE(a.webdisk_port,0) FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, payload.AccountID).Scan(&username, &home, &status, &endpoint, &port); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				finish("completed", "")
				return nil
			} // account deleted
			finish("failed", err.Error())
			return nil
		}
		if status == "terminated" {
			finish("completed", "")
			return nil
		}
		logins := []map[string]any{}
		rows, err := w.Store.DB.Query("SELECT login,password_hash,directory,read_only FROM webdisk_accounts WHERE account_id=? ORDER BY id", payload.AccountID)
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		for rows.Next() {
			var login, hash, dir string
			var readOnly bool
			if rows.Scan(&login, &hash, &dir, &readOnly) == nil {
				logins = append(logins, map[string]any{"login": login, "hash": hash, "dir": dir, "readOnly": readOnly})
			}
		}
		rows.Close()
		result, err := w.Agent.Call(endpoint, "webdisk.sync", map[string]any{"username": username, "homeDir": home, "port": port, "logins": logins})
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		// A socket that just came up: the sites get their /.webdisk/ location. (The agent
		// takes the location off by itself before it stops a socket.)
		if started, _ := result["newlyStarted"].(bool); !started {
			finish("completed", "")
			return nil
		}
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',CONCAT('{"siteId":',id,'}') FROM sites WHERE account_id=? AND status NOT IN ('suspended','terminated')`, payload.AccountID)
		finish("completed", "")
		return nil
	case "mail.list":
		var endpoint string
		agentPayload := map[string]any{"address": payload.Source, "remove": true}
		if !payload.Remove {
			var address, owner, policy, replyTo, prefix string
			if err := w.Store.DB.QueryRow(`SELECT l.address,l.owner_email,l.post_policy,l.reply_to,l.subject_prefix,n.endpoint FROM mailing_lists l JOIN accounts a ON a.id=l.account_id JOIN nodes n ON n.id=a.node_id WHERE l.id=?`, payload.ListID).Scan(&address, &owner, &policy, &replyTo, &prefix, &endpoint); err != nil {
				finish("completed", "list no longer exists")
				return nil
			}
			members := []string{}
			rows, err := w.Store.DB.Query("SELECT email FROM mailing_list_members WHERE list_id=? ORDER BY email", payload.ListID)
			if err != nil {
				finish("failed", err.Error())
				return nil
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
			_ = w.Store.DB.QueryRow(`SELECT n.endpoint FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.domain=SUBSTRING_INDEX(?,'@',-1)`, payload.Source).Scan(&endpoint)
			if endpoint == "" {
				_ = w.Store.DB.QueryRow("SELECT endpoint FROM nodes ORDER BY id LIMIT 1").Scan(&endpoint)
			}
		}
		if _, err := w.Agent.Call(endpoint, "mail.list", agentPayload); err != nil {
			if !payload.Remove {
				_, _ = w.Store.DB.Exec("UPDATE mailing_lists SET status='failed' WHERE id=?", payload.ListID)
			}
			finish("failed", err.Error())
			return nil
		}
		if !payload.Remove {
			_, _ = w.Store.DB.Exec("UPDATE mailing_lists SET status='active' WHERE id=?", payload.ListID)
		}
		finish("completed", "")
		return nil
	case "mail.routing":
		var endpoint, domain, mode string
		if err := w.Store.DB.QueryRow(`SELECT n.endpoint,m.domain,m.routing FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.id=?`, payload.MailDomainID).Scan(&endpoint, &domain, &mode); err != nil {
			finish("failed", err.Error())
			return nil
		}
		// The stored mode wins: two quick changes queue two jobs, and the last one must stick.
		if _, err := w.Agent.Call(endpoint, "mail.routing", map[string]any{"domain": domain, "mode": mode}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		finish("completed", "")
		return nil
	case "mail.cleanup":
		var endpoint, email string
		if err := w.Store.DB.QueryRow(`SELECT n.endpoint,b.email FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=?`, payload.MailboxID).Scan(&endpoint, &email); err != nil {
			finish("failed", err.Error())
			return nil
		}
		result, err := w.Agent.Call(endpoint, "mail.cleanup", map[string]any{"email": email, "days": payload.Days, "folder": payload.Folder})
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		_ = w.Store.Audit(0, "system", "mail.cleanup.done", "mailbox", strconv.FormatInt(payload.MailboxID, 10), map[string]any{"email": email, "deleted": result["deleted"]})
		finish("completed", "")
		return nil
	case "mail.forwarder":
		// The pipe forwarder's Unix user is the domain's account, read here, never from the job.
		var endpoint, source, destination, username string
		if err := w.Store.DB.QueryRow(`SELECT n.endpoint,f.source,f.destination,a.username FROM mail_forwarders f JOIN mail_domains m ON m.id=f.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE f.id=?`, payload.ForwarderID).Scan(&endpoint, &source, &destination, &username); err != nil {
			if payload.ForwarderID > 0 {
				finish("failed", err.Error())
				return nil
			}
			source, destination = payload.Source, payload.Destination
			_ = w.Store.DB.QueryRow("SELECT endpoint FROM nodes ORDER BY id LIMIT 1").Scan(&endpoint)
		}
		if endpoint == "" {
			finish("failed", "no node endpoint")
			return nil
		}
		// A job without a forwarder id carries the addresses itself: the row is already
		// deleted, so it is a removal.
		remove := payload.Remove || payload.ForwarderID == 0 && payload.Source != ""
		if !remove && strings.HasPrefix(destination, "|") && username == "" {
			finish("failed", "pipe forwarder without an account")
			return nil
		}
		if _, err := w.Agent.Call(endpoint, "mail.forwarder", map[string]any{"source": source, "destination": destination, "user": username, "remove": remove}); err != nil {
			if payload.ForwarderID > 0 {
				_, _ = w.Store.DB.Exec("UPDATE mail_forwarders SET status='failed' WHERE id=?", payload.ForwarderID)
			}
			finish("failed", err.Error())
			return nil
		}
		if payload.ForwarderID > 0 {
			_, _ = w.Store.DB.Exec("UPDATE mail_forwarders SET status='active' WHERE id=?", payload.ForwarderID)
		}
		finish("completed", "")
		return nil
	case "mail.sieve":
		var email, endpoint string
		if err := w.Store.DB.QueryRow(`SELECT b.email,n.endpoint FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=?`, payload.MailboxID).Scan(&email, &endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		if _, err := w.Agent.Call(endpoint, "mail.sieve", map[string]any{"email": email, "script": payload.Script}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		_, _ = w.Store.DB.Exec("UPDATE mail_autoresponders SET status='active' WHERE mailbox_id=?", payload.MailboxID)
		_, _ = w.Store.DB.Exec("UPDATE mail_filters SET status='active' WHERE mailbox_id=?", payload.MailboxID)
		finish("completed", "")
		return nil
	case "drift.check":
		report, err := w.checkDrift()
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		// Alert only when the differences change: the same report every 6 hours is noise.
		previous, _ := w.Store.Setting("drift.report", nil).(map[string]any)
		before, _ := json.Marshal(previous["items"])
		after, _ := json.Marshal(report["items"])
		_ = w.Store.SetSetting("drift.report", report)
		if n, _ := report["count"].(int); n > 0 && string(before) != string(after) {
			notify.Admin(w.Store.DB, "drift", fmt.Sprintf("%d differences between the panel and the server", n), "The drift check found differences between the panel database and the server. See Server configuration › Panel and server in step.")
		}
		finish("completed", "")
		return nil
	case "web.stack":
		// Engines each stack serves; the first is where other engines move.
		stackEngines := map[string][]string{"apache": {"apache"}, "nginx_apache": {"apache", "nginx"}, "openlitespeed": {"openlitespeed"}, "lsws": {"lsws"}}
		engines := stackEngines[payload.Stack]
		if engines == nil {
			finish("failed", "unknown web stack")
			return nil
		}
		var endpoint string
		if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		// Every live site on this server is rendered for the new stack. Engines the
		// stack does not offer become its first engine; the database follows only after success.
		rows, err := w.Store.DB.Query(`SELECT s.id FROM sites s JOIN nodes n ON n.id=s.node_id WHERE n.is_local=1 ORDER BY s.id`)
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				ids = append(ids, id)
			}
		}
		rows.Close()
		var sites []map[string]any
		moved := map[int64]string{}
		for _, id := range ids {
			_, call, skip, err := w.sitePayload(id)
			if errors.Is(err, sql.ErrNoRows) || (err == nil && skip) {
				continue
			}
			if err != nil {
				finish("failed", err.Error())
				return nil
			}
			engine, _ := call["engine"].(string)
			allowed := false
			for _, e := range engines {
				if e == engine {
					allowed = true
				}
			}
			if !allowed {
				call["engine"] = engines[0]
				moved[id] = engine
			}
			sites = append(sites, call)
		}
		started, err := w.Agent.Call(endpoint, "web.stack", map[string]any{"action": "switch", "stack": payload.Stack, "sites": sites})
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		startTask, _ := started["task"].(map[string]any)
		startedAt := fmt.Sprint(startTask["started"])
		w.background(finish, func() {
			deadline := time.Now().Add(3 * time.Hour)
			copied := 0 // lines of the agent's switch log already in the job log
			for time.Now().Before(deadline) {
				time.Sleep(3 * time.Second)
				status, err := w.Agent.Call(endpoint, "web.stack", map[string]any{"action": "status"})
				if err != nil {
					continue
				}
				task, _ := status["task"].(map[string]any)
				if logLines, ok := task["log"].([]any); ok && fmt.Sprint(task["started"]) == startedAt {
					var fresh []string
					for i := copied; i < len(logLines); i++ {
						if line, ok := logLines[i].(string); ok {
							fresh = append(fresh, line)
						}
					}
					copied = len(logLines)
					jl.agentLines(fresh, -1)
				}
				if fmt.Sprint(task["started"]) != startedAt {
					finish("failed", "the agent restarted during the switch; check the web server state (snapshots in /var/lib/otono/webstack)")
					return
				}
				if busy, _ := task["busy"].(bool); busy {
					continue
				}
				notes := fmt.Sprint(task["notes"])
				if msg, _ := task["error"].(string); msg != "" {
					finish("failed", msg+" | "+notes)
					return
				}
				for id := range moved {
					_, _ = w.Store.DB.Exec("UPDATE sites SET engine=? WHERE id=?", engines[0], id)
				}
				// Suspended or skipped sites follow too, or their next apply is refused.
				args := []any{engines[0]}
				for _, e := range engines {
					args = append(args, e)
				}
				_, _ = w.Store.DB.Exec(`UPDATE sites s JOIN nodes n ON n.id=s.node_id SET s.engine=? WHERE n.is_local=1 AND s.engine NOT IN (`+strings.Repeat("?,", len(engines)-1)+`?)`, args...)
				if payload.Stack == "openlitespeed" || payload.Stack == "lsws" {
					w.addLSPHPVersions(sites)
				}
				_ = w.Store.SetSetting("web.stack", payload.Stack)
				// Sites changed while the job built its list (or refused as nginx afterwards)
				// get the new stack too.
				_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',CONCAT('{"siteId":',s.id,'}') FROM sites s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=s.node_id WHERE n.is_local=1 AND a.status='active' AND s.status NOT IN ('suspended','terminated')`)
				_ = w.Store.Audit(0, "system", "web.stack.applied", "server", "", map[string]any{"stack": payload.Stack, "sites": len(sites), "movedToApache": len(moved), "notes": task["notes"]})
				finish("completed", "")
				return
			}
			finish("failed", "the switch did not finish in 3 hours; check the web server state")
		})
		return nil
	case "mail.scanners":
		var endpoint string
		if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		call := map[string]any{"action": "set"}
		if payload.Spam != nil {
			call["spam"] = *payload.Spam
		}
		if payload.Antivirus != nil {
			call["antivirus"] = *payload.Antivirus
		}
		started, err := w.Agent.Call(endpoint, "mail.scanners", call)
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		startTask, _ := started["task"].(map[string]any)
		startedAt := fmt.Sprint(startTask["started"])
		// The agent works in the background (packages, signatures, clamd start): wait
		// for it without holding up the job queue.
		w.background(finish, func() {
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
					finish("failed", "the agent restarted during the change; check the scanner state and start it again")
					return
				}
				if busy, _ := task["busy"].(bool); busy {
					continue
				}
				if msg, _ := task["error"].(string); msg != "" {
					finish("failed", msg)
					return
				}
				finish("completed", "")
				return
			}
			finish("failed", "the mail scanner change did not finish within 40 minutes")
		})
		return nil
	case "mail.security":
		var endpoint string
		if err := w.Store.DB.QueryRow(`SELECT n.endpoint FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.domain=?`, payload.Domain).Scan(&endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		if _, err := w.Agent.Call(endpoint, "mail.security", map[string]any{"domain": payload.Domain, "spamassassin": payload.Spamassassin, "greylisting": payload.Greylisting, "boxtrapper": payload.Boxtrapper, "mailscanner": payload.Mailscanner, "archiveAddress": payload.ArchiveAddress}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		finish("completed", "")
		return nil
	case "panel.update":
		// The agent stages and checks the bundle, backs up, then starts a helper that
		// restarts the panel about 10 seconds later; the result is reported after that.
		if len(longJobSlots) > 0 {
			// Wait for running customer jobs; the update is picked again on the next tick.
			_, _ = w.Store.DB.Exec("UPDATE jobs SET status='queued', started_at=NULL WHERE id=?", id)
			return nil
		}
		var endpoint string
		if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
			finish("failed", "local node: "+err.Error())
			return nil
		}
		url := updatesched.URL(w.Store) // the channel the version was checked on
		updateHandedOff.Store(true)
		result, err := w.Agent.Call(endpoint, "panel.update", map[string]any{"url": url, "version": payload.Version})
		if err != nil {
			updateHandedOff.Store(false)
			finish("failed", err.Error())
			return nil
		}
		// The helper restarts otonod within minutes; if that never happens, jobs resume.
		time.AfterFunc(45*time.Minute, func() { updateHandedOff.Store(false) })
		_ = w.Store.Audit(0, "system", "panel.update.started", "server", "", result)
		finish("completed", "")
		return nil
	case "mail.domain":
		var domain, endpoint, routing string
		if err := w.Store.DB.QueryRow(`SELECT m.domain,n.endpoint,m.routing FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.id=?`, payload.MailDomainID).Scan(&domain, &endpoint, &routing); err != nil {
			finish("failed", err.Error())
			return nil
		}
		if _, err := w.Agent.Call(endpoint, "mail.domain", map[string]any{"domain": domain, "routing": routing}); err != nil {
			_, _ = w.Store.DB.Exec("UPDATE mail_domains SET status='failed' WHERE id=?", payload.MailDomainID)
			finish("failed", err.Error())
			return nil
		}
		_, _ = w.Store.DB.Exec("UPDATE mail_domains SET status='active' WHERE id=?", payload.MailDomainID)
		// DKIM, SPF and DMARC follow automatically (no separate step for the account).
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.auth','queued',?)`, fmt.Sprintf(`{"mailDomainId":%d}`, payload.MailDomainID))
		w.queueSenderIPs(false)
		finish("completed", "")
		return nil
	case "mail.senderips":
		if err := w.mailSenderIPs(); err != nil {
			finish("failed", err.Error())
			return nil
		}
		finish("completed", "")
		return nil
	case "mail.auth":
		if err := w.mailAuth(payload.MailDomainID); err != nil {
			finish("failed", err.Error())
			return nil
		}
		finish("completed", "")
		return nil
	case "mail.mailbox":
		var email, endpoint, username, home string
		var quota int
		if err := w.Store.DB.QueryRow(`SELECT b.email,b.quota_mb,n.endpoint,a.username,a.home_dir FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=?`, payload.MailboxID).Scan(&email, &quota, &endpoint, &username, &home); err != nil {
			finish("failed", err.Error())
			return nil
		}
		// username and homeDir: the maildir goes to ~/mail/<domain>/<local> (agent mail_home.go).
		if _, err := w.Agent.Call(endpoint, "mail.mailbox", map[string]any{"email": email, "password": payload.Password, "passwordHash": payload.PasswordHash, "quotaMb": quota, "username": username, "homeDir": home}); err != nil {
			_, _ = w.Store.DB.Exec("UPDATE mailboxes SET status='failed' WHERE id=?", payload.MailboxID)
			finish("failed", err.Error())
			return nil
		}
		_, _ = w.Store.DB.Exec("UPDATE mailboxes SET status='active' WHERE id=?", payload.MailboxID)
		finish("completed", "")
		return nil
	case "mail.import":
		w.background(finish, func() { w.mailImport(payload.MailboxID, payloadRaw, finish) })
		return nil
	case "mail.home.move":
		var email, endpoint, username, home string
		if err := w.Store.DB.QueryRow(`SELECT b.email,n.endpoint,a.username,a.home_dir FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=? AND a.status='active'`, payload.MailboxID).Scan(&email, &endpoint, &username, &home); err != nil {
			finish("completed", "") // mailbox or account gone, or suspended: nothing to move now
			return nil
		}
		result, err := w.Agent.Call(endpoint, "mail.home.move", map[string]any{"email": email, "username": username, "homeDir": home})
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		if moved, _ := result["moved"].(bool); moved {
			_ = w.Store.Audit(0, "system", "mail.home.moved", "mailbox", strconv.FormatInt(payload.MailboxID, 10), map[string]any{"email": email, "old": result["old"]})
		}
		finish("completed", "")
		return nil
	case "mail.mailbox.delete":
		var email, endpoint string
		if err := w.Store.DB.QueryRow(`SELECT b.email,n.endpoint FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=?`, payload.MailboxID).Scan(&email, &endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		if _, err := w.Agent.Call(endpoint, "mail.mailbox.delete", map[string]any{"email": email}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		_, _ = w.Store.DB.Exec("DELETE FROM mailboxes WHERE id=?", payload.MailboxID)
		finish("completed", "")
		return nil
	case "mail.mailbox.quota":
		var email, endpoint string
		if err := w.Store.DB.QueryRow(`SELECT b.email,n.endpoint FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=?`, payload.MailboxID).Scan(&email, &endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		quota := 0
		if payload.QuotaMB != nil {
			quota = int(*payload.QuotaMB)
		}
		if _, err := w.Agent.Call(endpoint, "mail.mailbox.quota", map[string]any{"email": email, "quotaMb": quota}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		_, _ = w.Store.DB.Exec("UPDATE mailboxes SET quota_mb=? WHERE id=?", quota, payload.MailboxID)
		finish("completed", "")
		return nil
	case "mail.tls":
		var endpoint string
		if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		var raw map[string]any
		_ = json.Unmarshal(payloadRaw, &raw)
		if _, err := w.Agent.Call(endpoint, "mail.tls", map[string]any{"cert": fmt.Sprint(raw["cert"]), "key": fmt.Sprint(raw["key"])}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		finish("completed", "")
		return nil
	case "ftp.delete":
		var endpoint string
		if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		if _, err := w.Agent.Call(endpoint, "ftp.delete", map[string]any{"username": payload.Username}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		finish("completed", "")
		return nil
	case "ftp.settings":
		var endpoint string
		if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		if _, err := w.Agent.Call(endpoint, "ftp.settings", map[string]any{
			"maxClients": strconv.Itoa(payload.MaxClients), "maxPerIP": strconv.Itoa(payload.MaxPerIP),
			"passiveMin": strconv.Itoa(payload.PassiveMin), "passiveMax": strconv.Itoa(payload.PassiveMax),
			"banner": payload.Banner,
		}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		finish("completed", "")
		return nil
	case "ftp.create":
		var username, home, systemUser, accountHome, endpoint string
		if err := w.Store.DB.QueryRow(`SELECT f.username,f.home_dir,a.username,a.home_dir,n.endpoint FROM ftp_accounts f JOIN accounts a ON a.id=f.account_id JOIN nodes n ON n.id=a.node_id WHERE f.id=?`, payload.FTPID).Scan(&username, &home, &systemUser, &accountHome, &endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		if _, err := w.Agent.Call(endpoint, "ftp.create", map[string]any{"username": username, "homeDir": home, "systemUser": systemUser, "accountHome": accountHome, "password": payload.Password}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		_, _ = w.Store.DB.Exec("UPDATE ftp_accounts SET status='active' WHERE id=?", payload.FTPID)
		finish("completed", "")
		return nil
	case "ssl.hostname":
		// The mail hostname's certificate, from the server-wide CA settings (mail_tls.go in the agent).
		var endpoint, email, directory, kid, hmac string
		var staging int
		if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		_ = w.Store.DB.QueryRow("SELECT email,staging,acme_directory,eab_kid,eab_hmac FROM ssl_settings WHERE id=1").Scan(&email, &staging, &directory, &kid, &hmac)
		result, err := w.Agent.Call(endpoint, "ssl.hostname", map[string]any{"email": email, "staging": staging != 0, "server": directory, "eabKid": kid, "eabHmac": hmac, "keyType": w.Store.TweakString("ssl.acme_key_type")})
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		_ = w.Store.Audit(0, "system", "ssl.hostname.completed", "mail", "tls", map[string]any{"hostname": result["hostname"], "notAfter": result["notAfter"]})
		finish("completed", "")
		return nil
	case "ssl.issue", "ssl.install":
		var accountID int64
		var domain, home, endpoint string
		if err := w.Store.DB.QueryRow(`SELECT a.id,c.domain,a.home_dir,n.endpoint FROM certificates c JOIN accounts a ON a.id=c.account_id JOIN nodes n ON n.id=a.node_id WHERE c.id=?`, payload.CertificateID).Scan(&accountID, &domain, &home, &endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		op := jobType
		args := map[string]any{"domain": domain}
		if jobType == "ssl.issue" {
			// The http-01 web root is the site's own document root: an addon domain is not served
			// from public_html. A name without a site of its own keeps public_html.
			root := home + "/public_html"
			var siteRoot string
			err := w.Store.DB.QueryRow("SELECT COALESCE(document_root,'') FROM sites WHERE domain=? AND account_id=?", domain, accountID).Scan(&siteRoot)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				finish("failed", err.Error())
				return nil
			}
			if strings.HasPrefix(siteRoot, home+"/") && path.Clean(siteRoot) == siteRoot {
				root = siteRoot
			}
			args["documentRoot"] = root
			args["email"] = payload.Email
			args["staging"] = payload.Staging
			args["challenge"] = payload.Challenge
			// The CA is server-wide (SSL/TLS settings), never taken from the job payload.
			var directory, kid, hmac string
			_ = w.Store.DB.QueryRow("SELECT acme_directory,eab_kid,eab_hmac FROM ssl_settings WHERE id=1").Scan(&directory, &kid, &hmac)
			args["server"], args["eabKid"], args["eabHmac"] = directory, kid, hmac
			args["keyType"] = w.Store.TweakString("ssl.acme_key_type")
		} else {
			args["certificate"] = payload.Certificate
			args["privateKey"] = payload.PrivateKey
		}
		result, err := w.Agent.Call(endpoint, op, args)
		if err != nil {
			_, _ = w.Store.DB.Exec("UPDATE certificates SET status='failed', error=?, finished_at=UTC_TIMESTAMP(3) WHERE id=?", certificateError(domain, err.Error()), payload.CertificateID)
			finish("failed", err.Error())
			return nil
		}
		var notAfter any
		if raw, ok := result["notAfter"].(string); ok {
			if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
				notAfter = parsed.UTC()
			}
		}
		_, _ = w.Store.DB.Exec(`UPDATE certificates SET status='active', error='', issuer=?, not_after=?, certificate_path=?, finished_at=UTC_TIMESTAMP(3) WHERE id=?`,
			result["issuer"], notAfter, result["certificatePath"], payload.CertificateID)
		_ = w.Store.Audit(0, "system", jobType+".completed", "certificate", strconv.FormatInt(payload.CertificateID, 10), map[string]any{"domain": domain})
		finish("completed", "")
		return nil
	case "backup.restore":
		var username, home, path, endpoint, backupType, checksum, status string
		var accountID int64
		if err := w.Store.DB.QueryRow(`SELECT a.id,a.username,a.home_dir,b.path,n.endpoint,b.type,b.checksum,b.status FROM backups b JOIN accounts a ON a.id=b.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=?`, payload.BackupID).Scan(&accountID, &username, &home, &path, &endpoint, &backupType, &checksum, &status); err != nil {
			_, _ = w.Store.DB.Exec("UPDATE backups SET status='completed', error=? WHERE id=? AND status='restoring'", "restore not started: "+err.Error(), payload.BackupID)
			finish("failed", err.Error())
			return nil
		}
		if payload.Recreate {
			w.restoreTerminatedAccount(id, accountID, username, home, path, endpoint, payload.BackupID, finish)
			return nil
		}
		// Only the account's current databases are restored (agent backup_home.go).
		dbs, dbErr := w.accountDatabases(accountID)
		if dbErr != nil {
			_, _ = w.Store.DB.Exec("UPDATE backups SET status='completed', error=? WHERE id=? AND status='restoring'", "restore not started: "+dbErr.Error(), payload.BackupID)
			finish("failed", dbErr.Error())
			return nil
		}
		// The domains the account owns now: a snapshot's mail, certificates and zones of other
		// domains (since moved to another account) are not written back.
		op, args := "backup.restore", map[string]any{"username": username, "homeDir": home, "path": path, "databases": dbs, "domains": w.accountDomains(accountID)}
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
			if json.Unmarshal(payloadRaw, &chosen) == nil && chosen.Selective {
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
		_, _ = w.Store.DB.Exec("UPDATE backups SET status='completed', error=? WHERE id=? AND status='restoring'", message, payload.BackupID)
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		_ = w.Store.Audit(0, "system", "backup.restored", "backup", strconv.FormatInt(payload.BackupID, 10), map[string]any{"account": username})
		finish("completed", "")
		return nil
	case "dns.apply":
		var domain, primaryNS, adminEmail, endpoint, keyName, keySecret string
		var serial int64
		var dnssec, ddns int
		if err := w.Store.DB.QueryRow(`SELECT z.domain,z.primary_ns,z.admin_email,z.serial,n.endpoint,z.dnssec_enabled,z.ddns_enabled,z.ddns_key_name,z.ddns_secret FROM dns_zones z JOIN nodes n ON n.id=z.node_id WHERE z.id=?`, payload.ZoneID).Scan(&domain, &primaryNS, &adminEmail, &serial, &endpoint, &dnssec, &ddns, &keyName, &keySecret); err != nil {
			var zones int
			if errors.Is(err, sql.ErrNoRows) && w.Store.DB.QueryRow("SELECT COUNT(*) FROM dns_zones WHERE id=?", payload.ZoneID).Scan(&zones) == nil && zones == 0 {
				// The zone was deleted after the job was queued (a terminate racing a mail or
				// DNS change). Terminate deletes the rows only after it removed the zone from
				// named, so nothing is left to publish. A zone whose node is missing still fails.
				log.Printf("dns.apply job %d: zone %d deleted before apply: nothing to publish", id, payload.ZoneID)
				finish("completed", "")
				return nil
			}
			finish("failed", err.Error())
			return nil
		}
		records, err := w.zoneRecords(payload.ZoneID)
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		if _, err := w.Agent.Call(endpoint, "dns.apply", map[string]any{"domain": domain, "primaryNs": primaryNS, "adminEmail": adminEmail, "serial": serial, "records": records, "dnssec": dnssec != 0, "ddnsKeyName": keyName, "ddnsSecret": keySecret}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		_, _ = w.Store.DB.Exec("UPDATE dns_zones SET status='active' WHERE id=?", payload.ZoneID)
		finish("completed", "")
		return nil
	case "backup.create":
		var username, home, endpoint string
		var accountID int64
		if err := w.Store.DB.QueryRow(`SELECT b.account_id,a.username,a.home_dir,n.endpoint FROM backups b JOIN accounts a ON a.id=b.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=?`, payload.BackupID).Scan(&accountID, &username, &home, &endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		// App databases (WordPress, staging, catalog) live on the app rows.
		dbs, dbUsers, err := w.databasesWithUsers(accountID)
		if err != nil {
			// A backup without some of the databases must not count as complete.
			_, _ = w.Store.DB.Exec("UPDATE backups SET status='failed', error=?, finished_at=UTC_TIMESTAMP(3) WHERE id=?", err.Error(), payload.BackupID)
			finish("failed", err.Error())
			return nil
		}
		var backupType string
		_ = w.Store.DB.QueryRow("SELECT type FROM backups WHERE id=?", payload.BackupID).Scan(&backupType)
		if backupType == "home" {
			// An account's own backup into ~/backups, limited to the package's disk space
			// (agent backup_home.go). No snapshot, upload, encryption or retention.
			var limitMB int64
			var mainDomain string
			_ = w.Store.DB.QueryRow("SELECT p.disk_mb,a.domain FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?", accountID).Scan(&limitMB, &mainDomain)
			_, _ = w.Store.DB.Exec("UPDATE backups SET status='running' WHERE id=?", payload.BackupID)
			result, err := w.Agent.Call(endpoint, "backup.home", map[string]any{"username": username, "homeDir": home, "domain": mainDomain, "databases": dbs, "limitMb": limitMB, "ioPriority": w.Store.TweakString("system.background_io")})
			if err != nil {
				_, _ = w.Store.DB.Exec("UPDATE backups SET status='failed', error=?, finished_at=UTC_TIMESTAMP(3) WHERE id=?", err.Error(), payload.BackupID)
				finish("failed", err.Error())
				return nil
			}
			_, _ = w.Store.DB.Exec("UPDATE backups SET status='completed', path=?, size_mb=?, checksum=?, kind='full', finished_at=UTC_TIMESTAMP(3) WHERE id=?",
				result["path"], result["sizeMb"], result["checksum"], payload.BackupID)
			_ = w.Store.Audit(0, "system", "backup.created", "backup", strconv.FormatInt(payload.BackupID, 10), map[string]any{"account": username, "type": "home"})
			finish("completed", "")
			return nil
		}
		var raw map[string]any
		_ = json.Unmarshal(payloadRaw, &raw)
		incremental, _ := raw["incremental"].(bool)
		previous := ""
		_ = w.Store.DB.QueryRow(`SELECT path FROM backups WHERE account_id=? AND status='completed' AND path LIKE '/var/backups/otono/snapshots/%' ORDER BY id DESC LIMIT 1`, accountID).Scan(&previous)
		var mailDomains, sslDomains, dnsDomains []any
		for list, query := range map[*[]any]string{
			&mailDomains: "SELECT domain FROM mail_domains WHERE account_id=?",
			&sslDomains:  "SELECT domain FROM sites WHERE account_id=?",
			&dnsDomains:  "SELECT domain FROM dns_zones WHERE account_id=?",
		} {
			if *list, err = w.backupDomains(query, accountID); err != nil {
				// Like the databases: a backup without some of the parts must not count as complete.
				_, _ = w.Store.DB.Exec("UPDATE backups SET status='failed', error=?, finished_at=UTC_TIMESTAMP(3) WHERE id=?", err.Error(), payload.BackupID)
				finish("failed", err.Error())
				return nil
			}
		}
		var encrypt, compressed, destinations, includeLogs int
		var databaseMode, engine string
		_ = w.Store.DB.QueryRow("SELECT encrypt,compressed,database_mode,engine,include_logs FROM backup_settings WHERE id=1").Scan(&encrypt, &compressed, &databaseMode, &engine, &includeLogs)
		logDomains := []any{}
		if includeLogs != 0 {
			logDomains = sslDomains // every site of the account has its own access log
		}
		// restic makes the portable archive only when it will be uploaded (agent backup_restic.go).
		_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM backup_destinations WHERE enabled=1").Scan(&destinations)
		jl.step("backing up %s (%d databases)", username, len(dbs))
		result, err := w.Agent.Call(endpoint, "backup.create", map[string]any{"username": username, "homeDir": home, "databases": dbs, "dbUsers": dbUsers, "compressed": compressed != 0, "snapshot": true, "incremental": incremental, "previousPath": previous, "mailDomains": mailDomains, "sslDomains": sslDomains, "dnsDomains": dnsDomains, "logDomains": logDomains, "encrypt": encrypt != 0, "databaseMode": databaseMode, "engine": engine, "portable": destinations > 0, "ioPriority": w.Store.TweakString("system.background_io"), "panel": w.backupPanelRecords(accountID)})
		if err != nil {
			_, _ = w.Store.DB.Exec("UPDATE backups SET status='failed', error=?, finished_at=UTC_TIMESTAMP(3) WHERE id=?", err.Error(), payload.BackupID)
			finish("failed", err.Error())
			return nil
		}
		kind, _ := result["kind"].(string)
		if kind == "" {
			kind = "full"
		}
		encryptedPath, _ := result["encryptedPath"].(string)
		archivePath, _ := result["archivePath"].(string)
		archiveFormat, _ := result["archiveFormat"].(string)
		_, saveErr := w.Store.DB.Exec("UPDATE backups SET status='completed', path=?, encrypted_path=?, archive_path=?, archive_format=?, size_mb=?, checksum=?, kind=?, finished_at=UTC_TIMESTAMP(3) WHERE id=?",
			result["path"], encryptedPath, archivePath, archiveFormat, result["sizeMb"], result["checksum"], kind, payload.BackupID)
		if path, ok := result["path"].(string); ok && path != "" {
			w.queueBackupUploads(payload.BackupID, path)
		}
		_ = w.Store.Audit(0, "system", "backup.created", "backup", strconv.FormatInt(payload.BackupID, 10), map[string]any{"account": username})
		// "Back up first" on a terminate: only a completed backup lets it go on. When this cannot be
		// queued the job fails, and releaseHomeBackups frees the account.
		if next, ok := raw["thenTerminate"].(map[string]any); ok {
			if saveErr != nil {
				finish("failed", "the account was not terminated, its backup could not be recorded: "+saveErr.Error())
				return nil
			}
			if warning, _ := result["warning"].(string); warning != "" {
				finish("failed", "the account was not terminated, its backup is incomplete (try again, or terminate without a backup): "+warning)
				return nil
			}
			job, _ := json.Marshal(next)
			if _, err := w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.terminate','queued',?)`, job); err != nil {
				finish("failed", err.Error())
				return nil
			}
		}
		finish("completed", "")
		return nil
	case "backup.upload":
		var backupPath, typ, name string
		var config, secret []byte
		if err := w.Store.DB.QueryRow(`SELECT COALESCE(NULLIF(b.encrypted_path,''),NULLIF(b.archive_path,''),b.path),d.type,d.name,d.config,d.secret FROM backup_uploads u JOIN backups b ON b.id=u.backup_id JOIN backup_destinations d ON d.id=u.destination_id WHERE u.id=?`, payload.UploadID).Scan(&backupPath, &typ, &name, &config, &secret); err != nil {
			finish("failed", err.Error())
			return nil
		}
		var endpoint string
		_ = w.Store.DB.QueryRow("SELECT endpoint FROM nodes ORDER BY id LIMIT 1").Scan(&endpoint)
		var cfg, sec map[string]any
		_ = json.Unmarshal(config, &cfg)
		_ = json.Unmarshal(secret, &sec)
		jl.step("uploading to destination %s (%s)", name, typ)
		result, err := w.Agent.Call(endpoint, "backup.destination", map[string]any{"action": "upload", "type": typ, "config": cfg, "secret": sec, "path": backupPath, "name": name})
		if err != nil {
			_, _ = w.Store.DB.Exec("UPDATE backup_uploads SET status='failed',error=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", err.Error(), payload.UploadID)
			finish("failed", err.Error())
			return nil
		}
		remote, _ := result["remotePath"].(string)
		_, _ = w.Store.DB.Exec("UPDATE backup_uploads SET status='completed',remote_path=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", remote, payload.UploadID)
		finish("completed", "")
		return nil
	case "database.create":
		var name, username, status, engine, charset string
		var remote []byte
		// For this job type the payload's accountId holds the account_databases row id
		// (the API queues it under that key).
		if err := w.Store.DB.QueryRow("SELECT name,username,status,engine,charset,remote_hosts FROM account_databases WHERE id=?", payload.AccountID).Scan(&name, &username, &status, &engine, &charset, &remote); err != nil {
			finish("failed", err.Error())
			return nil
		}
		var nodeEndpoint string
		if err := w.Store.DB.QueryRow(`SELECT n.endpoint FROM account_databases d JOIN nodes n ON n.id=(SELECT node_id FROM accounts WHERE id=d.account_id) WHERE d.id=?`, payload.AccountID).Scan(&nodeEndpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		var password string
		var rawPayload map[string]any
		_ = json.Unmarshal(payloadRaw, &rawPayload)
		password, _ = rawPayload["password"].(string)
		var hosts []string
		_ = json.Unmarshal(remote, &hosts)
		if _, err := w.Agent.Call(nodeEndpoint, "database.create", map[string]any{"name": name, "username": username, "password": password, "engine": engine, "charset": charset, "remoteHosts": hosts}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		_, _ = w.Store.DB.Exec("UPDATE account_databases SET status='active' WHERE id=?", payload.AccountID)
		finish("completed", "")
		return nil
	case "database.delete":
		var name, username, engine string
		var remote []byte
		if err := w.Store.DB.QueryRow("SELECT name,username,engine,remote_hosts FROM account_databases WHERE id=?", payload.DatabaseID).Scan(&name, &username, &engine, &remote); err != nil {
			finish("failed", err.Error())
			return nil
		}
		var endpoint string
		if err := w.Store.DB.QueryRow(`SELECT n.endpoint FROM account_databases d JOIN nodes n ON n.id=(SELECT node_id FROM accounts WHERE id=d.account_id) WHERE d.id=?`, payload.DatabaseID).Scan(&endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		var hosts []string
		_ = json.Unmarshal(remote, &hosts)
		if _, err := w.Agent.Call(endpoint, "database.delete", map[string]any{"name": name, "username": username, "engine": engine, "remoteHosts": hosts}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		_, _ = w.Store.DB.Exec("DELETE FROM account_databases WHERE id=?", payload.DatabaseID)
		finish("completed", "")
		return nil
	case "database.password":
		var name, username, engine string
		var remote []byte
		if err := w.Store.DB.QueryRow("SELECT name,username,engine,remote_hosts FROM account_databases WHERE id=?", payload.DatabaseID).Scan(&name, &username, &engine, &remote); err != nil {
			finish("failed", err.Error())
			return nil
		}
		var endpoint string
		if err := w.Store.DB.QueryRow(`SELECT n.endpoint FROM account_databases d JOIN nodes n ON n.id=(SELECT node_id FROM accounts WHERE id=d.account_id) WHERE d.id=?`, payload.DatabaseID).Scan(&endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		var hosts []string
		_ = json.Unmarshal(remote, &hosts)
		if _, err := w.Agent.Call(endpoint, "database.password", map[string]any{"name": name, "username": username, "password": payload.Password, "engine": engine, "remoteHosts": hosts}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		finish("completed", "")
		return nil
	case "database.remote":
		var name, username, engine string
		if err := w.Store.DB.QueryRow("SELECT name,username,engine FROM account_databases WHERE id=?", payload.DatabaseID).Scan(&name, &username, &engine); err != nil {
			finish("failed", err.Error())
			return nil
		}
		var endpoint string
		if err := w.Store.DB.QueryRow(`SELECT n.endpoint FROM account_databases d JOIN nodes n ON n.id=(SELECT node_id FROM accounts WHERE id=d.account_id) WHERE d.id=?`, payload.DatabaseID).Scan(&endpoint); err != nil {
			finish("failed", err.Error())
			return nil
		}
		if _, err := w.Agent.Call(endpoint, "database.remote", map[string]any{"name": name, "username": username, "password": payload.Password, "engine": engine, "remoteHosts": payload.RemoteHosts}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		finish("completed", "")
		return nil
	case "account.suspend", "account.unsuspend", "account.terminate":
		var endpoint, username, home, domain, status string
		err := w.Store.DB.QueryRow(`SELECT n.endpoint,a.username,a.home_dir,a.domain,a.status FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, payload.AccountID).Scan(&endpoint, &username, &home, &domain, &status)
		if errors.Is(err, sql.ErrNoRows) {
			finish("completed", "account already deleted")
			return nil
		}
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		var moving int
		// account.convert counts for both sides: the new account's job runs in the source's turn.
		err = w.Store.DB.QueryRow(`SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running') AND ((type='account.move' AND JSON_VALUE(payload,'$.accountId')=?)
			OR (type='account.convert' AND JSON_VALUE(payload,'$.newAccountId')=?))`, payload.AccountID, payload.AccountID).Scan(&moving)
		if err == nil && moving == 0 && jobType == "account.terminate" {
			// A conversion that failed after the rows moved: the new account holds the moved
			// mail, databases and sites; terminating it would purge them. Retry the job first.
			// shortcut: no override, add one if a conversion can fail for good after its rows moved.
			err = w.Store.DB.QueryRow(`SELECT COUNT(*) FROM jobs j JOIN sites s ON s.id=JSON_VALUE(j.payload,'$.siteId') AND s.account_id=?
				WHERE j.type='account.convert' AND j.status='failed' AND JSON_VALUE(j.payload,'$.newAccountId')=?
				AND NOT EXISTS (SELECT 1 FROM jobs k WHERE k.type='account.convert' AND k.id>j.id AND k.status='completed' AND JSON_VALUE(k.payload,'$.newAccountId')=?)`,
				payload.AccountID, payload.AccountID, payload.AccountID).Scan(&moving)
		}
		if err != nil || moving > 0 {
			// The move holds the account frozen; changing its state now would undo that.
			// Only undo a pending status set by the API; WHMCS jobs set none.
			if restore := payload.PreviousStatus; restore != "" && (status == "suspending" || status == "unsuspending" || status == "terminating") {
				_, _ = w.Store.DB.Exec("UPDATE accounts SET status=? WHERE id=?", restore, payload.AccountID)
			}
			if err != nil {
				finish("failed", "cannot check for a running move: "+err.Error())
				return nil
			}
			finish("failed", "the account is being moved or converted; try again when that job has finished")
			return nil
		}
		op := jobType
		agentPayload := map[string]any{"username": username, "homeDir": home, "domain": domain}
		var keep struct{ KeepDNS, KeepHome bool }
		_ = json.Unmarshal(payloadRaw, &keep)
		if jobType == "account.suspend" {
			// Their logins are blocked and their mail is kept until the unsuspend.
			mailDomains := []string{}
			rows, err := w.Store.DB.Query("SELECT domain FROM mail_domains WHERE account_id=?", payload.AccountID)
			if err != nil {
				restore := payload.PreviousStatus
				if restore == "" {
					restore = status
				}
				_, _ = w.Store.DB.Exec("UPDATE accounts SET status=? WHERE id=?", restore, payload.AccountID)
				finish("failed", "mail domains: "+err.Error())
				return nil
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
		if jobType == "account.terminate" {
			// A list that cannot be read stops the job before anything is removed: the rows go
			// afterwards, and with them the only record of a site or zone left behind.
			var listErr error
			list := func(query string) []string {
				out := []string{}
				rows, err := w.Store.DB.Query(query, payload.AccountID)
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
			if err := w.Store.DB.QueryRow("SELECT (SELECT COUNT(*) FROM sites WHERE domain=? AND account_id<>?)+(SELECT COUNT(*) FROM dns_zones WHERE domain=? AND account_id<>?)", domain, payload.AccountID, domain, payload.AccountID).Scan(&foreign); err != nil {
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
			if keep.KeepDNS {
				agentPayload["zones"] = []string{}
			}
			agentPayload["keepZone"], agentPayload["keepHome"] = keep.KeepDNS || kept > 0, keep.KeepHome
			if keep.KeepHome {
				op = "account.terminate.keephome" // refused by an agent that would delete the home
			}
			if listErr != nil {
				restore := payload.PreviousStatus
				if restore == "" {
					restore = status
				}
				_, _ = w.Store.DB.Exec("UPDATE accounts SET status=? WHERE id=?", restore, payload.AccountID)
				finish("failed", "nothing was removed: "+listErr.Error())
				return nil
			}
		}
		result, err := w.Agent.Call(endpoint, op, agentPayload)
		if err != nil {
			restore := payload.PreviousStatus
			if restore == "" {
				restore = status // a job queued without it changed no status, so "active" could be wrong
			}
			if jobType == "account.terminate" {
				// A failed or timed-out terminate may have removed part of the account (or still be
				// running on the agent): never mark it active again. Terminate can be retried from failed.
				restore = "failed"
			}
			_, _ = w.Store.DB.Exec("UPDATE accounts SET status=? WHERE id=?", restore, payload.AccountID)
			finish("failed", err.Error())
			return nil
		}
		switch jobType {
		case "account.suspend":
			_, _ = w.Store.DB.Exec("UPDATE accounts SET status='suspended', suspended_at=UTC_TIMESTAMP(3) WHERE id=?", payload.AccountID)
			_, _ = w.Store.DB.Exec("UPDATE sites SET status='suspended' WHERE account_id=?", payload.AccountID)
		case "account.unsuspend":
			_, _ = w.Store.DB.Exec("UPDATE accounts SET status='active', suspended_at=NULL, prevent_unsuspend=0 WHERE id=?", payload.AccountID)
			_, _ = w.Store.DB.Exec("UPDATE sites SET status='active' WHERE account_id=?", payload.AccountID)
			// site.apply skips suspended accounts, so changes made meanwhile are applied now.
			_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',CONCAT('{"siteId":',id,'}') FROM sites WHERE account_id=?`, payload.AccountID)
		case "account.terminate":
			if result == nil {
				result = map[string]any{}
			}
			result["domain"] = domain
			clean := true
			if keep.KeepDNS { // before the account row goes: its zones would go with it
				if _, err := w.Store.DB.Exec("UPDATE dns_zones SET account_id=NULL WHERE account_id=?", payload.AccountID); err != nil {
					result["cleanupErrors"], clean = []string{"keep DNS zones: " + err.Error()}, false
				}
			}
			if errs := w.terminateServices(endpoint, payload.AccountID); len(errs) > 0 {
				result["cleanupErrors"] = errs
				clean = false
			}
			// The account's backups stay for retention (backup.retention removes them, and the
			// restic repository with the last one). They say whose they were; backups in the
			// home went with it.
			_, _ = w.Store.DB.Exec("UPDATE backups SET username=?, domain=?, former_account_id=account_id WHERE account_id=?", username, domain, payload.AccountID)
			_, _ = w.Store.DB.Exec("DELETE FROM backups WHERE account_id=? AND type='home'", payload.AccountID)
			// A backup that never finished has nothing to restore: it goes rather than stay listed
			// forever (retention takes only completed snapshots).
			_, _ = w.Store.DB.Exec("DELETE FROM backups WHERE account_id=? AND status<>'completed'", payload.AccountID)
			// Delete the rows only when nothing is left on the server: a kept row is how
			// terminate finds a leftover database, FTP login or mail domain on the next run.
			deleted := false
			for attempt := 0; clean && attempt < 2 && !deleted; attempt++ { // retry once: the cascade can deadlock
				if err := w.deleteAccountRecords(payload.AccountID); err != nil {
					log.Printf("account %d: delete records: %v", payload.AccountID, err)
				} else {
					deleted = true
				}
			}
			result["deleted"] = deleted
			if !deleted {
				// Keep the row marked terminated; terminate can be run again to finish.
				_, _ = w.Store.DB.Exec("UPDATE accounts SET status='terminated', terminated_at=UTC_TIMESTAMP(3) WHERE id=?", payload.AccountID)
				_, _ = w.Store.DB.Exec("UPDATE sites SET status='terminated' WHERE account_id=?", payload.AccountID)
				_, _ = w.Store.DB.Exec("UPDATE dns_zones SET status='terminated' WHERE account_id=?", payload.AccountID)
			}
		}
		_ = w.Store.Audit(0, "system", jobType+".applied", "account", strconv.FormatInt(payload.AccountID, 10), result)
		switch jobType {
		case "account.suspend":
			notify.AccountOwner(w.Store.DB, "account_suspended", payload.AccountID, "Your hosting account "+domain+" was suspended", "The hosting account "+domain+" has been suspended. Contact your provider for details.")
		case "account.unsuspend":
			notify.AccountOwner(w.Store.DB, "account_suspended", payload.AccountID, "Your hosting account "+domain+" is active again", "The hosting account "+domain+" has been unsuspended.")
			// Mailboxes skipped while suspended move now; one already in the home is a no-op.
			_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'mail.home.move','queued',JSON_OBJECT('mailboxId',b.id)
				FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=?`, payload.AccountID)
		case "account.terminate":
			notify.Admin(w.Store.DB, "account_terminated", "account "+username+" terminated", "Account "+username+" ("+domain+") was terminated.")
		}
		finish("completed", "")
		return nil
	case "account.package":
		var endpoint, username, home, packageName string
		var diskMB, bandwidthMB, inodes int64
		if err := w.Store.DB.QueryRow(`SELECT n.endpoint,a.username,a.home_dir,p.name,p.disk_mb,p.bandwidth_mb,p.max_inodes FROM accounts a JOIN nodes n ON n.id=a.node_id JOIN packages p ON p.id=? WHERE a.id=?`, payload.PackageID, payload.AccountID).Scan(&endpoint, &username, &home, &packageName, &diskMB, &bandwidthMB, &inodes); err != nil {
			finish("failed", err.Error())
			return nil
		}
		result, err := w.Agent.Call(endpoint, "account.limits", map[string]any{"username": username, "homeDir": home, "diskMb": diskMB, "bandwidthMb": bandwidthMB, "inodes": inodes, "package": packageName})
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		enforced := true
		if value, ok := result["quotaEnforced"].(bool); ok {
			enforced = value
		}
		note, _ := result["quotaWarning"].(string)
		_, _ = w.Store.DB.Exec("UPDATE accounts SET package_id=?, quota_override_mb=NULL, quota_enforced=?, quota_note=? WHERE id=?", payload.PackageID, enforced, note, payload.AccountID)
		w.Store.QueuePHPSiteApply(payload.AccountID)
		// The package change is already saved; a limits failure is reported, not a failed change.
		if err := w.applyResources(payload.AccountID, true); err != nil {
			_ = w.Store.Audit(0, "system", "account.resources.failed", "account", strconv.FormatInt(payload.AccountID, 10), map[string]any{"error": err.Error()})
			finish("completed", "package changed; resource limits not applied: "+err.Error())
			return nil
		}
		finish("completed", "")
		return nil
	case "account.move":
		var endpoint, username, from, status string
		if err := w.Store.DB.QueryRow(`SELECT n.endpoint,a.username,a.home_dir,a.status FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, payload.AccountID).Scan(&endpoint, &username, &from, &status); err != nil {
			finish("failed", err.Error())
			return nil
		}
		if status != "suspended" {
			finish("failed", "suspend the account before moving it")
			return nil
		}
		ftp := []map[string]any{}
		if rows, err := w.Store.DB.Query("SELECT username,home_dir FROM ftp_accounts WHERE account_id=?", payload.AccountID); err == nil {
			for rows.Next() {
				var login, home string
				if rows.Scan(&login, &home) == nil {
					ftp = append(ftp, map[string]any{"login": login, "home": home})
				}
			}
			rows.Close()
		}
		if _, err := w.Agent.Call(endpoint, "account.move", map[string]any{"username": username, "homeDir": from, "base": payload.Base, "ftp": ftp}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		// The copy runs on the agent; the job stays running and pollMoves completes it.
		return nil
	case "account.resources":
		if err := w.applyResources(payload.AccountID, payload.Sites); err != nil {
			finish("failed", err.Error())
			return nil
		}
		finish("completed", "")
		return nil
	case "account.quota":
		var endpoint, username, home, packageName string
		var bandwidthMB, inodes int64
		if payload.QuotaMB == nil {
			finish("failed", "quotaMb missing")
			return nil
		}
		if err := w.Store.DB.QueryRow(`SELECT n.endpoint,a.username,a.home_dir,p.name,p.bandwidth_mb,p.max_inodes FROM accounts a JOIN nodes n ON n.id=a.node_id JOIN packages p ON p.id=a.package_id WHERE a.id=?`, payload.AccountID).Scan(&endpoint, &username, &home, &packageName, &bandwidthMB, &inodes); err != nil {
			finish("failed", err.Error())
			return nil
		}
		result, err := w.Agent.Call(endpoint, "account.limits", map[string]any{"username": username, "homeDir": home, "diskMb": *payload.QuotaMB, "bandwidthMb": bandwidthMB, "inodes": inodes, "package": packageName})
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		enforced := true
		if value, ok := result["quotaEnforced"].(bool); ok {
			enforced = value
		}
		note, _ := result["quotaWarning"].(string)
		_, _ = w.Store.DB.Exec("UPDATE accounts SET quota_override_mb=?, quota_enforced=?, quota_note=? WHERE id=?", *payload.QuotaMB, enforced, note, payload.AccountID)
		finish("completed", "")
		return nil
	case "account.ip":
		var endpoint, username, domain, oldIP string
		if err := w.Store.DB.QueryRow(`SELECT n.endpoint,a.username,a.domain,a.ip_address FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, payload.AccountID).Scan(&endpoint, &username, &domain, &oldIP); err != nil {
			finish("failed", err.Error())
			return nil
		}
		if _, err := w.Agent.Call(endpoint, "account.ip", map[string]any{"username": username, "domain": domain, "ipAddress": payload.IPAddress}); err != nil {
			finish("failed", err.Error())
			return nil
		}
		_, _ = w.Store.DB.Exec("UPDATE accounts SET ip_address=? WHERE id=?", payload.IPAddress, payload.AccountID)
		w.queueSenderIPs(false)
		var zoneID int64
		if err := w.Store.DB.QueryRow("SELECT id FROM dns_zones WHERE account_id=? ORDER BY id LIMIT 1", payload.AccountID).Scan(&zoneID); err == nil {
			_, _ = w.Store.DB.Exec("UPDATE dns_records SET content=? WHERE zone_id=? AND type='A' AND (name IN ('@','www','mail') OR (name IN ('ns1','ns2') AND content=?))", payload.IPAddress, zoneID, oldIP)
			_, _ = w.Store.DB.Exec("UPDATE dns_zones SET serial=serial+1, status='pending' WHERE id=?", zoneID)
			_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','queued',?)`, fmt.Sprintf(`{"zoneId":%d}`, zoneID))
		}
		finish("completed", "")
		return nil
	case "account.convert":
		// Copies a whole site and its mail: off the job loop (convert.go).
		w.background(finish, func() { w.convertAddon(id, payloadRaw, jl.step, finish) })
		return nil
	case "account.provision":
		var username, domain, home, endpoint, packageName, featureListID, ipAddress string
		var diskMB, bandwidthMB, inodes int64
		var siteID int64
		var siteDomain, documentRoot, phpVersion, siteEngine string
		var zoneID int64
		var zoneDomain, primaryNS, adminEmail string
		var serial int64
		var dnssec bool // set when the account takes over a zone kept from an earlier one
		var ddnsKey, ddnsSecret string
		err := w.Store.DB.QueryRow(`SELECT a.username,a.domain,a.home_dir,a.feature_list_id,a.ip_address,n.endpoint,p.name,p.disk_mb,p.bandwidth_mb,p.max_inodes
			FROM accounts a JOIN nodes n ON n.id=a.node_id JOIN packages p ON p.id=a.package_id WHERE a.id=?`, payload.AccountID).Scan(
			&username, &domain, &home, &featureListID, &ipAddress, &endpoint, &packageName, &diskMB, &bandwidthMB, &inodes)
		var entryProcesses int
		_ = w.Store.DB.QueryRow("SELECT COALESCE(a.lim_entry_processes,p.entry_processes) FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?", payload.AccountID).Scan(&entryProcesses)
		if err != nil {
			finish("failed", err.Error())
			return nil
		}
		_ = w.Store.DB.QueryRow("SELECT id,domain,document_root,php_version,engine FROM sites WHERE account_id=? ORDER BY id LIMIT 1", payload.AccountID).Scan(&siteID, &siteDomain, &documentRoot, &phpVersion, &siteEngine)
		_ = w.Store.DB.QueryRow("SELECT id,domain,primary_ns,admin_email,serial,dnssec_enabled,ddns_key_name,ddns_secret FROM dns_zones WHERE account_id=? ORDER BY id LIMIT 1", payload.AccountID).Scan(&zoneID, &zoneDomain, &primaryNS, &adminEmail, &serial, &dnssec, &ddnsKey, &ddnsSecret)
		dnsRecords, recordsErr := w.zoneRecords(zoneID)
		agentPayload := map[string]any{
			"username": username, "domain": domain, "homeDir": home, "package": packageName,
			"featureListId": featureListID, "diskMb": diskMB, "bandwidthMb": bandwidthMB, "inodes": inodes,
			"phpVersion": phpVersion, "ipAddress": ipAddress,
		}
		if siteID > 0 {
			agentPayload["site"] = map[string]any{"domain": siteDomain, "documentRoot": documentRoot, "phpVersion": phpVersion, "engine": siteEngine, "ipAddress": ipAddress, "entryProcesses": entryProcesses}
		}
		if zoneID > 0 {
			agentPayload["dns"] = map[string]any{"domain": zoneDomain, "primaryNs": primaryNS, "adminEmail": adminEmail, "serial": serial, "records": dnsRecords, "dnssec": dnssec, "ddnsKeyName": ddnsKey, "ddnsSecret": ddnsSecret}
		}
		err = recordsErr
		if err == nil {
			_, err = w.Agent.Call(endpoint, "account.provision", agentPayload)
		}
		if err != nil && payload.Rebuild {
			// The account keeps its status, so the restore can be started again.
			_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", "setting the account up again: "+err.Error(), payload.MigrationID)
			finish("failed", err.Error())
			return nil
		}
		if err != nil {
			_, _ = w.Store.DB.Exec("UPDATE accounts SET status='failed', provision_error=? WHERE id=?", err.Error(), payload.AccountID)
			_, _ = w.Store.DB.Exec("UPDATE sites SET status='failed' WHERE account_id=?", payload.AccountID)
			_, _ = w.Store.DB.Exec("UPDATE dns_zones SET status='failed' WHERE account_id=?", payload.AccountID)
			finish("failed", err.Error())
			return nil
		}
		if payload.Rebuild {
			// Not a new account: no welcome mail. The restore sets its limits and shell.
			_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('migration.restore','queued',?)`, fmt.Sprintf(`{"migrationId":%d,"existing":true,"rebuild":true}`, payload.MigrationID))
			finish("completed", "")
			return nil
		}
		_, _ = w.Store.DB.Exec("UPDATE accounts SET status='active', provision_error='', provisioned_at=UTC_TIMESTAMP(3) WHERE id=?", payload.AccountID)
		_, _ = w.Store.DB.Exec("UPDATE sites SET status='active' WHERE account_id=?", payload.AccountID)
		if siteID > 0 {
			w.selfSignedFallback(endpoint, siteID)
		}
		_, _ = w.Store.DB.Exec("UPDATE dns_zones SET status='active' WHERE account_id=?", payload.AccountID)
		w.ensureMailDomains(payload.AccountID)
		if err := w.applyResources(payload.AccountID, false); err != nil {
			_ = w.Store.Audit(0, "system", "account.resources.failed", "account", strconv.FormatInt(payload.AccountID, 10), map[string]any{"error": err.Error()})
		}
		// Tweak setting: shell access for new accounts. The agent applies it (login shell, jail, sshd)
		// and only then the DB says so, so the two never disagree.
		if mode := w.Store.TweakString("accounts.default_shell"); mode == "jailed" || mode == "disabled" {
			if _, err := w.Agent.Call(endpoint, "account.shell", map[string]any{"username": username, "homeDir": home, "mode": mode}); err != nil {
				_ = w.Store.Audit(0, "system", "account.shell.failed", "account", strconv.FormatInt(payload.AccountID, 10), map[string]any{"mode": mode, "error": err.Error()})
			} else {
				_, _ = w.Store.DB.Exec("UPDATE accounts SET shell_mode=? WHERE id=?", mode, payload.AccountID)
				_ = w.Store.Audit(0, "system", "account.shell", "account", strconv.FormatInt(payload.AccountID, 10), map[string]any{"from": "normal", "to": mode, "by": "tweak accounts.default_shell"})
			}
		}
		_ = w.Store.Audit(0, "system", "account.provisioned", "account", strconv.FormatInt(payload.AccountID, 10), map[string]any{"username": username, "steps": []string{"linux-user", "home", "flat-config", "vhost", "dns-zone"}})
		if payload.RestoreBackup > 0 {
			// Restore account (api restoreAccount): the account exists now, its backup goes back
			// in. Queued here, not with the provision, so it never runs on a failed account.
			_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('backup.restore','queued',?)`, fmt.Sprintf(`{"backupId":%d,"recreate":true}`, payload.RestoreBackup))
		}
		notify.Admin(w.Store.DB, "account_created", "account "+username+" created", "Account "+username+" ("+domain+") is ready on package "+packageName+".")
		notify.AccountOwner(w.Store.DB, "account_welcome", payload.AccountID, "Your hosting account "+domain+" is ready", "Your hosting account for "+domain+" is ready.\n\nPanel login: "+username+"\nSign in with the password you were given; you will not receive it by e-mail.")
		finish("completed", "")
	default:
		finish("failed", "no worker handler for "+jobType)
	}
	return nil
}

// pollMoves completes running account.move jobs: once the agent has switched the home,
// every stored copy of the old path follows it, the quota is set on the new filesystem
// and only then the agent deletes the old home.
func (w *Worker) pollMoves() {
	// stale: running for more than 12 hours (copy 6 h + check 2 h + switch), so retries give up.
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

// pruneBackups deletes the off-site copies and local files of the given backups, then
// their rows. Each item has id, path, encrypted and archive.
func (w *Worker) pruneBackups(endpoint string, remove []map[string]any) error {
	return w.pruneBackupsWith(endpoint, remove, nil)
}

// pruneBackupsWith is pruneBackups with more fields for the agent's backup.prune.
func (w *Worker) pruneBackupsWith(endpoint string, remove []map[string]any, extra map[string]any) error {
	paths := []any{}
	for _, r := range remove {
		paths = append(paths, r["path"])
		if encrypted, _ := r["encrypted"].(string); encrypted != "" {
			paths = append(paths, encrypted)
		}
		if archive, _ := r["archive"].(string); archive != "" {
			paths = append(paths, archive)
		}
	}
	for _, r := range remove {
		backupID, _ := r["id"].(int64)
		uploads, _ := w.Store.DB.Query(`SELECT u.remote_path,d.type,d.config,d.secret FROM backup_uploads u JOIN backup_destinations d ON d.id=u.destination_id WHERE u.backup_id=? AND u.remote_path<>''`, backupID)
		if uploads != nil {
			for uploads.Next() {
				var remote, typ string
				var config, secret []byte
				if uploads.Scan(&remote, &typ, &config, &secret) == nil {
					var cfg, sec map[string]any
					_ = json.Unmarshal(config, &cfg)
					_ = json.Unmarshal(secret, &sec)
					_, _ = w.Agent.Call(endpoint, "backup.destination", map[string]any{"action": "delete", "type": typ, "config": cfg, "secret": sec, "remotePath": remote})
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
	for _, r := range remove {
		_, _ = w.Store.DB.Exec("DELETE FROM backups WHERE id=?", r["id"])
	}
	return nil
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

// applyResources sets the account's CPU, memory and process limits (its own, set on the
// Isolation page, else its package's) on
// the user slice. With sites it also re-applies every site, which picks up the package's
// PHP worker count (entry processes).
func (w *Worker) applyResources(accountID int64, sites bool) error {
	var endpoint, username, status string
	var cpu, memory, tasks, iops, ioMB int
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint,a.username,a.status,COALESCE(a.lim_cpu_pct,p.lve_cpu_pct),COALESCE(a.lim_memory_mb,p.lve_memory_mb),COALESCE(a.lim_max_processes,p.max_processes),COALESCE(a.lim_iops,p.lve_iops),COALESCE(a.lim_io_mbps,p.lve_io_mbps) FROM accounts a JOIN nodes n ON n.id=a.node_id JOIN packages p ON p.id=a.package_id WHERE a.id=?`, accountID).Scan(&endpoint, &username, &status, &cpu, &memory, &tasks, &iops, &ioMB); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		} // account deleted
		return err
	}
	if status == "terminated" {
		return nil
	}
	result, err := w.Agent.Call(endpoint, "account.resources", map[string]any{"username": username, "cpuPct": cpu, "memoryMb": memory, "maxProcesses": tasks, "iops": iops, "ioMbps": ioMB})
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
// Rows whose agent call fails are kept so an admin can retry; the errors are returned.
func (w *Worker) terminateServices(endpoint string, accountID int64) []string {
	errs := []string{}
	// A list that breaks off counts as an error: the account's rows then stay.
	listFailed := func(err error) {
		if err != nil {
			errs = append(errs, "list: "+err.Error())
		}
	}
	type item struct {
		id      int64
		op      string
		payload map[string]any
		del     string
	}
	items := []item{}
	if rows, err := w.Store.DB.Query("SELECT id,username FROM ftp_accounts WHERE account_id=?", accountID); err == nil {
		for rows.Next() {
			var id int64
			var u string
			if err := rows.Scan(&id, &u); err != nil {
				listFailed(err)
				continue
			}
			items = append(items, item{id, "ftp.delete", map[string]any{"username": u}, "DELETE FROM ftp_accounts WHERE id=?"})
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
			items = append(items, item{id, "database.delete", map[string]any{"name": name, "username": user, "engine": engine, "remoteHosts": hosts}, "DELETE FROM account_databases WHERE id=?"})
		}
		listFailed(rows.Err())
		rows.Close()
	} else {
		listFailed(err)
	}
	var accountName string
	_ = w.Store.DB.QueryRow("SELECT username FROM accounts WHERE id=?", accountID).Scan(&accountName)
	if rows, err := w.Store.DB.Query("SELECT id,username FROM account_database_users WHERE account_id=?", accountID); err == nil {
		for rows.Next() {
			var id int64
			var user string
			if err := rows.Scan(&id, &user); err != nil {
				listFailed(err)
				continue
			}
			items = append(items, item{id, "database.user.delete", map[string]any{"username": user, "account": accountName}, "DELETE FROM account_database_users WHERE id=?"})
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
			items = append(items, item{id, "database.delete", map[string]any{"name": name, "username": user, "engine": "mysql"}, "DELETE FROM app_services WHERE id=?"})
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
			items = append(items, item{id, "mail.domain.delete", map[string]any{"domain": d, "purge": true}, "DELETE FROM mail_domains WHERE id=?"})
		}
		listFailed(rows.Err())
		rows.Close()
	} else {
		listFailed(err)
	}
	for _, it := range items {
		if _, err := w.Agent.Call(endpoint, it.op, it.payload); err != nil {
			errs = append(errs, it.op+": "+err.Error())
			continue
		}
		_, _ = w.Store.DB.Exec(it.del, it.id)
	}
	_, _ = w.Store.DB.Exec("DELETE FROM app_services WHERE account_id=? AND db_name=''", accountID) // units went with the user
	w.queueSenderIPs(false)
	return errs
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
	nodes, err := w.Store.DB.Query("SELECT id,endpoint FROM nodes")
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

// sitePayload builds the site.apply call for a site. skip is true while the site or its
// account is suspended or terminated: it is applied again on unsuspend, and applying
// now would restore it.
func (w *Worker) sitePayload(siteID int64) (endpoint string, call map[string]any, skip bool, err error) {
	var domain, root, phpVersion, engine, username, ipAddress string
	var cacheEnabled, cacheTTL, wafEnabled int
	var wafMode, siteType, redirectTo string
	var entryProcesses int
	var mimeTypes, handlers, compression, compressionTypes string
	var accountStatus, siteStatus string
	if err := w.Store.DB.QueryRow(`SELECT s.domain,s.document_root,s.php_version,s.engine,a.username,n.endpoint,a.ip_address,a.nginx_cache,a.nginx_cache_ttl,a.waf_enabled,a.waf_mode,s.site_type,s.redirect_to,COALESCE(a.lim_entry_processes,p.entry_processes,10),
		COALESCE(s.mime_types,'[]'),COALESCE(s.handlers,'[]'),s.compression,COALESCE(s.compression_types,'[]'),a.status,s.status
		FROM sites s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=s.node_id LEFT JOIN packages p ON p.id=a.package_id WHERE s.id=?`, siteID).Scan(
		&domain, &root, &phpVersion, &engine, &username, &endpoint, &ipAddress, &cacheEnabled, &cacheTTL, &wafEnabled, &wafMode, &siteType, &redirectTo, &entryProcesses,
		&mimeTypes, &handlers, &compression, &compressionTypes, &accountStatus, &siteStatus); err != nil {
		return "", nil, false, err
	}
	if accountStatus == "suspended" || accountStatus == "terminated" || siteStatus == "suspended" || siteStatus == "terminated" {
		return endpoint, nil, true, nil
	}
	phpSettings, phpExtOn, phpExtOff, phpDomains := w.phpSelectorPayload(siteID)
	var mimeList, handlerList, compressionList any
	_ = json.Unmarshal([]byte(mimeTypes), &mimeList)
	_ = json.Unmarshal([]byte(handlers), &handlerList)
	_ = json.Unmarshal([]byte(compressionTypes), &compressionList)
	return endpoint, map[string]any{"domain": domain, "documentRoot": root, "phpVersion": phpVersion, "engine": engine, "account": username, "ipAddress": ipAddress, "cacheEnabled": cacheEnabled != 0, "cacheTTL": cacheTTL, "wafEnabled": wafEnabled != 0, "wafMode": wafMode, "siteType": siteType, "redirectTo": redirectTo, "entryProcesses": entryProcesses,
		"mimeTypes": mimeList, "handlers": handlerList, "compression": compression, "compressionTypes": compressionList,
		"phpSettings": phpSettings, "phpExtOn": phpExtOn, "phpExtOff": phpExtOff, "phpDomains": phpDomains}, false, nil
}

// addLSPHPVersions lists the lsphp versions an OpenLiteSpeed switch installed, as the PHP
// page would on its next visit (api syncPHPRuntimes), so sites can pick them right away.
func (w *Worker) addLSPHPVersions(sites []map[string]any) {
	var defaultINI []byte
	if w.Store.DB.QueryRow("SELECT ini FROM php_versions WHERE version=? AND handler='fpm'", phprt.SystemVersion).Scan(&defaultINI) != nil {
		defaultINI = []byte("{}")
	}
	for _, site := range sites {
		version, _ := site["phpVersion"].(string)
		rt, err := phprt.Get(version, phprt.LSPHP)
		if version == "" || err != nil {
			continue
		}
		res, err := w.Store.DB.Exec(`INSERT IGNORE INTO php_versions(version,handler,fpm_binary,fpm_service,ini_path,extensions,ini,is_default) VALUES (?,?,?,?,?,'[]',?,0)`,
			version, phprt.LSPHP, rt.Binary, rt.Service, rt.INIPath(), defaultINI)
		if err != nil {
			continue
		}
		if added, _ := res.RowsAffected(); added == 1 {
			var ini map[string]any
			_ = json.Unmarshal(defaultINI, &ini)
			raw, _ := json.Marshal(map[string]any{"version": version, "handler": phprt.LSPHP, "ini": ini})
			_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('php.configure','queued',?)`, raw)
		}
	}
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

// selfSignedFallback (Tweak setting ssl.selfsigned_new_domains) gives a new site with no certificate
// a self-signed one, so HTTPS answers until AutoSSL issues; the agent skips a site that has one.
// No certificates row is written, so AutoSSL still picks the domain.
func (w *Worker) selfSignedFallback(endpoint string, siteID int64) {
	if !w.Store.TweakBool("ssl.selfsigned_new_domains") {
		return
	}
	var domain string
	var certs int
	_ = w.Store.DB.QueryRow("SELECT s.domain,(SELECT COUNT(*) FROM certificates c WHERE c.domain=s.domain AND c.status='active') FROM sites s WHERE s.id=?", siteID).Scan(&domain, &certs)
	if domain == "" || certs > 0 {
		return
	}
	if _, err := w.Agent.Call(endpoint, "ssl.selfsigned", map[string]any{"domain": domain}); err != nil {
		_ = w.Store.Audit(0, "system", "ssl.selfsigned.failed", "site", strconv.FormatInt(siteID, 10), map[string]any{"domain": domain, "error": err.Error()})
	}
}

// phpSelectorPayload returns what site.apply needs from the account PHP selector
// (api/php_site.go): the stored pool options, the extensions the site turns on and off
// against the server's setting (the agent drops those no longer installed), and the
// account's domains (for mail.force_extra_parameters).
// With the php_selectors feature off for the account, the choices stay stored but are not applied.
func (w *Worker) phpSelectorPayload(siteID int64) (settings map[string]any, on, off, domains []string) {
	on, off, domains = []string{}, []string{}, []string{}
	var accountID int64
	var rawSettings, rawExts string
	_ = w.Store.DB.QueryRow("SELECT account_id FROM sites WHERE id=?", siteID).Scan(&accountID)
	if features, err := w.Store.EffectiveFeatures(accountID); err != nil || !features["php_selectors"] {
		return nil, on, off, domains
	}
	_ = w.Store.DB.QueryRow("SELECT settings,extensions FROM site_php_settings WHERE site_id=?", siteID).Scan(&rawSettings, &rawExts)
	_ = json.Unmarshal([]byte(rawSettings), &settings)
	on, off = store.PHPExtChoices(rawExts)

	rows, err := w.Store.DB.Query("SELECT domain FROM sites WHERE account_id=? UNION SELECT domain FROM mail_domains WHERE account_id=?", accountID, accountID)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var d string
			if rows.Scan(&d) == nil {
				domains = append(domains, d)
			}
		}
	}
	return settings, on, off, domains
}

// zoneRecords reads the active records of a zone. An unreadable row is an error: publishing the
// rest would drop the missing records from the live zone.
func (w *Worker) zoneRecords(zoneID int64) ([]any, error) {
	rows, err := w.Store.DB.Query("SELECT name,type,content,ttl,priority FROM dns_records WHERE zone_id=? AND status='active' ORDER BY id", zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := []any{}
	for rows.Next() {
		var name, typ, content string
		var ttl, priority int
		if err := rows.Scan(&name, &typ, &content, &ttl, &priority); err != nil {
			return nil, err
		}
		records = append(records, map[string]any{"name": name, "type": typ, "content": content, "ttl": ttl, "priority": priority})
	}
	return records, rows.Err()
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

// databasesWithUsers lists the databases backup.create saves, each with its user.
func (w *Worker) databasesWithUsers(accountID int64) (names, users []any, err error) {
	rows, err := w.Store.DB.Query("SELECT name,username FROM account_databases WHERE account_id=? AND status='active' UNION SELECT db_name,db_user FROM app_services WHERE account_id=? AND db_name<>''", accountID, accountID)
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
	return names, users, rows.Err()
}

// ensureMailDomains makes every domain of an active account (accountID 0: of every active
// account) a mail domain, as cPanel does: the account can create mailboxes on any of its
// domains without a separate step. New rows get a mail.domain job, which also adds DKIM,
// SPF and DMARC (mail.auth). Routing starts as "local"; Email Routing changes it for a
// domain whose mail is hosted elsewhere. Deleting a domain keeps its mail domain and
// mailboxes: mail is never deleted as a side effect.
// accountDatabases lists an account's databases, app databases included (as backup.create).
func (w *Worker) accountDatabases(accountID int64) ([]any, error) {
	rows, err := w.Store.DB.Query("SELECT name FROM account_databases WHERE account_id=? AND status='active' UNION SELECT db_name FROM app_services WHERE account_id=? AND db_name<>''", accountID, accountID)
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

// restoreTerminatedAccount puts a terminated account's backup into the account built again
// for it (api restoreAccount): first the panel records the backup kept (other sites, so the
// agent restores their mail, certificates and zones too), then files, databases (created
// here; a name in use now is left out), grants, mail, certificates and cron, then the
// mailboxes, forwarders and DNS records. What could not come back is named in the audit
// log (account.restored) and the server log.
func (w *Worker) restoreTerminatedAccount(jobID, accountID int64, username, home, path, endpoint string, backupID int64, finish func(string, string)) {
	notes, err := w.restoreSnapshot(accountID, username, home, path, endpoint, false)
	if err != nil {
		finish("failed", err.Error())
		return
	}
	_ = w.Store.Audit(0, "system", "account.restored", "backup", strconv.FormatInt(backupID, 10), map[string]any{"account": username, "notRestored": notes})
	log.Printf("backup.restore job %d: account %s built again from backup %d; not restored: %s", jobID, username, backupID, strings.Join(notes, "; "))
	finish("completed", "")
}

// restoreSnapshot does the work of restoreTerminatedAccount and of a restore from an
// uploaded archive (restoreArchive). existing: the account had its panel records before
// (a restore over it, or a rebuilt server): they win, and what this server lacks of them
// is made again (reapplyAccount).
func (w *Worker) restoreSnapshot(accountID int64, username, home, folder, endpoint string, existing bool) ([]string, error) {
	var status, domain string
	_ = w.Store.DB.QueryRow("SELECT status,domain FROM accounts WHERE id=?", accountID).Scan(&status, &domain)
	if status != "active" {
		return nil, errors.New("account is not active (" + status + "): nothing was restored")
	}
	owned, err := w.accountDatabases(accountID)
	if err != nil {
		return nil, err
	}
	emails, err := w.column("SELECT b.email FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=?", accountID)
	if err != nil {
		return nil, err
	}
	logins, err := w.column("SELECT username FROM ftp_accounts WHERE account_id=?", accountID)
	if err != nil {
		return nil, err
	}
	info, err := w.Agent.Call(endpoint, "backup.panel", map[string]any{"username": username, "path": folder, "mailboxes": emails, "ftp": logins})
	if err != nil {
		return nil, errors.New("read backup: " + err.Error())
	}
	panel, _ := info["panel"].(map[string]any)
	notes := []string{}
	imported := strings.HasPrefix(path.Base(folder), "import-") // an uploaded archive: names in it are not trusted
	if existing {
		// Before the files: they bring authorized_keys back, and a user made again on a rebuilt
		// server has the normal shell until this runs. Harmless when nothing is missing.
		if err := w.applyResources(accountID, false); err != nil {
			notes = append(notes, "limits ("+err.Error()+")")
		}
		var mode string
		if err := w.Store.DB.QueryRow("SELECT shell_mode FROM accounts WHERE id=?", accountID).Scan(&mode); err != nil {
			return nil, err
		}
		if mode == "jailed" || mode == "disabled" {
			if _, err := w.Agent.Call(endpoint, "account.shell", map[string]any{"username": username, "homeDir": home, "mode": mode}); err != nil {
				return nil, errors.New("set the account's shell, nothing was restored: " + err.Error())
			}
		}
	}
	dbs := []any{}
	for _, raw := range anyList(info["databases"]) {
		db := fmt.Sprint(raw)
		var used int
		if err := w.Store.DB.QueryRow("SELECT (SELECT COUNT(*) FROM account_databases WHERE name=? AND account_id<>?)+(SELECT COUNT(*) FROM app_services WHERE db_name=? AND account_id<>?)", db, accountID, db, accountID).Scan(&used); err != nil {
			return nil, err
		}
		if used > 0 {
			notes = append(notes, "database "+db+" (another account has it)")
			continue
		}
		if imported && db != username && !strings.HasPrefix(db, username+"_") && !slices.Contains(owned, raw) {
			notes = append(notes, "database "+db+" (not a name of this account)")
			continue
		}
		dbs = append(dbs, db)
	}
	// A domain another account has now (as a site, mail domain or zone) is left out: the
	// agent restores mail, zones and certificates of every domain this account owns.
	sites := []any{}
	for _, raw := range anyList(panel["sites"]) {
		site, _ := raw.(map[string]any)
		d, _ := site["domain"].(string)
		var own, taken int
		_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM sites WHERE domain=? AND account_id=?", d, accountID).Scan(&own)
		if own > 0 {
			continue // the panel has it already
		}
		if existing {
			notes = append(notes, "domain "+d+" (removed from the account since: add it again)")
			continue
		}
		if root, _ := site["documentRoot"].(string); imported && (!restoreDomainRE.MatchString(d) || root != path.Clean(root) || !strings.HasPrefix(root, home+"/")) {
			notes = append(notes, fmt.Sprintf("domain %q (its name or folder is not valid here)", d))
			continue
		}
		_ = w.Store.DB.QueryRow("SELECT (SELECT COUNT(*) FROM sites WHERE domain=?)+(SELECT COUNT(*) FROM mail_domains WHERE domain=? AND account_id<>?)+(SELECT COUNT(*) FROM dns_zones WHERE domain=? AND account_id<>?)", d, d, accountID, d, accountID).Scan(&taken)
		if other, err := w.Store.DomainBelongsToOther(accountID, d); err != nil {
			return nil, err
		} else if imported && other {
			taken++ // x.victim.com
		}
		if d == "" || taken > 0 {
			notes = append(notes, "domain "+d+" (another account has it)")
			continue
		}
		sites = append(sites, site)
	}
	if !existing {
		notes = append(notes, w.importCPanelParts(endpoint, accountID, domain, map[string]any{"sites": sites, "mainPhpVersion": panel["mainPhpVersion"]})...)
	}
	result, err := w.Agent.Call(endpoint, "backup.restore", map[string]any{"username": username, "homeDir": home, "path": folder, "databases": dbs, "ownedDatabases": owned, "domains": w.accountDomains(accountID), "recreate": true})
	if err != nil {
		return nil, err
	}
	users, _ := result["databaseUsers"].(map[string]any)
	for _, raw := range anyList(result["databases"]) {
		db := fmt.Sprint(raw)
		dbUser := username
		if u, ok := users[db].(string); ok && u != "" {
			dbUser = u
		}
		_, _ = w.Store.DB.Exec(`INSERT IGNORE INTO account_databases(account_id,engine,name,username,status,charset,remote_hosts) VALUES (?,'mariadb',?,?,'active','utf8mb4','[]')`, accountID, db, dbUser)
	}
	// Other users the grants made (an app's second user) are the account's too.
	for _, raw := range anyList(result["databaseUsersCreated"]) {
		user := fmt.Sprint(raw)
		var main int
		_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM account_databases WHERE account_id=? AND username=?", accountID, user).Scan(&main)
		if main == 0 {
			_, _ = w.Store.DB.Exec("INSERT IGNORE INTO account_database_users(account_id,username) VALUES (?,?)", accountID, user)
		}
	}
	for _, item := range anyList(result["skipped"]) {
		note := fmt.Sprint(item)
		if existing && strings.HasPrefix(note, "database user ") && strings.HasSuffix(note, " (exists already)") {
			continue // its own user, with the password it has now
		}
		notes = append(notes, note)
	}
	if warning, _ := result["warning"].(string); warning != "" {
		notes = append(notes, warning)
	}
	if existing {
		return append(notes, w.reapplyAccount(accountID, endpoint, username, home, panel, anyList(info["missingMailboxes"]), anyList(info["missingFtp"]))...), nil
	}
	// A backup made before panel.json has no mailbox list: the maildirs the restore put back
	// name them, with a new password (the owner sets one).
	boxes := anyList(panel["mailboxes"])
	if len(panel) == 0 {
		boxes = anyList(result["mailboxes"])
	}
	for _, raw := range boxes {
		box, _ := raw.(map[string]any)
		if hash, _ := box["passwordHash"].(string); box != nil && hash == "" {
			notes = append(notes, "mailbox "+fmt.Sprint(box["email"])+" (new password: set one)")
		}
	}
	notes = append(notes, w.importCPanelParts(endpoint, accountID, domain, map[string]any{"mailboxes": boxes, "forwarders": panel["forwarders"]})...)
	if zones, ok := panel["dnsRecords"].(map[string]any); ok {
		for zone, raw := range zones {
			var zoneID int64
			if w.Store.DB.QueryRow("SELECT id FROM dns_zones WHERE account_id=? AND domain=?", accountID, zone).Scan(&zoneID) != nil {
				notes = append(notes, "DNS zone "+zone+" (the account has no such zone)")
				continue
			}
			// The records pass the API's checks (dns.go addDNSRecord) and replace the defaults
			// all together, or the zone keeps its defaults.
			if err := w.replaceZoneRecords(zoneID, anyList(raw)); err != nil {
				notes = append(notes, "DNS records of "+zone+" ("+err.Error()+": the zone has the default records)")
				continue
			}
			_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','queued',?)`, fmt.Sprintf(`{"zoneId":%d}`, zoneID))
		}
	} else {
		notes = append(notes, "DNS records (this backup has no panel records: the zone has the default records)")
	}
	if _, ok := panel["ftp"]; ok {
		oldHome, _ := panel["home"].(string)
		notes = append(notes, w.restoreFTPLogins(endpoint, accountID, username, domain, oldHome, home, anyList(panel["ftp"]))...)
	} else {
		notes = append(notes, "FTP accounts (this backup has no FTP list: add them again)")
	}
	// The certificates came back after the sites were made: write the sites again with them.
	if _, err := w.Store.DB.Exec("INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',JSON_OBJECT('siteId',id) FROM sites WHERE account_id=? AND status='active'", accountID); err != nil {
		notes = append(notes, "sites ("+err.Error()+")")
	}
	return notes, nil
}

// restoreArchive restores an uploaded archive this panel made (agent backup_adopt.go).
func (w *Worker) restoreArchive(accountID int64, username, home, archive, endpoint string, existing bool) ([]string, error) {
	adopted, err := w.Agent.Call(endpoint, "backup.adopt", map[string]any{"username": username, "archivePath": archive})
	if err != nil {
		return nil, err
	}
	folder, _ := adopted["path"].(string)
	// A copy for this restore only. One that a crash leaves goes with the next restore.
	defer func() { _, _ = w.Agent.Call(endpoint, "backup.prune", map[string]any{"paths": []any{folder}}) }()
	notes := []string{}
	for _, item := range anyList(adopted["skipped"]) {
		notes = append(notes, fmt.Sprint(item))
	}
	more, err := w.restoreSnapshot(accountID, username, home, folder, endpoint, existing)
	return append(notes, more...), err
}

// reapplyAccount writes the account's panel records to the server again after a restore
// into an existing account: its zones and sites (the restore put the backup's certificates
// in place), mail domains and forwarders, and the mailboxes and FTP logins the server
// lacks, with the passwords the backup has. Everything here may run twice.
// shortcut: mailing lists, catch-all addresses, Web Disk logins, apps and protected folders'
// logins outside the home are not written again; add them here when a rebuild needs them
// (docs/BACKUPS.md names them).
func (w *Worker) reapplyAccount(accountID int64, endpoint, username, home string, panel map[string]any, missingMail, missingFTP []any) []string {
	notes := []string{}
	queue := func(jobType, query string, args ...any) {
		if _, err := w.Store.DB.Exec("INSERT INTO jobs(type,status,payload) SELECT '"+jobType+"','queued',"+query, args...); err != nil {
			notes = append(notes, jobType+" ("+err.Error()+")")
		}
	}
	hashes := func(list, key string) map[string]string {
		out := map[string]string{}
		for _, raw := range anyList(panel[list]) {
			m, _ := raw.(map[string]any)
			name, _ := m[key].(string)
			hash, _ := m["passwordHash"].(string)
			out[name] = hash
		}
		return out
	}
	queue("mail.domain", "JSON_OBJECT('mailDomainId',id) FROM mail_domains WHERE account_id=?", accountID)
	mailHash := hashes("mailboxes", "email")
	for _, raw := range missingMail {
		email := fmt.Sprint(raw)
		field, value := "passwordHash", mailHash[email]
		if value == "" {
			field, value = "password", "Imp!"+security.RandomToken(16)
			notes = append(notes, "mailbox "+email+" (new password: set one)")
		}
		queue("mail.mailbox", "JSON_OBJECT('mailboxId',id,'"+field+"',?) FROM mailboxes WHERE email=?", value, email)
		var id int64
		if w.Store.DB.QueryRow("SELECT id FROM mailboxes WHERE email=?", email).Scan(&id) == nil {
			_ = w.Store.QueueSieve(id) // its filters and autoresponder
		}
	}
	queue("mail.forwarder", "JSON_OBJECT('forwarderId',f.id) FROM mail_forwarders f JOIN mail_domains m ON m.id=f.domain_id WHERE m.account_id=?", accountID)
	ftpHash := hashes("ftp", "username")
	for _, raw := range missingFTP {
		name := fmt.Sprint(raw)
		var dir string
		if err := w.Store.DB.QueryRow("SELECT home_dir FROM ftp_accounts WHERE account_id=? AND username=?", accountID, name).Scan(&dir); err != nil {
			notes = append(notes, "FTP "+name+" ("+err.Error()+")")
			continue
		}
		hash := ftpHash[name]
		if _, err := w.Agent.Call(endpoint, "ftp.create", map[string]any{"username": name, "homeDir": dir, "systemUser": username, "accountHome": home, "password": security.RandomToken(18), "passwordHash": hash}); err != nil {
			notes = append(notes, "FTP "+name+" ("+err.Error()+")")
		} else if hash == "" {
			notes = append(notes, "FTP "+name+" (new password: set one)")
		}
	}
	queue("dns.apply", "JSON_OBJECT('zoneId',id) FROM dns_zones WHERE account_id=?", accountID)
	queue("site.apply", "JSON_OBJECT('siteId',id) FROM sites WHERE account_id=? AND status='active'", accountID)
	return notes
}

// column reads one text column.
func (w *Worker) column(query string, args ...any) ([]any, error) {
	rows, err := w.Store.DB.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []any{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// restoreDomainRE is a site name an uploaded archive may bring (the agent checks again).
var restoreDomainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// restoreFTPLogins makes a backup's FTP logins again, with their old passwords when the
// backup has the hash. A login is the account's own name or login@<its domain> (as the API
// makes them, api/ftp.go), with a folder inside the new home: the old home is moved to the
// new one (a restore may land on another home disk).
func (w *Worker) restoreFTPLogins(endpoint string, accountID int64, username, domain, oldHome, home string, logins []any) []string {
	notes := []string{}
	for _, raw := range logins {
		login, _ := raw.(map[string]any)
		name, _ := login["username"].(string)
		dir, _ := login["homeDir"].(string)
		hash, _ := login["passwordHash"].(string)
		local, at, _ := strings.Cut(name, "@")
		if name != username && (at != domain || local == "") {
			notes = append(notes, "FTP "+name+" (not a login of this account)")
			continue
		}
		dir = path.Clean(dir)
		switch {
		case oldHome != "" && (dir == oldHome || strings.HasPrefix(dir, oldHome+"/")):
			dir = home + strings.TrimPrefix(dir, oldHome)
		case dir == home || strings.HasPrefix(dir, home+"/"):
		default:
			notes = append(notes, "FTP "+name+" (its folder is outside the home)")
			continue
		}
		res, err := w.Store.DB.Exec(`INSERT INTO ftp_accounts(account_id,username,home_dir,status) VALUES (?,?,?,'pending')`, accountID, name, dir)
		if err != nil {
			notes = append(notes, "FTP "+name+" (the login exists already)")
			continue
		}
		id, _ := res.LastInsertId()
		// The random password only makes the entry; the hash then replaces it.
		if _, err := w.Agent.Call(endpoint, "ftp.create", map[string]any{"username": name, "homeDir": dir, "systemUser": username, "accountHome": home, "password": security.RandomToken(18), "passwordHash": hash}); err != nil {
			_, _ = w.Store.DB.Exec("DELETE FROM ftp_accounts WHERE id=?", id)
			notes = append(notes, "FTP "+name+" ("+err.Error()+")")
			continue
		}
		_, _ = w.Store.DB.Exec("UPDATE ftp_accounts SET status='active' WHERE id=?", id)
		if hash == "" {
			notes = append(notes, "FTP "+name+" (new password: set one)")
		}
	}
	return notes
}

var (
	// As the API's dnsNameRE and type list (api/dns.go).
	restoreDNSNameRE = regexp.MustCompile(`^(\*|@|[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?)$`)
	restoreDNSTypes  = map[string]bool{"A": true, "AAAA": true, "CNAME": true, "MX": true, "NS": true, "TXT": true, "SRV": true, "CAA": true}
)

// replaceZoneRecords puts a backup's records in place of a zone's, in one transaction,
// after the checks the API makes on a new record.
func (w *Worker) replaceZoneRecords(zoneID int64, records []any) error {
	type rec struct {
		name, typ, content string
		ttl, priority      int
	}
	list := make([]rec, 0, len(records))
	for _, raw := range records {
		m, ok := raw.(map[string]any)
		if !ok {
			return errors.New("a record is not readable")
		}
		name, _ := m["name"].(string)
		typ, _ := m["type"].(string)
		content, _ := m["content"].(string)
		ttl, _ := m["ttl"].(float64)
		priority, _ := m["priority"].(float64)
		name, typ = strings.ToLower(strings.TrimSpace(name)), strings.ToUpper(strings.TrimSpace(typ))
		if !restoreDNSNameRE.MatchString(name) || !restoreDNSTypes[typ] || content == "" || strings.ContainsAny(content, "\r\n") || ttl < 1 || ttl > 604800 || priority < 0 || priority > 65535 || !store.DNSContentOK(typ, content) {
			return fmt.Errorf("record %q %s is not valid", name, typ)
		}
		list = append(list, rec{name, typ, content, int(ttl), int(priority)})
	}
	tx, err := w.Store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM dns_records WHERE zone_id=?", zoneID); err != nil {
		return err
	}
	for _, r := range list {
		if _, err := tx.Exec(`INSERT INTO dns_records(zone_id,name,type,content,ttl,priority) VALUES (?,?,?,?,?,?)`, zoneID, r.name, r.typ, r.content, r.ttl, r.priority); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("UPDATE dns_zones SET serial=serial+1 WHERE id=?", zoneID); err != nil {
		return err
	}
	return tx.Commit()
}

// backupPanelRecords collects the panel records a backup keeps in panel.json (agent
// backup_panel.go), so a terminated account can be built again: its other sites, DNS
// records, mailboxes, forwarders, FTP logins and PHP versions. The agent adds the
// mailboxes' and FTP logins' password hashes.
// The keys are the ones importCPanelParts reads.
func (w *Worker) backupPanelRecords(accountID int64) map[string]any {
	sites := []any{}
	if rows, err := w.Store.DB.Query("SELECT s.domain,s.type,s.document_root,s.php_version FROM sites s WHERE s.account_id=? AND s.type<>'main' ORDER BY s.id", accountID); err == nil {
		for rows.Next() {
			var domain, typ, root, php string
			if rows.Scan(&domain, &typ, &root, &php) == nil {
				sites = append(sites, map[string]any{"domain": domain, "type": typ, "documentRoot": root, "phpVersion": php})
			}
		}
		rows.Close()
	}
	zones := map[string]any{}
	if rows, err := w.Store.DB.Query("SELECT z.domain,r.name,r.type,r.content,r.ttl,r.priority FROM dns_records r JOIN dns_zones z ON z.id=r.zone_id WHERE z.account_id=? AND r.status='active' ORDER BY r.id", accountID); err == nil {
		for rows.Next() {
			var zone, name, typ, content string
			var ttl, priority int
			if rows.Scan(&zone, &name, &typ, &content, &ttl, &priority) == nil {
				list, _ := zones[zone].([]any)
				zones[zone] = append(list, map[string]any{"name": name, "type": typ, "content": content, "ttl": ttl, "priority": priority})
			}
		}
		rows.Close()
	}
	boxes := []any{}
	if rows, err := w.Store.DB.Query("SELECT b.email,b.quota_mb FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=? ORDER BY b.id", accountID); err == nil {
		for rows.Next() {
			var email string
			var quota int64
			if rows.Scan(&email, &quota) == nil {
				boxes = append(boxes, map[string]any{"email": email, "quotaMb": quota})
			}
		}
		rows.Close()
	}
	forwarders := []any{}
	if rows, err := w.Store.DB.Query("SELECT f.source,f.destination FROM mail_forwarders f JOIN mail_domains m ON m.id=f.domain_id WHERE m.account_id=? ORDER BY f.id", accountID); err == nil {
		for rows.Next() {
			var source, destination string
			if rows.Scan(&source, &destination) == nil {
				forwarders = append(forwarders, map[string]any{"source": source, "destination": destination})
			}
		}
		rows.Close()
	}
	var home, domain, mainPHP string
	_ = w.Store.DB.QueryRow("SELECT a.home_dir,a.domain,COALESCE((SELECT s.php_version FROM sites s WHERE s.account_id=a.id AND s.type='main' ORDER BY s.id LIMIT 1),'') FROM accounts a WHERE a.id=?", accountID).Scan(&home, &domain, &mainPHP)
	ftp := []any{}
	if rows, err := w.Store.DB.Query("SELECT username,home_dir FROM ftp_accounts WHERE account_id=? AND status='active' ORDER BY id", accountID); err == nil {
		for rows.Next() {
			var username, dir string
			if rows.Scan(&username, &dir) == nil {
				ftp = append(ftp, map[string]any{"username": username, "homeDir": dir})
			}
		}
		rows.Close()
	}
	return map[string]any{"version": 1, "domain": domain, "home": home, "mainPhpVersion": mainPHP, "sites": sites, "dnsRecords": zones, "mailboxes": boxes, "forwarders": forwarders, "ftp": ftp}
}

// accountDomains lists the account's site, mail and DNS zone domains.
func (w *Worker) accountDomains(accountID int64) []any {
	domains := []any{}
	rows, err := w.Store.DB.Query("SELECT domain FROM sites WHERE account_id=? UNION SELECT domain FROM mail_domains WHERE account_id=? UNION SELECT domain FROM dns_zones WHERE account_id=?", accountID, accountID, accountID)
	if err != nil {
		return domains
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil {
			domains = append(domains, name)
		}
	}
	return domains
}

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

// importCPanelParts turns the rest of a restored cPanel archive (agent migration_cpanel.go)
// into panel rows and the usual jobs: the other domains as sites, the certificates, the
// mailboxes with their own password hashes, the forwarders, the catch-all, the extra
// database users and the contact email. It returns what was not imported, named.
func (w *Worker) importCPanelParts(endpoint string, accountID int64, mainDomain string, result map[string]any) []string {
	notImported := []string{}
	for _, item := range anyList(result["skipped"]) {
		notImported = append(notImported, fmt.Sprint(item))
	}
	str := func(m map[string]any, key string) string { s, _ := m[key].(string); return s }
	for _, user := range anyList(result["extraDatabaseUsers"]) {
		_, _ = w.Store.DB.Exec("INSERT IGNORE INTO account_database_users(account_id,username) VALUES (?,?)", accountID, fmt.Sprint(user))
	}
	var mainSiteID, nodeID int64
	var engine string
	_ = w.Store.DB.QueryRow("SELECT id,node_id,engine FROM sites WHERE account_id=? AND domain=?", accountID, mainDomain).Scan(&mainSiteID, &nodeID, &engine)
	var maxDomains, count int
	_ = w.Store.DB.QueryRow("SELECT p.max_domains FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?", accountID).Scan(&maxDomains)
	domains := []string{mainDomain}
	// Each site gets the PHP version it had, or the nearest installed one (installedPHPFor);
	// a site that runs another version than it had is named.
	oldPHP := map[string][]string{}
	phpFor := func(domain, want string) string {
		got := w.installedPHPFor(want, engine)
		if want != "" && got != want {
			oldPHP[want] = append(oldPHP[want], domain+" (runs "+got+")")
		}
		return got
	}
	if want := str(result, "mainPhpVersion"); want != "" && mainSiteID != 0 {
		if v := phpFor(mainDomain, want); v != "" {
			var current string
			_ = w.Store.DB.QueryRow("SELECT php_version FROM sites WHERE id=?", mainSiteID).Scan(&current)
			if v != current {
				_, _ = w.Store.DB.Exec("UPDATE sites SET php_version=? WHERE id=?", v, mainSiteID)
				_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('site.apply','queued',?)`, fmt.Sprintf(`{"siteId":%d}`, mainSiteID))
			}
		}
	}
	for _, raw := range anyList(result["sites"]) {
		site, _ := raw.(map[string]any)
		domain, kind, root := str(site, "domain"), str(site, "type"), str(site, "documentRoot")
		php := "8.3"
		if kind != "alias" {
			if v := phpFor(domain, str(site, "phpVersion")); v != "" {
				php = v
			}
		}
		_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM sites WHERE account_id=?", accountID).Scan(&count)
		if maxDomains > 0 && count >= maxDomains {
			notImported = append(notImported, "domain "+domain+" (package domain limit reached: raise it and add the domain)")
			continue
		}
		var parentID any
		if kind == "alias" {
			parentID = mainSiteID
		}
		res, err := w.Store.DB.Exec(`INSERT INTO sites(account_id,node_id,domain,type,document_root,php_version,engine,status,site_type,parent_id,redirect_to) VALUES (?,?,?,?,?,?,?,'pending',?,?,'')`,
			accountID, nodeID, domain, kind, root, php, engine, kind, parentID)
		if err != nil {
			notImported = append(notImported, "domain "+domain+" (exists already)")
			continue
		}
		id, _ := res.LastInsertId()
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('site.apply','queued',?)`, fmt.Sprintf(`{"siteId":%d}`, id))
		domains = append(domains, domain)
	}
	// Only domains this import gave the account (the main one and the sites inserted above):
	// a certificate or catch-all in the archive for another account's domain is dropped.
	owned := map[string]bool{}
	for _, domain := range domains {
		owned[domain] = true
	}
	for _, raw := range anyList(result["certificates"]) {
		cert, _ := raw.(map[string]any)
		domain := str(cert, "domain")
		if !owned[domain] {
			notImported = append(notImported, "certificate "+domain+" (not a domain of this account)")
			continue
		}
		// ssl.install after the site.apply jobs above: it adds TLS to the domain's vhost.
		res, err := w.Store.DB.Exec(`INSERT INTO certificates(account_id,domain,kind,status) VALUES (?,?,'imported','pending')`, accountID, domain)
		if err != nil {
			continue
		}
		id, _ := res.LastInsertId()
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('ssl.install','queued',JSON_OBJECT('certificateId',?,'certificate',?,'privateKey',?))`, id, str(cert, "certificate"), str(cert, "privateKey"))
	}
	// Mail domains for every domain now (ensureMailDomains would wait for the sites to be
	// active), so the mailboxes and forwarders below have their domain.
	for _, domain := range domains {
		_, _ = w.Store.DB.Exec("INSERT IGNORE INTO mail_domains(account_id,domain,status) VALUES (?,?,'pending')", accountID, domain)
	}
	w.ensureMailDomains(accountID)
	domainID := func(domain string) int64 {
		var id int64
		_ = w.Store.DB.QueryRow("SELECT id FROM mail_domains WHERE account_id=? AND domain=?", accountID, domain).Scan(&id)
		return id
	}
	var packageMB int64
	_ = w.Store.DB.QueryRow("SELECT p.disk_mb FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?", accountID).Scan(&packageMB)
	for _, raw := range anyList(result["mailboxes"]) {
		box, _ := raw.(map[string]any)
		email := str(box, "email")
		local, domain, _ := strings.Cut(email, "@")
		id := domainID(domain)
		if id == 0 {
			notImported = append(notImported, "mailbox "+email+" (no mail domain)")
			continue
		}
		quota, _ := box["quotaMb"].(float64)
		// cPanel's unlimited (or a quota above the package) becomes the package's disk space.
		if packageMB > 0 && (quota <= 0 || int64(quota) > packageMB) {
			quota = float64(packageMB)
		}
		res, err := w.Store.DB.Exec("INSERT INTO mailboxes(domain_id,email,local_part,quota_mb,status) VALUES (?,?,?,?,'pending')", id, email, local, int64(quota))
		if err != nil {
			notImported = append(notImported, "mailbox "+email+" (exists already)")
			continue
		}
		boxID, _ := res.LastInsertId()
		hash := str(box, "passwordHash")
		if hash == "" {
			// No usable hash: a random password the owner replaces (named by the agent).
			_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.mailbox','queued',JSON_OBJECT('mailboxId',?,'password',?))`, boxID, "Imp!"+security.RandomToken(16))
			continue
		}
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.mailbox','queued',JSON_OBJECT('mailboxId',?,'passwordHash',?))`, boxID, hash)
	}
	for _, raw := range anyList(result["forwarders"]) {
		fwd, _ := raw.(map[string]any)
		source, destination := str(fwd, "source"), str(fwd, "destination")
		_, domain, _ := strings.Cut(source, "@")
		id := domainID(domain)
		if id == 0 {
			notImported = append(notImported, "forwarder "+source+" (no mail domain)")
			continue
		}
		res, err := w.Store.DB.Exec(`INSERT INTO mail_forwarders(domain_id,source,destination,status) VALUES (?,?,?,'pending')`, id, source, destination)
		if err != nil {
			notImported = append(notImported, "forwarder "+source+" (exists already)")
			continue
		}
		fwdID, _ := res.LastInsertId()
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.forwarder','queued',JSON_OBJECT('forwarderId',?,'source',?,'destination',?))`, fwdID, source, destination)
	}
	if catchall, ok := result["catchall"].(map[string]any); ok {
		for domain, raw := range catchall {
			if !owned[domain] || domainID(domain) == 0 {
				notImported = append(notImported, "catch-all of "+domain+" (not a domain of this account)")
				continue
			}
			if _, err := w.Agent.Call(endpoint, "mail.catchall", map[string]any{"domain": domain, "destination": fmt.Sprint(raw)}); err != nil {
				notImported = append(notImported, "catch-all of "+domain+" ("+err.Error()+")")
			}
		}
	}
	// Extra FTP logins with their cPanel hash, folders moved from the old home to this one.
	if logins := anyList(result["ftpLogins"]); len(logins) > 0 {
		var maxFTP, haveFTP int
		_ = w.Store.DB.QueryRow("SELECT p.max_ftp FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?", accountID).Scan(&maxFTP)
		_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM ftp_accounts WHERE account_id=?", accountID).Scan(&haveFTP)
		if maxFTP > 0 && haveFTP+len(logins) > maxFTP {
			room := max(maxFTP-haveFTP, 0)
			for _, raw := range logins[room:] {
				l, _ := raw.(map[string]any)
				notImported = append(notImported, "FTP login "+str(l, "username")+" (package FTP limit reached: raise it and add the login)")
			}
			logins = logins[:room]
		}
		notImported = append(notImported, w.restoreFTPLogins(endpoint, accountID, str(result, "username"), mainDomain, str(result, "oldHome"), str(result, "home"), logins)...)
	}
	// Autoresponders of imported mailboxes: the Sieve job is queued after the mailbox job.
	for _, raw := range anyList(result["autoresponders"]) {
		ar, _ := raw.(map[string]any)
		email := str(ar, "email")
		var boxID int64
		if err := w.Store.DB.QueryRow(`SELECT b.id FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=? AND b.email=?`, accountID, email).Scan(&boxID); err != nil {
			notImported = append(notImported, "autoresponder "+email+" (no mailbox: set it up on a mailbox)")
			continue
		}
		if _, err := w.Store.DB.Exec(`INSERT INTO mail_autoresponders(mailbox_id,subject,body,status) VALUES (?,?,?,'pending')
			ON DUPLICATE KEY UPDATE subject=VALUES(subject), body=VALUES(body), status='pending'`, boxID, str(ar, "subject"), str(ar, "body")); err != nil {
			notImported = append(notImported, "autoresponder "+email+" ("+err.Error()+")")
			continue
		}
		if err := w.Store.QueueSieve(boxID); err != nil {
			notImported = append(notImported, "autoresponder "+email+" ("+err.Error()+")")
		}
	}
	// The migration form's owner email may be left empty (api/migrations.go): the account
	// then gets cPanel's contact address.
	if contact := str(result, "contactEmail"); contact != "" {
		_, _ = w.Store.DB.Exec(`UPDATE users u JOIN accounts a ON a.user_id=u.id SET u.email=? WHERE a.id=? AND u.email LIKE '%@migration.invalid'
			AND NOT EXISTS (SELECT 1 FROM (SELECT id FROM users WHERE email=?) taken)`, contact, accountID, contact)
	}
	// DNS: the zone files' records (agent cpanel_zone.go) join the account's zones.
	if zones, ok := result["dnsRecords"].(map[string]any); ok {
		for zoneDomain, raw := range zones {
			notImported = append(notImported, w.mergeCPanelZone(accountID, zoneDomain, str(result, "serverIP"), anyList(raw))...)
		}
	}
	for v, list := range oldPHP {
		notImported = append(notImported, "PHP "+v+" for "+strings.Join(list, ", ")+" (not installed here: install "+v+" and switch the sites, or check the code runs on the version they have)")
	}
	return notImported
}

// cpanelServiceLabels are names cPanel adds to every zone for its own services; they
// point at the old server's cPanel and mean nothing here.
var cpanelServiceLabels = map[string]bool{"cpanel": true, "whm": true, "webdisk": true, "cpcalendars": true, "cpcontacts": true, "_cpanel-dcv-test-record": true}

// mergeCPanelZone adds a cPanel zone's records to the account's zone of that domain and
// returns what it left out. The backup's records are the customer's and win: where the
// panel's zone has the same name and type (its defaults: @ A, www, mail, @ MX, a subdomain's
// A), the backup's records replace the panel's; a CNAME replaces everything at its name.
// Only the old server's address (serverIP, from cp/<user>; the backup's apex A when unknown)
// becomes the panel's address, in A records and SPF ip4: terms; any other address, host or
// MX is imported as it is. Kept as the panel has them: SOA, the apex NS and the A records of
// the hosts they name (the zone is served here). Left out: cPanel's service names and
// CalDAV/CardDAV/autodiscover records, the old server's DKIM keys (default selector; mail
// here is signed with this server's key) and _acme-challenge tokens.
func (w *Worker) mergeCPanelZone(accountID int64, zoneDomain, serverIP string, records []any) []string {
	zoneDomain = strings.ToLower(strings.TrimSuffix(zoneDomain, "."))
	var zoneID int64
	if w.Store.DB.QueryRow("SELECT id FROM dns_zones WHERE domain=? AND account_id=?", zoneDomain, accountID).Scan(&zoneID) != nil {
		if len(records) > 0 {
			return []string{"DNS records of " + zoneDomain + " (no DNS zone of this account for it)"}
		}
		return nil
	}
	var newIP, oldIP string
	_ = w.Store.DB.QueryRow("SELECT content FROM dns_records WHERE zone_id=? AND name='@' AND type='A' LIMIT 1", zoneID).Scan(&newIP)
	if ip := net.ParseIP(serverIP); ip != nil && ip.To4() != nil {
		oldIP = ip.String()
	}
	type rec struct {
		name, typ, content string
		ttl, priority      int
	}
	list := []rec{}
	for _, raw := range records {
		m, _ := raw.(map[string]any)
		name, _ := m["name"].(string)
		typ, _ := m["type"].(string)
		content, _ := m["content"].(string)
		ttl, _ := m["ttl"].(float64)
		priority, _ := m["priority"].(float64)
		r := rec{strings.ToLower(name), strings.ToUpper(typ), content, int(ttl), int(priority)}
		if serverIP == "" && r.name == "@" && r.typ == "A" && oldIP == "" {
			oldIP = r.content // shortcut: no cp/<user> in the backup, the apex is taken as the old server
		}
		list = append(list, r)
	}
	// The panel's zone as it is before the import.
	panel := map[string][]string{} // name|type -> dnsKey values
	names := map[string]bool{}
	cname := map[string]bool{}
	txt := map[string]bool{}      // name|content of the zone's TXT records
	policy := map[string]string{} // name|SPF or name|DMARC: the zone has one (one per name)
	nsHost := map[string]bool{}   // names of the apex NS hosts in this zone: they stay the panel's
	if rows, err := w.Store.DB.Query("SELECT name,type,content,priority FROM dns_records WHERE zone_id=?", zoneID); err == nil {
		for rows.Next() {
			var name, typ, content string
			var priority int
			if rows.Scan(&name, &typ, &content, &priority) == nil {
				name, typ = strings.ToLower(name), strings.ToUpper(typ)
				panel[name+"|"+typ] = append(panel[name+"|"+typ], dnsKey(typ, content, priority))
				names[name] = true
				switch typ {
				case "CNAME":
					cname[name] = true
				case "TXT":
					txt[name+"|"+content] = true
					if p := txtPolicy(content); p != "" {
						policy[name+"|"+p] = content
					}
				case "NS":
					if name == "@" {
						host := strings.ToLower(strings.TrimSuffix(content, "."))
						if host == zoneDomain {
							nsHost["@"] = true
						} else if rel, ok := strings.CutSuffix(host, "."+zoneDomain); ok {
							nsHost[rel] = true
						}
					}
				}
			}
		}
		rows.Close()
	}
	var cpanelNames, dkim, kept, invalid int
	var replacedPolicy, replaced []string
	// The backup's records by name and type, in the zone file's order; TXT apart (by content).
	var order []string
	var unmoved int
	groups := map[string][]rec{}
	backupTypes := map[string][]string{} // name -> the backup's non-TXT types there
	var txtList []rec
	for _, r := range list {
		first := strings.SplitN(r.name, ".", 2)[0]
		switch {
		case r.typ == "SOA" || (r.typ == "NS" && r.name == "@"):
			continue
		case cpanelServiceLabels[first] || strings.HasPrefix(r.name, "_acme-challenge"):
			cpanelNames++
			continue
		case strings.HasPrefix(r.name, "_caldav") || strings.HasPrefix(r.name, "_carddav") || strings.HasPrefix(r.name, "_autodiscover._tcp"):
			cpanelNames++
			continue
		case r.name == "default._domainkey" || strings.HasPrefix(r.name, "default._domainkey."):
			dkim++
			continue
		}
		if oldIP != "" && newIP != "" {
			if r.typ == "A" && r.content == oldIP {
				r.content = newIP
			}
			if r.typ == "TXT" && strings.HasPrefix(r.content, "v=spf1") {
				r.content = spfMoveIP(r.content, oldIP, newIP)
			}
		} else if oldIP != "" && r.typ == "A" && r.content == oldIP {
			unmoved++
		}
		if r.ttl < 60 || r.ttl > 604800 {
			r.ttl = store.DefaultDNSTTL
		}
		if !restoreDNSNameRE.MatchString(r.name) || !restoreDNSTypes[r.typ] || r.content == "" || strings.ContainsAny(r.content, "\r\n") || r.priority < 0 || r.priority > 65535 || (r.typ == "CNAME" && r.name == "@") || !store.DNSContentOK(r.typ, r.content) {
			invalid++
			continue
		}
		if r.typ == "TXT" {
			txtList = append(txtList, r)
			continue
		}
		key := r.name + "|" + r.typ
		if _, ok := groups[key]; !ok {
			order = append(order, key)
			backupTypes[r.name] = append(backupTypes[r.name], r.typ)
		}
		dup := false
		for _, g := range groups[key] {
			dup = dup || dnsKey(r.typ, g.content, g.priority) == dnsKey(r.typ, r.content, r.priority)
		}
		if !dup {
			groups[key] = append(groups[key], r)
		}
	}
	changed := false
	insert := func(r rec) bool {
		if _, err := w.Store.DB.Exec("INSERT INTO dns_records(zone_id,name,type,content,ttl,priority) VALUES (?,?,?,?,?,?)", zoneID, r.name, r.typ, r.content, r.ttl, r.priority); err != nil {
			invalid++
			return false
		}
		changed = true
		return true
	}
	for _, key := range order {
		group := groups[key]
		name, typ := group[0].name, group[0].typ
		mine := make([]string, 0, len(group))
		for _, r := range group {
			mine = append(mine, dnsKey(typ, r.content, r.priority))
		}
		if sameSet(mine, panel[key]) {
			continue // the panel's zone has these already
		}
		if nsHost[name] && (typ == "A" || typ == "AAAA" || typ == "CNAME") {
			kept += len(group)
			continue
		}
		// A CNAME holds its name alone: the backup's CNAME next to its own other records is
		// not a valid zone, whichever comes first in the file.
		if (typ == "CNAME" && (len(group) > 1 || len(backupTypes[name]) > 1)) || (typ != "CNAME" && slices.Contains(backupTypes[name], "CNAME")) {
			invalid += len(group)
			continue
		}
		// The panel's records of the name go and the backup's come in one transaction: a
		// failed insert leaves the panel's defaults in place.
		tx, err := w.Store.DB.Begin()
		if err != nil {
			invalid += len(group)
			continue
		}
		var why string
		switch {
		case typ == "CNAME" && names[name]:
			_, err = tx.Exec("DELETE FROM dns_records WHERE zone_id=? AND name=?", zoneID, name)
			why = name + " CNAME"
		case typ != "CNAME" && (cname[name] || len(panel[key]) > 0):
			_, err = tx.Exec("DELETE FROM dns_records WHERE zone_id=? AND name=? AND (type=? OR type='CNAME')", zoneID, name, typ)
			why = name + " " + typ
		}
		for _, r := range group {
			if err == nil {
				_, err = tx.Exec("INSERT INTO dns_records(zone_id,name,type,content,ttl,priority) VALUES (?,?,?,?,?,?)", zoneID, r.name, r.typ, r.content, r.ttl, r.priority)
			}
		}
		if err == nil {
			err = tx.Commit()
		}
		if err != nil {
			_ = tx.Rollback()
			invalid += len(group)
			continue
		}
		changed = true
		if why != "" {
			replaced = append(replaced, why)
		}
		if typ == "CNAME" {
			for k := range panel {
				if strings.HasPrefix(k, name+"|") {
					delete(panel, k)
				}
			}
			for k := range txt {
				if strings.HasPrefix(k, name+"|") {
					delete(txt, k)
				}
			}
			delete(policy, name+"|SPF")
			delete(policy, name+"|DMARC")
		} else {
			delete(panel, name+"|CNAME")
		}
		panel[key] = mine
		cname[name] = typ == "CNAME"
		names[name] = true
	}
	// TXT records are compared by content: a name holds many (site verifications). SPF and
	// DMARC are one per name: the customer's own replaces the panel's default.
	for _, r := range txtList {
		if cname[r.name] {
			kept++ // a name with a CNAME holds no other record
			continue
		}
		if txt[r.name+"|"+r.content] {
			continue
		}
		if p := txtPolicy(r.content); p != "" {
			if old, ok := policy[r.name+"|"+p]; ok {
				if _, err := w.Store.DB.Exec("UPDATE dns_records SET content=? WHERE zone_id=? AND name=? AND type='TXT' AND content=?", r.content, zoneID, r.name, old); err == nil {
					replacedPolicy = append(replacedPolicy, p+" of "+r.name)
					policy[r.name+"|"+p], txt[r.name+"|"+r.content] = r.content, true
					changed = true
				}
				continue
			}
		}
		if insert(r) {
			txt[r.name+"|"+r.content] = true
			if p := txtPolicy(r.content); p != "" {
				policy[r.name+"|"+p] = r.content
			}
		}
	}
	if changed {
		_, _ = w.Store.DB.Exec("UPDATE dns_zones SET serial=serial+1 WHERE id=?", zoneID)
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','queued',?)`, fmt.Sprintf(`{"zoneId":%d}`, zoneID))
	}
	var notes []string
	if cpanelNames > 0 {
		notes = append(notes, fmt.Sprintf("DNS %s: %d records of cPanel's own services (cpanel, whm, webdisk, calendars, contacts, autodiscover SRV, validation tokens)", zoneDomain, cpanelNames))
	}
	if dkim > 0 {
		notes = append(notes, fmt.Sprintf("DNS %s: %d DKIM keys of the old server (default._domainkey; mail is signed with this server's key)", zoneDomain, dkim))
	}
	if kept > 0 {
		notes = append(notes, fmt.Sprintf("DNS %s: %d records at the zone's nameserver hosts or next to a CNAME (the panel's kept)", zoneDomain, kept))
	}
	if invalid > 0 {
		notes = append(notes, fmt.Sprintf("DNS %s: %d records not accepted (invalid content, or a CNAME next to other records)", zoneDomain, invalid))
	}
	if unmoved > 0 {
		notes = append(notes, fmt.Sprintf("DNS %s: %d records still point at the old server %s (the zone has no A record at @ to move them to)", zoneDomain, unmoved, oldIP))
	}
	if len(replaced) > 0 {
		notes = append(notes, "DNS "+zoneDomain+": the backup's records replaced the panel's defaults for "+strings.Join(replaced, ", "))
	}
	if len(replacedPolicy) > 0 {
		notes = append(notes, "DNS "+zoneDomain+": the backup's own "+strings.Join(replacedPolicy, ", ")+" replaced the panel's default (check the senders it names)")
	}
	return notes
}

// spfMoveIP replaces the old server's address in an SPF record's ip4: terms (any qualifier,
// with or without /32) and leaves every other term as it is: ip4:1.2.3.45 or a /24 range
// that only starts with the old address is another sender.
func spfMoveIP(spf, oldIP, newIP string) string {
	fields := strings.Fields(spf)
	for i, f := range fields {
		term := strings.TrimLeft(f, "+-~?")
		if strings.EqualFold(term, "ip4:"+oldIP) || strings.EqualFold(term, "ip4:"+oldIP+"/32") {
			fields[i] = f[:len(f)-len(term)] + "ip4:" + newIP
		}
	}
	return strings.Join(fields, " ")
}

// dnsKey is a record's value for comparing two zones: content without the final dot, case
// folded for host names, and the priority for MX and SRV.
func dnsKey(typ, content string, priority int) string {
	if typ != "TXT" {
		content = strings.ToLower(strings.TrimSuffix(content, "."))
	}
	if typ == "MX" || typ == "SRV" {
		return content + "|" + strconv.Itoa(priority)
	}
	return content
}

// sameSet reports whether a and b hold the same values, order ignored.
func sameSet(a, b []string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	in := map[string]int{}
	for _, v := range b {
		in[v]++
	}
	for _, v := range a {
		if in[v] == 0 {
			return false
		}
		in[v]--
	}
	return true
}

// txtPolicy names a TXT record a name may hold only once (SPF, DMARC), "" for others.
func txtPolicy(content string) string {
	low := strings.ToLower(strings.TrimSpace(content))
	switch {
	case strings.HasPrefix(low, "v=spf1"):
		return "SPF"
	case strings.HasPrefix(low, "v=dmarc1"):
		return "DMARC"
	}
	return ""
}

// installedPHPFor returns the PHP version a restored or imported site gets: the one it had
// when the server has it for the engine's handler (php_versions), else the lowest installed
// version above it (7.4 on a server with 8.1 and 8.3 runs 8.1), else the highest installed
// one. An empty want returns "": the caller keeps its default.
func (w *Worker) installedPHPFor(want, engine string) string {
	if want == "" {
		return ""
	}
	installed := []string{}
	if rows, err := w.Store.DB.Query("SELECT version FROM php_versions WHERE handler=?", phprt.HandlerFor(engine)); err == nil {
		for rows.Next() {
			var v string
			if rows.Scan(&v) == nil {
				installed = append(installed, v)
			}
		}
		rows.Close()
	}
	return nearestPHP(want, installed)
}

// nearestPHP: want if installed, else the lowest installed above it, else the highest
// installed, else the system version.
func nearestPHP(want string, installed []string) string {
	parse := func(v string) (int, int) {
		major, minor, _ := strings.Cut(v, ".")
		a, _ := strconv.Atoi(major)
		b, _ := strconv.Atoi(minor)
		return a, b
	}
	less := func(x, y string) bool {
		xa, xb := parse(x)
		ya, yb := parse(y)
		return xa < ya || (xa == ya && xb < yb)
	}
	above, highest := "", ""
	for _, v := range installed {
		if v == want {
			return v
		}
		if less(want, v) && (above == "" || less(v, above)) {
			above = v
		}
		if highest == "" || less(highest, v) {
			highest = v
		}
	}
	switch {
	case above != "":
		return above
	case highest != "":
		return highest
	}
	return phprt.SystemVersion
}

// anyList returns v as a list, or nil.
func anyList(v any) []any {
	list, _ := v.([]any)
	return list
}

// certificateError turns a failed certbot or install run into a sentence for the
// certificate inventory, with the CA's own detail after it.
func certificateError(domain, raw string) string {
	low := strings.ToLower(raw)
	// certbot's "Detail:" line is the CA's reason; its last line is only a pointer to the log.
	detail := ""
	for _, line := range strings.Split(raw, "\n") {
		if d, ok := strings.CutPrefix(strings.TrimSpace(line), "Detail:"); ok && detail == "" {
			detail = strings.TrimSpace(d)
		}
	}
	if detail == "" {
		lines := strings.Split(strings.TrimSpace(raw), "\n")
		detail = strings.TrimSpace(lines[len(lines)-1])
	}
	// "203.0.113.9: Invalid response from ...": the address the domain points to.
	pointsTo := ""
	if ip, _, ok := strings.Cut(detail, ": "); ok && net.ParseIP(ip) != nil {
		pointsTo = ip
	}
	var reason string
	switch {
	case strings.Contains(low, "ratelimited") || strings.Contains(low, "rate limit") || strings.Contains(low, "too many certificates") || strings.Contains(low, "too many failed authorizations"):
		reason = "The certificate authority's rate limit was reached for " + domain + ". Try again later (Let's Encrypt allows a new try after up to a week)."
	case strings.Contains(low, "nxdomain") || strings.Contains(low, "no valid a records") || strings.Contains(low, "no valid ip addresses") || strings.Contains(low, "dns problem"):
		reason = domain + " has no DNS record the certificate authority can find. Point it (A record) to this server and try again."
	case pointsTo != "" && !localAddress(pointsTo):
		reason = domain + " points to " + pointsTo + ", which is not this server. Point the domain (A record) to this server and try again."
	case strings.Contains(low, "unauthorized") || strings.Contains(low, "invalid response") || strings.Contains(low, "connection refused") || strings.Contains(low, "timeout"):
		reason = domain + " does not answer on port 80 from the internet, or does not point to this server. Check the domain's A record and the firewall, and try again."
	case strings.Contains(low, "caa"):
		reason = "A CAA record of " + domain + " forbids this certificate authority."
	case strings.Contains(low, "does not cover") || strings.Contains(low, "do not match"):
		reason = "The certificate does not fit " + domain + "."
	default:
		reason = "The certificate for " + domain + " could not be issued."
	}
	if detail != "" {
		reason += " (" + detail + ")"
	}
	if len(reason) > 500 {
		reason = reason[:497] + "..."
	}
	return reason
}

// localAddress reports whether ip is one of this server's addresses.
func localAddress(ip string) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true // cannot tell: say nothing about where the domain points
	}
	for _, addr := range addrs {
		if n, ok := addr.(*net.IPNet); ok && n.IP.String() == ip {
			return true
		}
	}
	return false
}

// queueDriftCheck queues drift.check every 6 hours (none queued or running meanwhile).
func (w *Worker) queueDriftCheck() {
	_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'drift.check','queued','{}' FROM DUAL
		WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE type='drift.check' AND (status IN ('queued','running') OR created_at > UTC_TIMESTAMP(3) - INTERVAL 6 HOUR))`)
}

// checkDrift compares what each node has (agent drift.facts) with the database: accounts,
// sites, DNS zones and mail domains that one side has and the other does not. Report only:
// nothing is repaired, because either side may be the right one.
func (w *Worker) checkDrift() (map[string]any, error) {
	rows, err := w.Store.DB.Query("SELECT id,name,endpoint FROM nodes")
	if err != nil {
		return nil, err
	}
	type node struct {
		id             int64
		name, endpoint string
	}
	var nodes []node
	for rows.Next() {
		var n node
		if rows.Scan(&n.id, &n.name, &n.endpoint) == nil {
			nodes = append(nodes, n)
		}
	}
	rows.Close()
	set := func(query string, args ...any) map[string]bool {
		out := map[string]bool{}
		r, err := w.Store.DB.Query(query, args...)
		if err != nil {
			return out
		}
		defer r.Close()
		for r.Next() {
			var v string
			if r.Scan(&v) == nil {
				out[strings.ToLower(v)] = true
			}
		}
		return out
	}
	list := func(v any) map[string]bool {
		out := map[string]bool{}
		items, _ := v.([]any)
		for _, item := range items {
			out[strings.ToLower(fmt.Sprint(item))] = true
		}
		return out
	}
	items := []map[string]any{}
	add := func(node, kind, name, problem string) {
		if len(items) < 500 {
			items = append(items, map[string]any{"node": node, "kind": kind, "name": name, "problem": problem})
		}
	}
	compare := func(node, kind string, db, server map[string]bool) {
		for _, name := range sortedKeys(db) {
			if !server[name] {
				add(node, kind, name, "in the panel, missing on the server")
			}
		}
		for _, name := range sortedKeys(server) {
			if !db[name] {
				add(node, kind, name, "on the server, unknown to the panel")
			}
		}
	}
	var failed []string
	for _, n := range nodes {
		facts, err := w.Agent.Call(n.endpoint, "drift.facts", map[string]any{})
		if err != nil {
			failed = append(failed, n.name+": "+err.Error())
			continue
		}
		accounts := set("SELECT username FROM accounts WHERE node_id=? AND status IN ('active','suspended')", n.id) // not one still being made
		compare(n.name, "account", accounts, list(facts["accounts"]))
		users := list(facts["systemUsers"])
		for _, name := range sortedKeys(accounts) {
			if !users[name] {
				add(n.name, "account", name, "no system user")
			}
		}
		if _, ok := facts["sites"]; ok { // absent: the node's stack keeps no Apache vhost files
			compare(n.name, "site", set("SELECT s.domain FROM sites s JOIN accounts a ON a.id=s.account_id WHERE a.node_id=? AND s.status='active' AND a.status='active'", n.id), list(facts["sites"]))
		}
		compare(n.name, "dns zone", set("SELECT domain FROM dns_zones WHERE node_id=? AND status='active'", n.id), list(facts["zones"]))
		compare(n.name, "mail domain", set("SELECT m.domain FROM mail_domains m JOIN accounts a ON a.id=m.account_id WHERE a.node_id=? AND m.status='active' AND a.status='active'", n.id), list(facts["mailDomains"]))
	}
	return map[string]any{"checked": time.Now().UTC().Format(time.RFC3339), "count": len(items), "items": items, "unreachable": failed}, nil
}

// sortedKeys returns the keys of m in order.
func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
