// Which job runs next.

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/security"
)

// longJobTypesSQL are the job types that take a long-job slot (processOne).
const longJobTypesSQL = `'wordpress.install','wordpress.extension','wordpress.update','wordpress.staging','wordpress.push','wordpress.lscache','lscache.purge','catalog.install','container.deploy','container.install','panel.setup','server.hosting','node.webmail','software.module','mail.scanners','web.stack','migration.transfer','migration.restore','account.convert','mail.import','backup.create','backup.fetch','backup.restore','backup.upload','mail.home.move','panel.backup.upload','account.transfer','account.transfer.undo','account.transfer.clean','database.move'`

// importBlocksSQL are the jobs of an account that wait for its running mailbox import. The import
// can take an hour, and the customer picks the server it reads from, so the account's other jobs
// (its suspension too) do not.
const importBlocksSQL = `'mail.import','mail.mailbox.delete','mail.home.move','account.terminate','account.rename','account.move','account.convert','account.transfer','backup.restore','migration.restore'`

// JobAccountSQL is the account a job's payload concerns, from whichever id it carries, or
// NULL (server-wide jobs, which are never held back). col is a trusted column name.
func JobAccountSQL(col string) string {
	v := func(key string) string { return "JSON_VALUE(" + col + ",'$." + key + "')" }
	return `COALESCE(CAST(` + v("accountId") + ` AS UNSIGNED),
		(SELECT account_id FROM sites WHERE id=` + v("siteId") + `),
		(SELECT account_id FROM backups WHERE id=` + v("backupId") + `),
		(SELECT b.account_id FROM backup_uploads u JOIN backups b ON b.id=u.backup_id WHERE u.id=` + v("uploadId") + `),
		(SELECT account_id FROM dns_zones WHERE id=` + v("zoneId") + `),
		(SELECT account_id FROM mail_domains WHERE id=` + v("mailDomainId") + `),
		(SELECT d.account_id FROM mailboxes b JOIN mail_domains d ON d.id=b.domain_id WHERE b.id=` + v("mailboxId") + `),
		(SELECT d.account_id FROM mail_forwarders f JOIN mail_domains d ON d.id=f.domain_id WHERE f.id=` + v("forwarderId") + `),
		(SELECT account_id FROM mailing_lists WHERE id=` + v("listId") + `),
		(SELECT account_id FROM app_services WHERE id=` + v("appId") + `),
		(SELECT account_id FROM account_databases WHERE id=` + v("databaseId") + `),
		(SELECT account_id FROM git_deployments WHERE id=` + v("deploymentId") + `))`
}

// JobServerSQL is the id of the server a job's payload is about, or NULL: one that the payload names (0 is the
// panel's own), else the one its account is on now. col is a trusted column name.
func JobServerSQL(col string) string {
	v := func(key string) string { return "JSON_VALUE(" + col + ",'$." + key + "')" }
	account := `COALESCE(` + JobAccountSQL(col) + `,
		(SELECT account_id FROM certificates WHERE id=` + v("certificateId") + `),
		(SELECT account_id FROM ftp_accounts WHERE id=` + v("ftpId") + `),
		(SELECT account_id FROM sites WHERE id=` + v("siteIds[0]") + `))`
	return `COALESCE((SELECT MIN(id) FROM nodes WHERE id=` + v("nodeId") + ` OR ` + v("nodeId") + `='0' AND is_local=1),
		(SELECT node_id FROM accounts WHERE id=` + account + `),
		(SELECT node_id FROM migrations WHERE id=` + v("migrationId") + `))`
}

// noteServer keeps the server a starting job runs on, for the Jobs page. The job runs without it too.
func (w *Worker) noteServer(id int64) {
	var node sql.NullInt64
	err := w.Store.DB.QueryRow("SELECT "+JobServerSQL("q.payload")+" FROM jobs q WHERE id=?", id).Scan(&node)
	if err == nil && node.Valid {
		_, err = w.Store.DB.Exec("UPDATE jobs SET node_id=? WHERE id=?", node.Int64, id)
	}
	if err != nil {
		log.Printf("the server of job %d: %v", id, err)
	}
}

// nextJobQuery selects the oldest job that may start now.
func (w *Worker) nextJobQuery() (string, error) {
	// One account, one job at a time: a job waits while a background job of the same account
	// runs (a terminate must not delete a home a WordPress install is writing to). Jobs of
	// other accounts move on meanwhile. account.move runs for hours and is not counted.
	sameAccountRunning := `NOT EXISTS (SELECT 1 FROM jobs r WHERE r.status='running' AND r.type<>'account.move' AND (r.type<>'mail.import' OR q.type IN (` + importBlocksSQL + `)) AND ` +
		JobAccountSQL("r.payload") + ` = ` + JobAccountSQL("q.payload") + `)` +
		// Two imports at a time on the server: each can hold a long-job slot for an hour.
		` AND (q.type<>'mail.import' OR (SELECT COUNT(*) FROM jobs m WHERE m.type='mail.import' AND m.status='running')<2)` +
		// And two transfers: a list of a hundred accounts leaves slots for the customers' jobs.
		` AND (q.type<>'migration.transfer' OR (SELECT COUNT(*) FROM jobs m WHERE m.type='migration.transfer' AND m.status='running')<2)` +
		// And two backups or uploads: a nightly run of every account is heavy on the disk and
		// must leave slots for the customers' jobs.
		` AND (q.type NOT IN ('backup.create','backup.upload') OR (SELECT COUNT(*) FROM jobs m WHERE m.type IN ('backup.create','backup.upload') AND m.status='running')<2)` +
		// One archive on a server's disk at a time: two that start together would each find the room that only
		// one of them has. A direct copy ("remote") unpacks no home.
		` AND (q.type<>'migration.restore' OR JSON_CONTAINS_PATH(q.payload,'one','$.remote') OR NOT EXISTS (SELECT 1 FROM jobs m WHERE m.type='migration.restore' AND m.status='running' AND NOT JSON_CONTAINS_PATH(m.payload,'one','$.remote')
			AND (SELECT node_id FROM accounts WHERE id=JSON_VALUE(m.payload,'$.accountId')) <=> (SELECT node_id FROM accounts WHERE id=JSON_VALUE(q.payload,'$.accountId'))))` +
		// One archive from a destination at a time, and only when the one before it is restored: a whole
		// server's archives do not fit on the disk beside the accounts.
		` AND (q.type<>'backup.fetch' OR NOT EXISTS (SELECT 1 FROM jobs m WHERE (m.type='backup.fetch' AND m.status='running') OR (m.type IN ('migration.restore','account.provision') AND m.status IN ('queued','running'))))` +
		// One account at a time onto a server, by a move or from the backup of a lost server: each brings an
		// archive, and together they could fill the disk beside the accounts that live there.
		` AND (q.type<>'account.transfer' OR NOT EXISTS (SELECT 1 FROM jobs m JOIN account_transfers mt ON mt.id=JSON_VALUE(m.payload,'$.transferId')
			JOIN account_transfers qt ON qt.id=JSON_VALUE(q.payload,'$.transferId') AND qt.to_node=mt.to_node WHERE m.type='account.transfer' AND m.status='running'))` +
		// The agent moves one database at a time; a second job would only hold a slot.
		` AND (q.type<>'database.move' OR NOT EXISTS (SELECT 1 FROM jobs m WHERE m.type='database.move' AND m.status='running'))` +
		// Retention counts the finished backups: it waits for the ones queued before it.
		// A backup or an archive held by these limits keeps its place: the account's later jobs (a restore, a
		// terminate) do not overtake it.
		` AND NOT EXISTS (SELECT 1 FROM jobs o WHERE o.status='queued' AND o.id<q.id AND o.type IN ('backup.create','backup.upload','migration.restore') AND ` +
		JobAccountSQL("o.payload") + ` = ` + JobAccountSQL("q.payload") + `)` +
		` AND (q.type<>'backup.retention' OR NOT EXISTS (SELECT 1 FROM jobs b WHERE b.type='backup.create' AND b.status IN ('queued','running') AND b.id<q.id))`
	// A panel update restarts the panel, so it waits for the running long jobs; the short jobs
	// behind it keep moving, but no new long one starts, or the update would never get its turn.
	slotsBusy := len(longJobSlots) == cap(longJobSlots)
	if len(longJobSlots) > 0 {
		sameAccountRunning += ` AND q.type NOT IN ('panel.update','mariadb.upgrade')`
		var update int
		if err := w.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type IN ('panel.update','mariadb.upgrade') AND status='queued'").Scan(&update); err != nil {
			return "", err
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
	return query, nil
}

// processOne takes the next job, marks it running, and runs its handler (jobHandlers).
// A returned error means the queue itself failed (database trouble), not the job.
func (w *Worker) processOne() error {
	if updateHandedOff.Load() {
		return nil
	}
	query, err := w.nextJobQuery()
	if err != nil {
		return err
	}
	j := &job{}
	err = w.Store.DB.QueryRow(query).Scan(&j.id, &j.kind, &j.raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	// Claim the job. The status check makes a second claim of the same row change nothing.
	res, err := w.Store.DB.Exec(`UPDATE jobs SET status='running', started_at=UTC_TIMESTAMP(3), attempts=attempts+1 WHERE id=? AND status='queued'`, j.id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	w.noteServer(j.id)
	// The job's progress log (job_log): its own steps, and the agent's while a call runs.
	j.log = w.jobLogger(j.id)
	j.log.step("started")
	// From here the agent calls of this job carry its id, and their progress lines land in
	// its log (agent jobs.go).
	w = &Worker{Store: w.Store, RestoreNew: w.RestoreNew, FeaturesChanged: w.FeaturesChanged, RestoreSettings: w.RestoreSettings, RestoreZone: w.RestoreZone, Agent: agent.Client{Job: j.id, Progress: j.log.agentLines, Active: func(_ string, idle time.Duration) { jobActive(j.id, idle) }}}
	j.worker = w
	jobActive(j.id, 0)
	// A panic in a handler fails this job instead of stopping otonod.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("worker: job %d (%s) panic: %v", j.id, j.kind, r)
			j.fail(fmt.Sprintf("internal error: %v", r))
		}
	}()
	// A payload that does not parse is not an error here: the handler runs with zero values.
	if j.raw, err = security.OpenJobPayload(j.raw); err != nil {
		j.fail("the job's password does not open: " + err.Error())
		return nil
	}
	_ = json.Unmarshal(j.raw, &j.payload)
	handler := jobHandlers[j.kind]
	if handler == nil {
		j.fail("no worker handler for " + j.kind)
		return nil
	}
	handler(w, j)
	return nil
}
