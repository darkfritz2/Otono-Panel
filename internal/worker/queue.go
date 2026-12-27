// Which job runs next.

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/security"
)

// longJobTypesSQL are the job types that take a long-job slot (background).
const longJobTypesSQL = `'wordpress.install','wordpress.extension','wordpress.update','wordpress.staging','wordpress.push','wordpress.lscache','lscache.purge','catalog.install','container.deploy','container.install','panel.setup','server.hosting','node.webmail','node.php','software.module','mail.scanners','web.stack','migration.transfer','migration.restore','account.convert','mail.import','backup.create','backup.fetch','backup.restore','backup.upload','mail.home.move','panel.backup.upload','account.transfer','account.transfer.undo','account.transfer.clean','database.move'`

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

// laneJobTypesSQL are the short jobs that run beside those of other servers: each is about one account and
// calls only that account's server. Every other type runs alone. A type that starts background
// (longJobTypesSQL) must not be added.
const laneJobTypesSQL = `'account.provision','mail.domain','mail.auth','mail.mailbox','mail.forwarder','dns.apply','site.apply','ssl.issue','ssl.install'`

// laneSQL is the server whose lane a job runs in, or 0 for one that runs alone: another type, no server, or a
// zone or site that is on another server than its account. q is the job's table name.
func laneSQL(q string) string {
	server, on := JobServerSQL(q+".payload"), func(table, key string) string {
		return "(SELECT node_id FROM " + table + " WHERE id=JSON_VALUE(" + q + ".payload,'$." + key + "'))"
	}
	return `IF(` + q + `.type IN (` + laneJobTypesSQL + `),COALESCE((SELECT IF(COALESCE(` + on("dns_zones", "zoneId") + `,l.id)=l.id AND COALESCE(` + on("sites", "siteId") + `,l.id)=l.id,l.id,0)
		FROM nodes l WHERE l.id=` + server + `),0),0)`
}

// lanes are the short jobs that run now: at most one on each server.
type lanes struct {
	// turn is held by a lane's job except while it waits for a server (agent.Client.Waiting). What the
	// jobs do in the panel and its database so stays one at a time: two INSERT ... SELECT on jobs at once can
	// deadlock, and the one that MariaDB ends would be lost.
	turn  sync.Mutex
	mu    sync.Mutex
	busy  map[int64]bool
	jobs  sync.WaitGroup
	freed chan struct{} // a lane is free again: look at the queue at once
}

func newLanes() *lanes { return &lanes{busy: map[int64]bool{}, freed: make(chan struct{}, 1)} }

func (l *lanes) servers() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	ids := []string{}
	for id := range l.busy {
		ids = append(ids, fmt.Sprint(id))
	}
	return ids
}

// startNext starts the next job and reports whether another may start right away. A job of a server's lane runs
// beside those of the other servers. Any other job waits until every lane is free, no job behind it
// starts meanwhile, and it runs here, alone.
func (w *Worker) startNext(l *lanes) (more bool, err error) {
	l.turn.Lock()
	handedOver := false
	defer func() {
		if !handedOver {
			l.turn.Unlock()
		}
	}()
	busy := l.servers()
	if len(busy) > 0 { // every server has its job: spare the database a look through the whole queue
		var servers int
		if err := w.Store.DB.QueryRow("SELECT COUNT(*) FROM nodes WHERE role<>'dns'").Scan(&servers); err != nil || len(busy) >= servers {
			return false, err
		}
	}
	j, err := w.nextJob(busy...)
	if err != nil || j == nil {
		return false, err
	}
	var server int64
	if err := w.Store.DB.QueryRow("SELECT "+laneSQL("q")+" FROM jobs q WHERE id=?", j.id).Scan(&server); err != nil {
		return false, err
	}
	if server == 0 {
		if len(busy) > 0 {
			return false, nil
		}
		return false, w.run(j, nil)
	}
	l.mu.Lock()
	l.busy[server] = true
	l.mu.Unlock()
	l.jobs.Add(1)
	handedOver = true // the job has the turn at once: it is marked running before the next one is chosen
	go func() {
		defer l.jobs.Done()
		err := w.run(j, l)
		l.turn.Unlock()
		if err != nil {
			log.Printf("job worker: %v", err)
			time.Sleep(2 * time.Second) // the database: the lane stays taken, or the same job starts again at once
		}
		l.mu.Lock()
		delete(l.busy, server)
		l.mu.Unlock()
		select {
		case l.freed <- struct{}{}:
		default:
		}
	}()
	return true, nil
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

// nextJobQuery selects the oldest job that may start now, without those that wait for a busy lane.
func (w *Worker) nextJobQuery(busy ...string) (string, error) {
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
	if len(busy) > 0 {
		// First, in an IF: the checks above compare a job with every older one, seconds for thousands of jobs that wait.
		sameAccountRunning = `IF(` + laneSQL("q") + ` IN (` + strings.Join(busy, ",") + `),0,` + sameAccountRunning + `)`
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

// nextJob returns the job to start next, or nil. busy are the servers whose lanes are taken.
func (w *Worker) nextJob(busy ...string) (*job, error) {
	if updateHandedOff.Load() {
		return nil, nil
	}
	query, err := w.nextJobQuery(busy...)
	if err != nil {
		return nil, err
	}
	j := &job{}
	if err := w.Store.DB.QueryRow(query).Scan(&j.id, &j.kind, &j.raw); errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return j, nil
}

// run marks a job running, and runs its handler (jobHandlers). l is set for a job of a server's lane.
// A returned error means the queue itself failed (database trouble), not the job.
func (w *Worker) run(j *job, l *lanes) error {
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
	if l != nil {
		w.Agent.Waiting = func() func() { l.turn.Unlock(); return l.turn.Lock }
	}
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
