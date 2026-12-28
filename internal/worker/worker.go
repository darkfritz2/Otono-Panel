// Package worker runs the job queue. The API inserts rows into the jobs table; the
// worker takes them in order, asks the node agent to do the work, and records the result.
// Short jobs about one account run one at a time on each server, beside those of the other servers
// (lanes, queue.go); a few long customer jobs run beside the queue in background slots.
package worker

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/store"
)

// Worker holds what a job needs: the database and the agent client.
type Worker struct {
	Store *store.Store
	Agent agent.Client
	// RestoreNew makes an account from a downloaded archive, as the administrator who asked for it
	// (api RestoreTransferred, set in cmd/otonod). archiveNode 0 is the panel's own server, nodeID 0 the least used.
	RestoreNew func(adminID int64, archive string, archiveNode, packageID, nodeID int64, remote map[string]any) (migrationID int64, err error)
	// FeaturesChanged runs after a job changed what an account may use (api RedisSweepSoon).
	FeaturesChanged func()
	// RestoreSettings and RestoreZone put a backup's settings and a DNS zone on an account, through the
	// API's own handlers (api restore_settings.go).
	RestoreSettings func(accountID int64, settings map[string]any) []string
	RestoreZone     func(accountID int64, domain string) error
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
const webConfigLevel = "9" // 3: OpenLiteSpeed proxy secret; 4: web stack (Listen lines in 00-otono-stack.conf); 5: NGINX redirects and WordPress in a subfolder; 6: www. names; 7: ModSecurity on OpenLiteSpeed, apps through Apache behind NGINX; 8: FollowSymLinks in .htaccess; 9: ModSecurity on the front page of an app, idle lsphp workers

// background runs fn off the job loop. nextJobQuery only picks a long job when a slot is
// free (and only this loop takes slots), so the inline fallback is a safety net. A panic
// in fn fails the job through finish.
func (w *Worker) background(finish func(status, message string), fn func()) {
	select {
	case longJobSlots <- struct{}{}:
		w.Agent.Patient = true // nothing waits behind it: it may run as long as it moves data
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

// updateSettled asks the local agent whether no panel update is being prepared or applied; an agent
// that does not answer counts as not settled.
func (w *Worker) updateSettled() bool {
	var endpoint string
	if w.Store.ControlEndpoint(&endpoint) != nil {
		return true
	}
	result, err := w.Agent.Call(endpoint, "panel.update.status", map[string]any{})
	if err != nil {
		return false
	}
	status, _ := result["status"].(map[string]any)
	state, _ := status["state"].(string)
	return state != "applying" && result["preparing"] != true && result["mariadbUpgrading"] != true
}

// requeueInterrupted puts jobs that a restart cut off back in the queue, up to 3 starts in all, when
// running them twice is safe: store.RetryableJobs, and an import until it begins to write
// (job.writes). An upgrade of MariaDB on another server goes on without the panel: its job follows it
// again (remoteMariadbUpgrade).
func (w *Worker) requeueInterrupted() {
	safe := []string{"'database.rename'", "'database.move'", "'database.move.clean'"} // the agent finishes or repeats them safely
	for jobType := range store.RetryableJobs {
		safe = append(safe, "'"+jobType+"'") // constants from store, not input
	}
	res, err := w.Store.DB.Exec(`UPDATE jobs SET status='queued', started_at=NULL, error=NULL WHERE status='running' AND attempts < 3
		AND (type IN (` + strings.Join(safe, ",") + `) OR type IN ('migration.transfer','migration.restore') AND JSON_VALUE(payload,'$.writes') IS NULL
		OR type='mariadb.upgrade' AND JSON_VALUE(payload,'$.nodeId') IN (SELECT id FROM nodes WHERE is_local=0))`)
	if err != nil {
		log.Printf("job worker: interrupted jobs: %v", err)
		return
	}
	if n, _ := res.RowsAffected(); n > 0 {
		log.Printf("job worker: %d interrupted jobs queued again", n)
	}
}

// Start cleans up after a restart, queues the one-time catch-up jobs, and starts the
// job loop. The loop looks for jobs every 2 seconds and when a server is done with its short job, and polls
// account moves every 15 seconds. A slow job delays the jobs of its server behind it, or every
// job when it is one that runs alone (startNext).
func (w *Worker) Start(ctx context.Context) {
	w.requeueInterrupted()
	// No other job survives a restart: report it instead of leaving it running, where it would
	// block its own "queued or running" guard for good. account.move is the exception:
	// pollMoves picks it up again.
	if res, err := w.Store.DB.Exec(`UPDATE jobs SET status='failed', finished_at=UTC_TIMESTAMP(3), error='interrupted by a panel restart; start it again', payload=JSON_REMOVE(payload,'$.adminPassword') WHERE status='running' AND type <> 'account.move'`); err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			notify.Admin(w.Store.DB, "job_failed", fmt.Sprintf("%d jobs interrupted by a panel restart", n), fmt.Sprintf("%d running jobs were marked failed after a panel restart. See the Jobs page.", n))
		}
	}
	w.releaseHomeBackups()
	w.releaseTransfers()
	w.releaseIPMoves()
	_, _ = w.Store.DB.Exec(`UPDATE account_databases SET status='active' WHERE status='renaming' AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.type='database.rename' AND j.status='queued' AND JSON_VALUE(j.payload,'$.databaseId')=account_databases.id)`)
	// The restore of an archive that had begun to write is not repeated by itself: a second one skips
	// the databases that the first one made, as they could be another account's.
	_, _ = w.Store.DB.Exec(`UPDATE migrations SET status='failed',message=IF(EXISTS(SELECT 1 FROM jobs j WHERE JSON_VALUE(j.payload,'$.writes')=1 AND JSON_VALUE(j.payload,'$.migrationId')=migrations.id),'interrupted by a panel restart while the account was written: check its files and databases. A second restore leaves out databases that are here already','interrupted by a panel restart; start it again'),finished_at=UTC_TIMESTAMP(3) WHERE status IN ('queued','running') AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.status='queued' AND JSON_VALUE(j.payload,'$.migrationId')=migrations.id)`)
	// Rows from older builds still hold passwords and keys (finish removes them now).
	_, _ = w.Store.DB.Exec(`UPDATE jobs SET payload=JSON_REMOVE(payload,'$.password','$.passwordHash','$.privateKey','$.key','$.token','$.adminPassword') WHERE status IN ('completed','failed') AND JSON_VALID(payload) AND (JSON_EXISTS(payload,'$.password') OR JSON_EXISTS(payload,'$.passwordHash') OR JSON_EXISTS(payload,'$.privateKey') OR JSON_EXISTS(payload,'$.key') OR JSON_EXISTS(payload,'$.token') OR JSON_EXISTS(payload,'$.adminPassword'))`)
	_, _ = w.Store.DB.Exec(`UPDATE app_services SET status='failed', last_error='interrupted by a panel restart' WHERE status='queued' AND id IN (SELECT CAST(JSON_VALUE(payload,'$.appId') AS UNSIGNED) FROM jobs WHERE status='failed' AND type IN ('wordpress.install','wordpress.staging','catalog.install','container.deploy') AND error LIKE 'interrupted by a panel restart%')`)
	// Containers of a compose file whose jobs a restart kept from being queued.
	_, _ = w.Store.DB.Exec(`UPDATE app_services SET status='failed', last_error='interrupted by a panel restart' WHERE status='queued' AND runtime='container' AND id NOT IN (SELECT CAST(JSON_VALUE(payload,'$.appId') AS UNSIGNED) FROM jobs WHERE status IN ('queued','running') AND type='container.deploy' AND JSON_VALUE(payload,'$.appId') IS NOT NULL)`)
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
	level, _ := w.Store.Setting("web.configLevel", "").(string)
	if level != webConfigLevel {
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
		w.syncDatabaseServers() // before the first job: it must know on which server a database is
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		var lastMovePoll, lastHeldMail time.Time
		lastMoveLook := time.Now()
		running := newLanes()
		start := func() {
			for {
				more, err := w.startNext(running)
				if err != nil {
					log.Printf("job worker: %v", err)
				}
				if !more {
					return
				}
			}
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-running.freed:
				start()
			case <-ticker.C:
				start()
				if time.Since(lastMovePoll) >= 15*time.Second {
					lastMovePoll = time.Now()
					var moves int
					if err := w.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='account.move' AND status='running'").Scan(&moves); err != nil || moves > 0 {
						// A move that ends changes the paths that a job of the account reads. One slow server must
						// not hold the others up at every look, only when none could be had for a while.
						if len(running.servers()) == 0 || time.Since(lastMoveLook) > 2*time.Minute {
							running.jobs.Wait()
							lastMoveLook = time.Now()
							w.pollMoves()
						}
					} else {
						lastMoveLook = time.Now()
					}
					// Reads only; a slow server must not hold the jobs up.
					go w.sendMailOwnersSoon()
					running.turn.Lock() // these write to jobs as well
					w.reapStuck()
					w.queueDriftCheck()
					w.pruneJobLogs()
					w.pruneSiteLogs()
					running.turn.Unlock()
					if time.Since(lastHeldMail) >= time.Minute && w.copyReturned() {
						lastHeldMail = time.Time{} // forwardHeldMail closes it, now
					}
				}
				if time.Since(lastHeldMail) >= heldMailEvery {
					lastHeldMail = time.Now()
					go w.forwardHeldMail()
				}
			}
		}
	}()
}

// jobTimeout is how long a job may show no activity before reapStuck fails it: as long as one agent
// call may (most end after 10 minutes). account.move is left to pollMoves.
const jobTimeout = agent.LongOpIdle

// lastActive is when each job last showed activity: its start, and the data its copies moved. In
// memory: no job survives a restart as running.
var lastActive sync.Map // job id to time.Time

// jobActive notes that the job moved data idle ago.
func jobActive(id int64, idle time.Duration) { lastActive.Store(id, time.Now().Add(-idle)) }

// jobStuck reports whether a job that started more than jobTimeout ago is to be given up; old is one
// past agent.LongOpMax.
func jobStuck(id int64, old bool) bool {
	at, known := lastActive.Load(id)
	return old || !known || time.Since(at.(time.Time)) > jobTimeout
}

// reapStuck fails jobs that showed no activity for longer than jobTimeout, so they stop
// blocking their "queued or running" guards, and tells the administrator. It runs on the
// job loop, so it catches lost background jobs, not a handler that hangs the loop itself.
// shortcut: a reaped job that still ends later overwrites this result with its own (finish
// has no status check); add a run token to the row if that ever matters.
func (w *Worker) reapStuck() {
	rows, err := w.Store.DB.Query(`SELECT id,type,started_at < UTC_TIMESTAMP(3) - INTERVAL ? SECOND FROM jobs WHERE status='running' AND type <> 'account.move' AND started_at < UTC_TIMESTAMP(3) - INTERVAL ? SECOND`,
		int64(agent.LongOpMax.Seconds()), int64(jobTimeout.Seconds()))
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
		var old bool
		if rows.Scan(&j.id, &j.typ, &old) == nil && jobStuck(j.id, old) {
			jobs = append(jobs, j)
		}
	}
	rows.Close()
	for _, j := range jobs {
		res, err := w.Store.DB.Exec(`UPDATE jobs SET status='failed', finished_at=UTC_TIMESTAMP(3), error='timed out: no activity for 6 hours; start it again', payload=JSON_REMOVE(payload,'$.password','$.passwordHash','$.privateKey','$.key','$.token','$.adminPassword') WHERE id=? AND status='running'`, j.id)
		if err != nil {
			continue
		}
		lastActive.Delete(j.id)
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		_, _ = w.Store.DB.Exec(`UPDATE app_services SET status='failed', last_error='timed out' WHERE status='queued' AND id=(SELECT CAST(JSON_VALUE(payload,'$.appId') AS UNSIGNED) FROM jobs WHERE id=? AND type IN ('wordpress.install','wordpress.staging','catalog.install','container.deploy'))`, j.id)
		notify.Admin(w.Store.DB, "job_failed", fmt.Sprintf("job %d (%s) timed out", j.id, j.typ), fmt.Sprintf("Job %d (%s) showed no activity for 6 hours and was marked failed. See the Jobs page.", j.id, j.typ))
	}
	w.releaseHomeBackups()
	w.releaseTransfers()
	w.releaseIPMoves()
}
