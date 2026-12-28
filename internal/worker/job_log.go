// A job's progress log, shown on the Jobs page.

package worker

import (
	"database/sql"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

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
	w.pruneHistory()
}

// pruneHistory deletes what only grows: finished jobs, notifications and finished transfers older
// than the tweak system.history_days, and audit entries older than system.audit_log_days (0 keeps
// them). A job's error text, which can hold a secret, goes with its row.
func (w *Worker) pruneHistory() {
	// Checked reads: after a failed one the default would delete what the administrator chose to keep.
	days, err := w.Store.TweakIntChecked("system.history_days")
	auditDays, auditErr := w.Store.TweakIntChecked("system.audit_log_days")
	if err != nil || auditErr != nil {
		return
	}
	if days > 0 {
		for _, query := range []string{
			// The lines first: the delete above finds them through their job, so they would stay for good.
			`DELETE l FROM job_log l JOIN jobs j ON j.id=l.job_id WHERE j.finished_at < UTC_TIMESTAMP() - INTERVAL ? DAY AND j.status NOT IN ('queued','running') AND NOT (j.type='account.convert' AND j.status='failed')`,
			// A failed conversion stays: it is what keeps the new account from being terminated with
			// the moved data in it (jobAccountState).
			// In pieces: the first run after an update may find years of them, and the queue writes to this table.
			`DELETE FROM jobs WHERE finished_at < UTC_TIMESTAMP() - INTERVAL ? DAY AND status NOT IN ('queued','running') AND NOT (type='account.convert' AND status='failed') LIMIT 5000`,
			`DELETE FROM notifications WHERE created_at < UTC_TIMESTAMP() - INTERVAL ? DAY`,
			`DELETE FROM migrations WHERE finished_at < UTC_TIMESTAMP() - INTERVAL ? DAY AND status IN ('completed','failed')`,
		} {
			if _, err := w.Store.DB.Exec(query, days); err != nil {
				log.Printf("old history stays: %v", err)
			}
		}
	}
	if _, err := w.Store.PruneAudit(auditDays); err != nil {
		log.Printf("old audit entries stay: %v", err)
	}
}
