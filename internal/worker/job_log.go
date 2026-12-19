// A job's progress log, shown on the Jobs page.

package worker

import (
	"database/sql"
	"fmt"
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
}
