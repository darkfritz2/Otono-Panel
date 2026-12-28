package worker

import (
	"os"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestPruneHistoryLive: finished jobs with their log lines, notifications and finished transfers
// older than the tweak go; newer ones, and anything still waiting or running, stay. It needs an
// empty scratch database (name starts with zz).
func TestPruneHistoryLive(t *testing.T) {
	dsn := os.Getenv("OTONO_TEST_DSN")
	if dsn == "" {
		t.Skip("OTONO_TEST_DSN not set")
	}
	if !strings.Contains(dsn, "/zz") {
		t.Fatal("OTONO_TEST_DSN must name a database that starts with zz")
	}
	st, err := store.Open(config.Config{DSN: dsn, AdminPassword: os.Getenv("OTONO_ADMIN_PASSWORD")})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	exec := func(query string, args ...any) int64 {
		t.Helper()
		res, err := st.DB.Exec(query, args...)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	left := func(what string) string {
		t.Helper()
		var names string
		if err := st.DB.QueryRow("SELECT COALESCE(GROUP_CONCAT(n ORDER BY n),'') FROM (" + what + ") t").Scan(&names); err != nil {
			t.Fatal(err)
		}
		return names
	}
	const old, recent = "UTC_TIMESTAMP(3) - INTERVAL 200 DAY", "UTC_TIMESTAMP(3) - INTERVAL 20 DAY"
	for _, table := range []string{"job_log", "jobs", "notifications", "migrations"} {
		exec("DELETE FROM " + table)
	}
	for name, row := range map[string]string{
		"old-done": "'completed'," + old, "old-failed": "'failed'," + old, "new-done": "'completed'," + recent,
		"account.convert": "'failed'," + old, "old-queued": "'queued',NULL", "old-requeued": "'running'," + old, // a time left over from an earlier try
	} {
		job := exec("INSERT INTO jobs(type,status,finished_at,created_at) VALUES (?,"+row+","+old+")", name)
		exec("INSERT INTO job_log(job_id,line) VALUES (?,?)", job, name)
	}
	exec("INSERT INTO notifications(title,created_at) VALUES ('old'," + old + "),('new'," + recent + ")")
	exec("INSERT INTO migrations(domain,status,finished_at) VALUES ('old.test','completed'," + old + "),('new.test','completed'," + recent + "),('tight.test','tight'," + old + ")")
	check := func(step, jobs, notes, moves string) {
		t.Helper()
		if got := left("SELECT type n FROM jobs"); got != jobs {
			t.Errorf("%s: jobs %q, want %q", step, got, jobs)
		}
		if got := left("SELECT line n FROM job_log"); got != jobs {
			t.Errorf("%s: log lines of %q, want %q", step, got, jobs)
		}
		if got := left("SELECT title n FROM notifications"); got != notes {
			t.Errorf("%s: notifications %q, want %q", step, got, notes)
		}
		if got := left("SELECT domain n FROM migrations"); got != moves {
			t.Errorf("%s: transfers %q, want %q", step, got, moves)
		}
	}
	w := &Worker{Store: st}
	if _, err := st.SetTweak("system.history_days", 0); err != nil {
		t.Fatal(err)
	}
	w.pruneHistory()
	check("0 keeps all", "account.convert,new-done,old-done,old-failed,old-queued,old-requeued", "new,old", "new.test,old.test,tight.test")
	if _, err := st.SetTweak("system.history_days", 180); err != nil {
		t.Fatal(err)
	}
	w.pruneHistory()
	check("180 days", "account.convert,new-done,old-queued,old-requeued", "new", "new.test,tight.test")
	// The index on the end time fits the delete (it is among the plan's keys). Whether the planner
	// takes it is not seen here: on a table this small it reads the rows.
	var plan string
	rows, err := st.DB.Query("EXPLAIN DELETE FROM jobs WHERE finished_at < UTC_TIMESTAMP() - INTERVAL 180 DAY AND status NOT IN ('queued','running') LIMIT 5000")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	for rows.Next() {
		cells := make([]any, len(cols))
		for i := range cells {
			cells[i] = new([]byte)
		}
		if err := rows.Scan(cells...); err != nil {
			t.Fatal(err)
		}
		for _, c := range cells {
			plan += string(*c.(*[]byte)) + " "
		}
	}
	if !strings.Contains(plan, "idx_jobs_finished") {
		t.Errorf("the index on the end time does not fit the delete of old jobs: %s", plan)
	}
}
