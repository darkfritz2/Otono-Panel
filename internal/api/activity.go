package api

// Activity: the jobs the signed-in user may follow, with their progress lines (job_log,
// written by the worker and the agent). Administrators see every job; an account owner or
// sub-user sees the jobs of their account only, without the error column (it can hold
// secrets: the Jobs page keeps it for administrators).

import (
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"otonopanel/v3/internal/worker"
)

type activityJob struct {
	ID         int64      `json:"id"`
	Type       string     `json:"type"`
	Status     string     `json:"status"`
	Progress   *int       `json:"progress,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
	StartedAt  *time.Time `json:"startedAt,omitempty"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
	Last       string     `json:"last"`
	Waiting    string     `json:"waiting,omitempty"`
	Error      string     `json:"error,omitempty"`
	Lines      []string   `json:"lines,omitempty"`
}

// activityScope returns the account the user may follow jobs of (0: every job, admins).
func (s *Server) activityScope(w http.ResponseWriter, r *http.Request) (int64, bool) {
	u := currentUser(r)
	if u == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Sign in required")
		return 0, false
	}
	if u.Role == "admin" {
		return 0, true
	}
	if u.Role != "account" {
		// shortcut: resellers do not follow their customers' jobs here; add a reseller scope when asked.
		writeError(w, http.StatusForbidden, "forbidden", "This operation is not available to your role")
		return 0, false
	}
	accountID, _, _, err := s.currentAccount(r)
	if err != nil || accountID <= 0 {
		writeError(w, 404, "no_account", "No account")
		return 0, false
	}
	return accountID, true
}

// activitySelect lists a job's columns, its last progress line and its account (0: none).
func activitySelect(account string) string {
	return fmt.Sprintf(`SELECT j.id,j.type,j.status,j.progress,j.created_at,j.started_at,j.finished_at,COALESCE(j.error,''),
	COALESCE((SELECT l.line FROM job_log l WHERE l.job_id=j.id ORDER BY l.id DESC LIMIT 1),''),
	COALESCE(%s,0) FROM jobs j`, account)
}

func scanActivity(rows *sql.Rows, admin bool) (activityJob, int64, error) {
	var j activityJob
	var progress sql.NullInt64
	var started, finished sql.NullTime
	var account int64
	err := rows.Scan(&j.ID, &j.Type, &j.Status, &progress, &j.CreatedAt, &started, &finished, &j.Error, &j.Last, &account)
	if progress.Valid {
		p := int(progress.Int64)
		j.Progress = &p
	}
	if started.Valid {
		j.StartedAt = &started.Time
	}
	if finished.Valid {
		j.FinishedAt = &finished.Time
	}
	if !admin {
		j.Error = ""
	}
	return j, account, err
}

// GET /api/activity: jobs queued or running, and those that ended in the last two minutes.
func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.activityScope(w, r)
	if !ok {
		return
	}
	account := worker.JobAccountSQL("j.payload")
	query := activitySelect(account) + ` WHERE (j.status IN ('queued','running') OR j.finished_at > UTC_TIMESTAMP(3) - INTERVAL 2 MINUTE)`
	args := []any{}
	if scope != 0 {
		query += ` AND ` + account + ` = ?`
		args = append(args, scope)
	}
	rows, err := s.Store.DB.Query(query+` ORDER BY j.id DESC LIMIT 30`, args...)
	if err != nil {
		writeError(w, 500, "internal_error", "The job list could not be read")
		return
	}
	items := []activityJob{}
	accounts := map[int64]int64{}
	for rows.Next() {
		j, acc, err := scanActivity(rows, scope == 0)
		if err == nil && jobVisible(r, j.Type) {
			items = append(items, j)
			accounts[j.ID] = acc
		}
	}
	rows.Close()
	// Why a queued job waits: the worker runs one job per account at a time.
	for i := range items {
		if items[i].Status != "queued" {
			continue
		}
		items[i].Waiting = "waiting in the queue"
		if accounts[items[i].ID] == 0 {
			continue
		}
		var other int64
		var typ string
		if s.Store.DB.QueryRow(`SELECT j.id,j.type FROM jobs j WHERE j.status='running' AND j.type<>'account.move' AND `+account+` = ? LIMIT 1`, accounts[items[i].ID]).Scan(&other, &typ) == nil {
			if !jobVisible(r, typ) {
				items[i].Waiting = "waiting for another job of the same account"
				continue
			}
			items[i].Waiting = "waiting for job " + strconv.FormatInt(other, 10) + " (" + typ + ") of the same account"
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// GET /api/activity/{id}: one job with all its progress lines.
func (s *Server) activityJob(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.activityScope(w, r)
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "bad_request", "invalid job id")
		return
	}
	rows, err := s.Store.DB.Query(activitySelect(worker.JobAccountSQL("j.payload"))+` WHERE j.id=?`, id)
	if err != nil {
		writeError(w, 500, "internal_error", "The job list could not be read")
		return
	}
	var j activityJob
	var account int64
	found := false
	if rows.Next() {
		j, account, err = scanActivity(rows, scope == 0)
		found = err == nil
	}
	rows.Close()
	// Another account's job, or one of no account for a non-administrator: not found.
	if !found || (scope != 0 && account != scope) || !jobVisible(r, j.Type) {
		writeError(w, 404, "not_found", "Not found")
		return
	}
	lines, err := s.Store.DB.Query(`SELECT line FROM job_log WHERE job_id=? ORDER BY id LIMIT 500`, id)
	if err != nil {
		writeError(w, 500, "internal_error", "The job list could not be read")
		return
	}
	defer lines.Close()
	j.Lines = []string{}
	for lines.Next() {
		var line string
		if lines.Scan(&line) == nil {
			j.Lines = append(j.Lines, line)
		}
	}
	writeJSON(w, 200, j)
}
