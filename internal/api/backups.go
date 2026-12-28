package api

// Backup schedule and retention settings, and the buttons that run them now (admin).

import (
	"database/sql"
	"net/http"
	"time"

	"otonopanel/v3/internal/backupssched"
	"otonopanel/v3/internal/security"
)

// getBackupSettings returns the schedule, retention and the last run.
func (s *Server) getBackupSettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var enabled, encrypt, compressed int
	var dailyOn, weeklyOn, monthlyOn, suspended, logs, system bool
	var dailyDays, dailyKeep, weeklyDay, weeklyKeep, monthlyDays, monthlyKeep, runHour int
	var mode, lastResult, databaseMode, engine string
	var lastRun sql.NullTime
	if err := s.Store.DB.QueryRow(`SELECT enabled,mode,last_run,last_result,encrypt,compressed,database_mode,engine,
		daily_enabled,daily_days,daily_keep,weekly_enabled,weekly_day,weekly_keep,monthly_enabled,monthly_days,monthly_keep,run_hour,
		include_suspended,include_logs,system_files FROM backup_settings WHERE id=1`).Scan(&enabled, &mode, &lastRun, &lastResult, &encrypt, &compressed, &databaseMode, &engine,
		&dailyOn, &dailyDays, &dailyKeep, &weeklyOn, &weeklyDay, &weeklyKeep, &monthlyOn, &monthlyDays, &monthlyKeep, &runHour, &suspended, &logs, &system); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	excluded := []map[string]any{}
	if rows, err := s.Store.DB.Query("SELECT id,username FROM accounts WHERE backup_enabled=0 AND status<>'terminated' ORDER BY username"); err == nil {
		for rows.Next() {
			var id int64
			var username string
			if rows.Scan(&id, &username) == nil {
				excluded = append(excluded, map[string]any{"id": id, "username": username})
			}
		}
		rows.Close()
	}
	writeJSON(w, 200, map[string]any{"enabled": enabled != 0, "mode": mode, "encrypt": encrypt != 0, "compressed": compressed != 0, "databaseMode": databaseMode, "engine": engine, "lastRun": lastRun.Time, "lastResult": lastResult,
		"dailyEnabled": dailyOn, "dailyDays": dailyDays, "dailyKeep": dailyKeep, "weeklyEnabled": weeklyOn, "weeklyDay": weeklyDay, "weeklyKeep": weeklyKeep,
		"monthlyEnabled": monthlyOn, "monthlyDays": monthlyDays, "monthlyKeep": monthlyKeep, "runHour": runHour,
		"includeSuspended": suspended, "includeLogs": logs, "systemFiles": system, "excludedAccounts": excluded, "timezone": time.Now().Format("MST -07:00")})
}

// saveBackupSettings validates and stores the schedule and retention.
func (s *Server) saveBackupSettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		Enabled, Encrypt, Compressed                bool
		DailyEnabled, WeeklyEnabled, MonthlyEnabled bool
		IncludeSuspended, IncludeLogs, SystemFiles  bool
		DailyDays, WeeklyDay, MonthlyDays, RunHour  int
		DailyKeep, WeeklyKeep, MonthlyKeep          int
		Mode, DatabaseMode, Engine                  string
	}
	if !decode(w, r, &body) {
		return
	}
	if msg := validBackupSchedule(body.Enabled, body.DailyEnabled, body.WeeklyEnabled, body.MonthlyEnabled, body.DailyDays, body.WeeklyDay, body.MonthlyDays, body.RunHour, body.DailyKeep, body.WeeklyKeep, body.MonthlyKeep); msg != "" {
		writeError(w, 400, "validation_failed", msg)
		return
	}
	if body.Mode != "incremental" && body.Mode != "full" {
		writeError(w, 400, "validation_failed", "Mode must be incremental or full")
		return
	}
	if body.DatabaseMode != "account" && body.DatabaseMode != "all" && body.DatabaseMode != "both" {
		writeError(w, 400, "validation_failed", "databaseMode must be account, all or both")
		return
	}
	if body.Engine == "" {
		body.Engine = "rsync"
	}
	if body.Engine != "rsync" && body.Engine != "restic" {
		writeError(w, 400, "validation_failed", "engine must be rsync or restic")
		return
	}
	if body.Engine == "restic" {
		// Every node backs up with it: each installs restic now, so a missing package fails
		// here instead of in the night's backups.
		// A server that is away must not block the others: it installs restic when it is back
		// (worker.ReplaySettings). One that was replaced is asked nothing.
		servers := map[string]string{}
		if err := s.eachPair("SELECT name,endpoint FROM nodes WHERE status<>'joining' AND role<>'dns' AND replaced_by IS NULL AND (is_local=1 OR status='online')", func(name, endpoint string) {
			servers[name] = endpoint
		}); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		for name, endpoint := range servers {
			if _, err := s.Agent.Call(endpoint, "backup.engine", map[string]any{"engine": "restic"}); err != nil {
				writeError(w, 502, "agent_error", "restic on "+name+": "+err.Error())
				return
			}
		}
	}
	res, err := s.Store.DB.Exec(`UPDATE backup_settings SET enabled=?,mode=?,encrypt=?,compressed=?,database_mode=?,engine=?,
		daily_enabled=?,daily_days=?,daily_keep=?,weekly_enabled=?,weekly_day=?,weekly_keep=?,monthly_enabled=?,monthly_days=?,monthly_keep=?,run_hour=?,
		include_suspended=?,include_logs=?,system_files=? WHERE id=1`, body.Enabled, body.Mode, body.Encrypt, body.Compressed, body.DatabaseMode, body.Engine,
		body.DailyEnabled, body.DailyDays, body.DailyKeep, body.WeeklyEnabled, body.WeeklyDay, body.WeeklyKeep, body.MonthlyEnabled, body.MonthlyDays, body.MonthlyKeep, body.RunHour,
		body.IncludeSuspended, body.IncludeLogs, body.SystemFiles)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n > 0 {
		// Another schedule gets its time before an account counts as missed (metricssched checkBackups).
		_, _ = s.Store.DB.Exec("DELETE FROM settings WHERE setting_key='backup.watch_since'")
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "backup.settings", "backup", "schedule", map[string]any{"enabled": body.Enabled, "mode": body.Mode, "engine": body.Engine,
		"daily": body.DailyEnabled, "weekly": body.WeeklyEnabled, "monthly": body.MonthlyEnabled, "keep": []int{body.DailyKeep, body.WeeklyKeep, body.MonthlyKeep},
		"suspended": body.IncludeSuspended, "logs": body.IncludeLogs, "systemFiles": body.SystemFiles})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// pinBackup: PUT /api/backups/{id}/pin {pinned}. Retention leaves a pinned backup and its copies at the
// destinations alone, and does not count it.
func (s *Server) pinBackup(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid backup")
		return
	}
	var body struct{ Pinned *bool }
	if !decode(w, r, &body) {
		return
	}
	if body.Pinned == nil {
		writeError(w, 400, "validation_failed", "Say whether the backup is pinned")
		return
	}
	var username string
	if err := s.Store.DB.QueryRow("SELECT username FROM backups WHERE id=? AND type<>'home' AND status='completed'", id).Scan(&username); err != nil {
		writeError(w, 404, "not_found", "No finished backup of the server has this number")
		return
	}
	if _, err := s.Store.DB.Exec("UPDATE backups SET pinned=? WHERE id=?", *body.Pinned, id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "backup.pin", "backup", security.Itoa(id), map[string]any{"pinned": *body.Pinned, "account": username})
	writeJSON(w, 200, map[string]any{"pinned": *body.Pinned})
}

// runBackupSchedule queues a scheduled backup run now, unless one is queued already.
func (s *Server) runBackupSchedule(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	queued, err := backupssched.RunNow(s.Store.DB)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if !queued {
		writeJSON(w, 200, map[string]any{"queued": false, "message": "disabled or already queued"})
		return
	}
	writeJSON(w, 202, map[string]any{"queued": true})
}

// validBackupSchedule checks the cPanel-style schedule; "" when it is valid. Every count is
// stored even for a tier that is off: its backups stay under that count.
func validBackupSchedule(enabled, daily, weekly, monthly bool, dailyDays, weeklyDay, monthlyDays, runHour, dailyKeep, weeklyKeep, monthlyKeep int) string {
	switch {
	case dailyDays < 0 || dailyDays > 127 || weeklyDay < 0 || weeklyDay > 6 || monthlyDays < 0 || monthlyDays > 3 || runHour < 0 || runHour > 23:
		return "Invalid backup days or hour"
	case dailyKeep < 1 || dailyKeep > 1000 || weeklyKeep < 1 || weeklyKeep > 1000 || monthlyKeep < 1 || monthlyKeep > 1000:
		return "Retention must be 1 to 1000 backups"
	case daily && dailyDays == 0:
		return "Choose at least one day for the daily backup"
	case monthly && monthlyDays == 0:
		return "Choose the 1st, the 15th or both for the monthly backup"
	case enabled && !daily && !weekly && !monthly:
		return "Turn on the daily, weekly or monthly backup"
	}
	return ""
}

// accountBackupSwitch turns one account's scheduled backups on or off (admin). Manual
// backups of the account still run.
func (s *Server) accountBackupSwitch(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if !decode(w, r, &body) {
		return
	}
	var username string
	if err := s.Store.DB.QueryRow("SELECT username FROM accounts WHERE id=? AND status<>'terminated'", id).Scan(&username); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	if _, err := s.Store.DB.Exec("UPDATE accounts SET updated_at=IF(backup_enabled<>?,UTC_TIMESTAMP(3),updated_at),backup_enabled=? WHERE id=?", body.Enabled, body.Enabled, id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.backup_switch", "account", username, map[string]any{"enabled": body.Enabled})
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": body.Enabled})
}

// runBackupRetention queues the clean-up of old backups.
func (s *Server) runBackupRetention(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('backup.retention','queued','{}')`)
	writeJSON(w, 202, map[string]any{"queued": true})
}
