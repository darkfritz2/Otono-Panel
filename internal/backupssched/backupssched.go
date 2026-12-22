// Package backupssched queues the scheduled backup run. Every hour it reads the backup
// settings; once a day, from the run hour on (server local time), it queues one
// backup.schedule job for the tier due that day, which the worker expands into one backup
// per account.
package backupssched

import (
	"context"
	"database/sql"
	"time"
)

// Schedule is the cPanel-style schedule: daily on the weekdays in DailyDays (bit 0 =
// Sunday), weekly on WeeklyDay (0 = Sunday), monthly on the days in MonthlyDays (bit 0 =
// the 1st, bit 1 = the 15th).
type Schedule struct {
	DailyOn, WeeklyOn, MonthlyOn bool
	DailyDays, MonthlyDays       int
	WeeklyDay, RunHour           int
}

// TierFor is the tier of the backup made on day t, or "" when none is due. A day that is
// due for several tiers makes one backup of the longest-lived tier: monthly, then weekly,
// then daily.
func (s Schedule) TierFor(t time.Time) string {
	if s.MonthlyOn && ((t.Day() == 1 && s.MonthlyDays&1 != 0) || (t.Day() == 15 && s.MonthlyDays&2 != 0)) {
		return "monthly"
	}
	if s.WeeklyOn && int(t.Weekday()) == s.WeeklyDay {
		return "weekly"
	}
	if s.DailyOn && s.DailyDays&(1<<int(t.Weekday())) != 0 {
		return "daily"
	}
	return ""
}

// LongestGap is the most days between two backups of this schedule, 0 when it never makes one.
func (s Schedule) LongestGap(from time.Time) int {
	gap, last := 0, -1
	for day := range 100 { // the longest is the 15th to the 15th, 31 days
		if s.TierFor(from.AddDate(0, 0, day)) == "" {
			continue
		}
		if last >= 0 {
			gap = max(gap, day-last)
		}
		last = day
	}
	return gap
}

// Due is the tier to run now, or "": none before the run hour, none twice on one local
// date (lastScheduled is "2006-01-02" or "").
func (s Schedule) Due(now time.Time, lastScheduled string) string {
	if now.Hour() < s.RunHour || lastScheduled == now.Format("2006-01-02") {
		return ""
	}
	return s.TierFor(now)
}

// Queue adds the day's backup.schedule job when backups are enabled, a tier is due, and no
// such job is queued or running. The day is marked first, so it runs once even if otonod
// restarts.
func Queue(db *sql.DB) (bool, error) {
	var enabled int
	var s Schedule
	var last sql.NullString
	if err := db.QueryRow(`SELECT enabled,daily_enabled,daily_days,weekly_enabled,weekly_day,monthly_enabled,monthly_days,run_hour,DATE_FORMAT(last_scheduled,'%Y-%m-%d') FROM backup_settings WHERE id=1`).
		Scan(&enabled, &s.DailyOn, &s.DailyDays, &s.WeeklyOn, &s.WeeklyDay, &s.MonthlyOn, &s.MonthlyDays, &s.RunHour, &last); err != nil {
		return false, err
	}
	if enabled == 0 {
		return false, nil
	}
	now := time.Now() // server local time: the weekdays and the run hour the admin picked
	tier := s.Due(now, last.String)
	if tier == "" || running(db) {
		return false, nil
	}
	today := now.Format("2006-01-02")
	res, err := db.Exec("UPDATE backup_settings SET last_scheduled=? WHERE id=1 AND (last_scheduled IS NULL OR last_scheduled<>?)", today, today)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	if _, err = db.Exec("INSERT INTO jobs(type,status,payload) VALUES ('backup.schedule','queued',?)", `{"tier":"`+tier+`"}`); err != nil {
		// Unmark the day so the next hourly check tries again.
		_, _ = db.Exec("UPDATE backup_settings SET last_scheduled=? WHERE id=1", last)
		return false, err
	}
	return true, nil
}

// RunNow queues a run of every account now (Run schedule), outside the day's schedule. Its
// backups count as daily.
func RunNow(db *sql.DB) (bool, error) {
	var enabled int
	if err := db.QueryRow("SELECT enabled FROM backup_settings WHERE id=1").Scan(&enabled); err != nil {
		return false, err
	}
	if enabled == 0 || running(db) {
		return false, nil
	}
	_, err := db.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('backup.schedule','queued','{"tier":"daily"}')`)
	return err == nil, err
}

// QueuePanelUpload queues the hourly check that sends the newest panel backup to every
// enabled destination (worker panel.backup.upload), when Back up System Files is on.
func QueuePanelUpload(db *sql.DB) {
	var on, pending int
	_ = db.QueryRow("SELECT system_files FROM backup_settings WHERE id=1").Scan(&on)
	_ = db.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='panel.backup.upload' AND status IN ('queued','running')").Scan(&pending)
	if on != 0 && pending == 0 {
		_, _ = db.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('panel.backup.upload','queued','{}')`)
	}
}

func running(db *sql.DB) bool {
	var n int
	_ = db.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='backup.schedule' AND status IN ('queued','running')").Scan(&n)
	return n > 0
}

// Start checks now and then every hour.
func Start(ctx context.Context, db *sql.DB) {
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		_, _ = Queue(db)
		QueuePanelUpload(db)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = Queue(db)
				QueuePanelUpload(db)
			}
		}
	}()
}
