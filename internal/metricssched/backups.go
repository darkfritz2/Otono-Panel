package metricssched

import (
	"database/sql"
	"fmt"
	"log"
	"strings"
	"time"

	"otonopanel/v3/internal/backupssched"
)

// backupsDue alerts for accounts the schedule covers that have had no finished backup for two days
// longer than the schedule's longest pause. A failed backup is one job in a list; a night after night
// without one is what nobody notices.
func backupsDue(db *sql.DB, now time.Time) {
	if err := checkBackups(db, now); err != nil {
		log.Printf("backup check: %v", err)
	}
}

func checkBackups(db *sql.DB, now time.Time) error {
	var enabled, suspended bool
	var s backupssched.Schedule
	if err := db.QueryRow("SELECT enabled,include_suspended,daily_enabled,daily_days,weekly_enabled,weekly_day,monthly_enabled,monthly_days FROM backup_settings WHERE id=1").
		Scan(&enabled, &suspended, &s.DailyOn, &s.DailyDays, &s.WeeklyOn, &s.WeeklyDay, &s.MonthlyOn, &s.MonthlyDays); err != nil {
		return err
	}
	nodes, err := queryIDs(db, "SELECT id FROM nodes")
	if err != nil {
		return err
	}
	gap := s.LongestGap(now)
	if !enabled || gap == 0 {
		// Off on purpose. The time starts again when it is turned on.
		for _, node := range nodes {
			resolve(db, node, "backup_missing")
		}
		_, err := db.Exec("DELETE FROM settings WHERE setting_key='backup.watch_since'")
		return err
	}
	if _, err := db.Exec("INSERT IGNORE INTO settings(setting_key,setting_value) VALUES ('backup.watch_since',JSON_QUOTE(?))", now.UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	var raw string
	if err := db.QueryRow("SELECT JSON_UNQUOTE(setting_value) FROM settings WHERE setting_key='backup.watch_since'").Scan(&raw); err != nil {
		return err
	}
	days := gap + 2
	limit := now.UTC().AddDate(0, 0, -days)
	if since, err := time.Parse(time.RFC3339, raw); err != nil || since.After(limit) {
		return nil
	}
	// updated_at: an account unsuspended or put back into the backups gets its time too.
	rows, err := db.Query(`SELECT a.node_id,a.username,MAX(b.finished_at) AS last FROM accounts a
		LEFT JOIN backups b ON b.account_id=a.id AND b.type<>'home' AND b.status IN ('completed','restoring')
		WHERE a.backup_enabled=1 AND (a.status='active' OR (? AND a.status='suspended')) AND a.created_at<? AND a.updated_at<?
		GROUP BY a.id,a.node_id,a.username HAVING last IS NULL OR last<? ORDER BY a.username`, suspended, limit, limit, limit)
	if err != nil {
		return err
	}
	defer rows.Close()
	missing := map[int64][]string{}
	for rows.Next() {
		var node int64
		var username string
		var last sql.NullTime
		if err := rows.Scan(&node, &username, &last); err != nil {
			return err
		}
		when := "never"
		if last.Valid {
			when = last.Time.Format("2006-01-02")
		}
		missing[node] = append(missing[node], username+" ("+when+")")
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, node := range nodes {
		names := missing[node]
		if len(names) == 0 {
			resolve(db, node, "backup_missing")
			continue
		}
		message := fmt.Sprintf("%d account(s) without a finished backup for %d days. Last one: %s", len(names), days, strings.Join(names[:min(len(names), 8)], ", "))
		if len(names) > 8 {
			message += " and more"
		}
		// alert keeps quiet while an event is open: one account that always fails must not hide the next.
		var open string
		_ = db.QueryRow("SELECT message FROM monitor_events WHERE node_id=? AND kind='backup_missing' AND resolved_at IS NULL ORDER BY id DESC LIMIT 1", node).Scan(&open)
		if open != "" && open != message {
			resolve(db, node, "backup_missing")
		}
		alert(db, node, "backup_missing", "warning", message)
	}
	return nil
}
