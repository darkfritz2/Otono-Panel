package metricssched

// Disk space and monthly web traffic per account, and an alert when one passes its limit.

import (
	"database/sql"
	"fmt"
	"log"
	"sync/atomic"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/store"
)

// usageRunning keeps one count at a time: a big home takes minutes.
var usageRunning atomic.Bool

// usageDue counts, in the background, every account not counted in the last 6 hours.
func usageDue(db *sql.DB) {
	if !usageRunning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer usageRunning.Store(false)
		defer func() {
			if r := recover(); r != nil {
				log.Printf("account usage: %v", r)
			}
		}()
		ids, err := queryIDs(db, `SELECT id FROM accounts WHERE status IN ('active','suspended')
			AND (usage_at IS NULL OR usage_at < UTC_TIMESTAMP(3) - INTERVAL 6 HOUR) ORDER BY usage_at,id`)
		if err != nil {
			log.Printf("account usage: %v", err)
			return
		}
		// The alerts of a removed account end with it.
		_, _ = db.Exec(`UPDATE monitor_events SET resolved_at=UTC_TIMESTAMP(3) WHERE resolved_at IS NULL
			AND (kind LIKE 'account\\_disk:%' OR kind LIKE 'account\\_bandwidth:%')
			AND SUBSTRING_INDEX(kind,':',-1) NOT IN (SELECT username FROM accounts WHERE status IN ('active','suspended'))`)
		for _, id := range ids {
			if err := countUsage(db, id); err != nil {
				log.Printf("account usage %d: %v", id, err)
				// Try again in an hour, not every minute.
				_, _ = db.Exec("UPDATE accounts SET usage_at=UTC_TIMESTAMP(3) - INTERVAL 5 HOUR WHERE id=?", id)
			}
		}
	}()
}

// countUsage counts one account and stores it.
func countUsage(db *sql.DB, accountID int64) error {
	var nodeID int64
	var endpoint, username, home, domain string
	var last sql.NullTime
	if err := db.QueryRow(`SELECT n.id,n.endpoint,a.username,a.home_dir,a.domain,(SELECT MAX(t.day) FROM account_traffic t WHERE t.account_id=a.id)
		FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, accountID).Scan(&nodeID, &endpoint, &username, &home, &domain, &last); err != nil {
		return err
	}
	lists := map[string][]string{}
	for key, query := range map[string]string{
		"domains":     "SELECT domain FROM sites WHERE account_id=?",
		"mailDomains": "SELECT domain FROM mail_domains WHERE account_id=?",
		"databases":   "SELECT name FROM account_databases WHERE account_id=? UNION SELECT db_name FROM app_services WHERE account_id=? AND db_name<>''",
	} {
		args := []any{accountID}
		if key == "databases" {
			args = append(args, accountID)
		}
		values, err := queryStrings(db, query, args...)
		if err != nil {
			return err
		}
		lists[key] = values
	}
	now := time.Now()
	since := usageSince(now, last)
	result, err := agent.Client{}.Call(endpoint, "account.measure", map[string]any{"homeDir": home, "since": since,
		"domains": lists["domains"], "mailDomains": lists["mailDomains"], "databases": lists["databases"]})
	if err != nil {
		return err
	}
	traffic, _ := result["traffic"].(map[string]any)
	for site, raw := range traffic {
		days, _ := raw.(map[string]any)
		for day, bytes := range days {
			// A day that moved to another account with its site stays with the first one.
			if _, err := db.Exec(`INSERT INTO account_traffic(domain,day,account_id,bytes) VALUES (?,?,?,?)
				ON DUPLICATE KEY UPDATE bytes=GREATEST(bytes,VALUES(bytes))`, site, day, accountID, int64(number(bytes))); err != nil {
				return err
			}
		}
	}
	var diskLimit, bandwidthLimit, bandwidth int64
	disk := int64(number(result["diskMb"]))
	if err := db.QueryRow("SELECT COALESCE(SUM(bytes),0) DIV 1048576 FROM account_traffic WHERE account_id=? AND day>=?", accountID, now.Format("2006-01")+"-01").Scan(&bandwidth); err != nil {
		return err
	}
	if _, err := db.Exec("UPDATE accounts SET disk_used_mb=?,bandwidth_used_mb=?,usage_at=UTC_TIMESTAMP(3) WHERE id=?", disk, bandwidth, accountID); err != nil {
		return err
	}
	_, _ = db.Exec("DELETE FROM account_traffic WHERE account_id=? AND day < CURRENT_DATE - INTERVAL 13 MONTH", accountID)
	if err := db.QueryRow("SELECT "+store.AccountLimitsSQL+" FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?", accountID).Scan(&diskLimit, &bandwidthLimit); err != nil {
		return err
	}
	for _, l := range []struct {
		kind, what  string
		used, limit int64
	}{{"disk", "disk space", disk, diskLimit}, {"bandwidth", "bandwidth of this month", bandwidth, bandwidthLimit}} {
		// The month starts at 0, so a bandwidth alert of last month ends by itself.
		event := "account_" + l.kind + ":" + username
		if l.limit <= 0 || l.used < l.limit {
			resolve(db, nodeID, event)
			continue
		}
		message := fmt.Sprintf("%s uses %d MB of %d MB %s", domain, l.used, l.limit, l.what)
		if alert(db, nodeID, event, "warning", message) {
			notify.AccountOwner(db, "account_over_limit", accountID, "Your hosting account "+domain+" reached its limit", "Your hosting account "+message+". Remove what you no longer need, or ask your provider for a larger package.")
		}
	}
	return applyBandwidth(db, accountID, bandwidthLimit > 0 && bandwidth >= bandwidthLimit)
}

// usageSince is the first day to read again: the day before the last one counted, so a day cut
// off by a rotation or by a stopped panel is completed, but never a day before this month. An
// account never counted starts with the month.
func usageSince(now time.Time, last sql.NullTime) string {
	month := now.Format("2006-01") + "-01"
	if last.Valid {
		if day := last.Time.AddDate(0, 0, -1).Format("2006-01-02"); day > month {
			return day
		}
	}
	return month
}

func queryIDs(db *sql.DB, query string) ([]int64, error) {
	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func queryStrings(db *sql.DB, query string, args ...any) ([]string, error) {
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
