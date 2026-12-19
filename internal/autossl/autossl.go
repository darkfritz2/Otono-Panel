// Package autossl finds sites without a valid certificate and queues ACME issuance
// for them. A timer queues an autossl.scan job; the worker runs the scan
// (QueueIssues), which queues one ssl.issue job per site.
package autossl

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// QueueScan enqueues one AutoSSL scan if AutoSSL is enabled and no scan is
// already pending/running.
func QueueScan(db *sql.DB) (bool, error) {
	var enabled int
	if err := db.QueryRow("SELECT enabled FROM ssl_settings WHERE id=1").Scan(&enabled); err != nil {
		return false, err
	}
	if enabled == 0 {
		return false, nil
	}
	var active int
	_ = db.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='autossl.scan' AND status IN ('queued','running')").Scan(&active)
	if active > 0 {
		return false, nil
	}
	_, err := db.Exec("INSERT INTO jobs(type,status,payload) VALUES ('autossl.scan','queued','{}')")
	return err == nil, err
}

// QueueIssues creates ACME issuance jobs for active sites that do not have a
// valid certificate within the renewal window.
func QueueIssues(db *sql.DB) (int, string, error) {
	var email, challenge string
	var staging int
	var renewDays int
	if err := db.QueryRow("SELECT email,staging,renew_days,challenge FROM ssl_settings WHERE id=1").Scan(&email, &staging, &renewDays, &challenge); err != nil {
		return 0, "", err
	}
	if challenge == "" {
		challenge = "http-01"
	}
	if renewDays <= 0 {
		renewDays = 30
	}
	query := `SELECT s.id,s.account_id,s.domain,a.home_dir
		FROM sites s JOIN accounts a ON a.id=s.account_id
		WHERE s.status='active' AND a.status='active'
		AND NOT EXISTS (
			SELECT 1 FROM certificates c WHERE c.domain=s.domain
			AND c.status='active' AND c.not_after > DATE_ADD(UTC_TIMESTAMP(3), INTERVAL ` + itoa(int64(renewDays)) + ` DAY)
		)
		AND NOT EXISTS (
			SELECT 1 FROM certificates c WHERE c.domain=s.domain AND c.status IN ('pending')
		)`
	rows, err := db.Query(query)
	if err != nil {
		return 0, "", err
	}
	defer rows.Close()
	type site struct {
		id, accountID int64
		domain, home  string
	}
	sites := []site{}
	for rows.Next() {
		var s site
		if rows.Scan(&s.id, &s.accountID, &s.domain, &s.home) == nil {
			sites = append(sites, s)
		}
	}
	count := 0
	message := ""
	for _, s := range sites {
		issueEmail := email
		if issueEmail == "" {
			issueEmail = "hostmaster@" + s.domain
		}
		// The pending row keeps the next scan from queuing the same domain again while
		// its job waits.
		// An authority an administrator chose for the domain stays.
		res, err := db.Exec(`INSERT INTO certificates(account_id,domain,kind,status,authority_id) SELECT ?,?,'acme','pending',
			(SELECT authority_id FROM certificates WHERE account_id=? AND domain=? AND kind='acme' ORDER BY id DESC LIMIT 1)`, s.accountID, s.domain, s.accountID, s.domain)
		if err != nil {
			message += s.domain + ": " + err.Error() + "; "
			continue
		}
		certID, _ := res.LastInsertId()
		jobPayload, _ := json.Marshal(map[string]any{"certificateId": certID, "email": issueEmail, "staging": staging != 0, "challenge": challenge})
		_, err = db.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('ssl.issue','queued',?)`, jobPayload)
		if err != nil {
			// A pending row without its job would keep every later scan from this domain.
			_, _ = db.Exec("DELETE FROM certificates WHERE id=?", certID)
			message += s.domain + ": " + err.Error() + "; "
			continue
		}
		count++
	}
	return count, message, nil
}

// Start queues a scan now and then once per interval.
func Start(ctx context.Context, db *sql.DB, interval time.Duration) {
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		_, _ = QueueScan(db)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = QueueScan(db)
			}
		}
	}()
}

// itoa formats a non-negative number.
func itoa(value int64) string {
	if value == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for value > 0 {
		i--
		buf[i] = byte('0' + value%10)
		value /= 10
	}
	return string(buf[i:])
}

// boolJSON is not used at present.
func boolJSON(value bool) string {
	if value {
		return "true"
	}
	return "false"
}
