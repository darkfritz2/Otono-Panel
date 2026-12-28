// Package detectsched runs the site-compromise detections (docs/DETECTIONS.md): it calls
// the agents' detect.* operations, keeps the findings registry (detection_findings) and
// notifies the administrator of new critical findings. Nothing here reacts on its own:
// every reaction is an administrator's click (internal/api/detections.go). The one exception
// is the automatic quarantine of the malware scans (malware.go), off until switched on.
//
// Schedule: processes every 5 minutes; mail and access logs every hour; databases, files
// and the optional cloaking check once a day. Each check runs at most
// once at a time; the slow ones run off the ticker goroutine.
package detectsched

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/notify"
)

// Checks and how often each runs.
var Checks = map[string]time.Duration{
	"processes": 5 * time.Minute,
	"mail":      time.Hour,
	"weblog":    time.Hour,
	"database":  24 * time.Hour,
	"files":     24 * time.Hour,
	"cloak":     24 * time.Hour,
}

var (
	runningMu sync.Mutex
	running   = map[string]bool{}
)

// Finding is one detection before it is stored.
type Finding struct {
	NodeID, AccountID, SiteID int64 // 0 = none
	Kind, Rule, Severity      string
	Title, Key                string // Key identifies the finding across runs (never a pid)
	Details                   map[string]any
	Quiet                     bool // no message to the administrator: a summary follows
}

// Fingerprint is the stable identity of a finding.
func (f Finding) Fingerprint() string {
	sum := sha256.Sum256([]byte(strings.Join([]string{f.Kind, f.Rule, strconv.FormatInt(f.NodeID, 10), strconv.FormatInt(f.AccountID, 10), strconv.FormatInt(f.SiteID, 10), f.Key}, "\x00")))
	return hex.EncodeToString(sum[:])
}

func nullID(id int64) any {
	if id <= 0 {
		return nil
	}
	return id
}

// Record stores or refreshes a finding. A resolved finding seen again is open again; an
// ignored or false-positive one keeps its status. New and reopened critical findings
// notify the administrator. It returns whether the finding is new or open again.
func Record(db *sql.DB, f Finding) bool {
	f.Title = Truncate(f.Title, 250)
	details, _ := json.Marshal(f.Details)
	fp := f.Fingerprint()
	var before, beforeSeverity string
	_ = db.QueryRow("SELECT status,severity FROM detection_findings WHERE fingerprint=?", fp).Scan(&before, &beforeSeverity)
	// The daily files check and the malware scan update the same two kinds of finding: a part only one
	// of them knows (the checksum the ignore list and the quarantine go by) is kept.
	// resolved_at is set before status: MariaDB assigns left to right.
	_, err := db.Exec(`INSERT INTO detection_findings(fingerprint,node_id,account_id,site_id,kind,rule,severity,title,details)
		VALUES (?,?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE severity=VALUES(severity),title=VALUES(title),
		details=IF(kind='file' AND rule IN ('php-in-uploads','htaccess-handler'),JSON_MERGE_PATCH(COALESCE(details,'{}'),VALUES(details)),VALUES(details)),
		last_seen=UTC_TIMESTAMP(3),seen_count=seen_count+1,resolved_at=IF(status='resolved',NULL,resolved_at),status=IF(status='resolved','open',status)`,
		fp, nullID(f.NodeID), nullID(f.AccountID), nullID(f.SiteID), f.Kind, f.Rule, f.Severity, f.Title, details)
	if err != nil {
		log.Printf("detections: record %s/%s: %v", f.Kind, f.Rule, err)
		return false
	}
	// A new or reopened critical finding, or one that just became critical. Ignored and
	// false-positive findings stay quiet.
	fresh := before == "" || before == "resolved" || (before == "open" && beforeSeverity != "critical")
	if f.Severity == "critical" && fresh && !f.Quiet && notifyAllowed(f.AccountID, f.Rule) {
		var where string
		_ = db.QueryRow("SELECT COALESCE((SELECT username FROM accounts WHERE id=?),'')", f.AccountID).Scan(&where)
		if where != "" {
			where = " (account " + where + ")"
		}
		notify.Admin(db, "security_detection", "Detection: "+f.Title+where,
			fmt.Sprintf("%s%s\n\nRule: %s\nSee Security > Detections. Nothing has been changed: reactions are up to you.", f.Title, where, f.Rule))
	}
	return before == "" || before == "resolved"
}

// Truncate cuts s to at most n bytes without splitting a UTF-8 character: the column is
// utf8mb4 and an invalid sequence fails the INSERT.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// notifyAllowed lets through at most 5 critical notices per account (0: the server) per
// hour, so one attack that trips many rules does not flood the admin's inbox; the first
// notice of a rule always goes out, so cheap findings cannot mute a different one. The
// findings are all recorded either way.
var notifyMu sync.Mutex

type notice struct {
	at   time.Time
	rule string
}

var notifySent = map[int64][]notice{}

func notifyAllowed(accountID int64, rule string) bool {
	notifyMu.Lock()
	defer notifyMu.Unlock()
	now := time.Now()
	kept, ruleSeen := []notice{}, false
	for _, n := range notifySent[accountID] {
		if now.Sub(n.at) < time.Hour {
			kept = append(kept, n)
			ruleSeen = ruleSeen || n.rule == rule
		}
	}
	if len(kept) >= 5 && ruleSeen {
		notifySent[accountID] = kept
		return false
	}
	notifySent[accountID] = append(kept, notice{now, rule})
	return true
}

// resolveStale marks open findings of kind on node that were not seen since before as
// resolved. accounts limits it to those accounts (nil: every account of the node).
func resolveStale(db *sql.DB, kind string, nodeID int64, accounts []int64, before time.Time) {
	query := "UPDATE detection_findings SET status='resolved',resolved_at=UTC_TIMESTAMP(3) WHERE kind=? AND node_id=? AND status='open' AND last_seen < ?"
	args := []any{kind, nodeID, before}
	if accounts != nil {
		if len(accounts) == 0 {
			return
		}
		marks := strings.TrimSuffix(strings.Repeat("?,", len(accounts)), ",")
		query += " AND account_id IN (" + marks + ")"
		for _, id := range accounts {
			args = append(args, id)
		}
	}
	_, _ = db.Exec(query, args...)
}

type node struct {
	id       int64
	endpoint string
}

func nodes(db *sql.DB) []node {
	rows, err := db.Query("SELECT id,endpoint FROM nodes WHERE status<>'joining' AND role<>'dns' AND replaced_by IS NULL")
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []node{}
	for rows.Next() {
		var n node
		if rows.Scan(&n.id, &n.endpoint) == nil {
			out = append(out, n)
		}
	}
	return out
}

// call runs an agent operation and decodes the answer into out.
func call(endpoint, op string, payload map[string]any, out any) error {
	result, err := (agent.Client{}).Call(endpoint, op, payload)
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(result)
	return json.Unmarshal(raw, out)
}

// Run runs one check on every node now, unless it is already running. It returns false
// when it was running.
func Run(db *sql.DB, check string) bool {
	if _, known := Checks[check]; !known {
		return false
	}
	runningMu.Lock()
	if running[check] {
		runningMu.Unlock()
		return false
	}
	running[check] = true
	runningMu.Unlock()
	defer func() {
		runningMu.Lock()
		delete(running, check)
		runningMu.Unlock()
	}()
	for _, n := range nodes(db) {
		start := time.Now().UTC()
		_, _ = db.Exec("INSERT INTO detection_runs(check_name,node_id,started_at) VALUES (?,?,?) ON DUPLICATE KEY UPDATE started_at=VALUES(started_at),finished_at=NULL", check, n.id, start)
		var err error
		switch check {
		case "processes":
			err = checkProcesses(db, n, start)
		case "mail":
			err = checkMail(db, n, start)
		case "weblog":
			err = checkWeblog(db, n, start)
		case "database":
			err = checkDatabases(db, n, start)
		case "files":
			err = checkFiles(db, n, start)
		case "cloak":
			err = checkCloak(db, n, start)
		}
		msg := ""
		if err != nil {
			msg = err.Error()
			msg = Truncate(msg, 490)
		}
		_, _ = db.Exec("UPDATE detection_runs SET finished_at=UTC_TIMESTAMP(3),error=? WHERE check_name=? AND node_id=?", msg, check, n.id)
	}
	if check == "database" { // once a day: resolved findings and their history go after 90 days
		// Not while an undo still needs the history: a quarantined file, a disabled WordPress
		// user or held mail stays restorable for as long as it stays undone.
		_, _ = db.Exec(`DELETE FROM detection_findings WHERE status='resolved' AND resolved_at < UTC_TIMESTAMP() - INTERVAL 90 DAY
			AND NOT EXISTS (SELECT 1 FROM detection_events e WHERE e.finding_id=detection_findings.id AND e.ok=1 AND e.undone_at IS NULL
				AND e.action IN ('quarantine','clean','repair','disable-admin','hold-mail'))`)
	}
	return true
}

// Running lists the checks running now.
func Running() []string {
	runningMu.Lock()
	defer runningMu.Unlock()
	out := []string{}
	for check := range running {
		out = append(out, check)
	}
	return out
}

// due is true when check has not started within its interval on some node.
func due(db *sql.DB, check string) bool {
	var last sql.NullTime
	_ = db.QueryRow("SELECT MIN(r.started_at) FROM detection_runs r JOIN nodes n ON n.id=r.node_id WHERE r.check_name=?", check).Scan(&last)
	return !last.Valid || time.Since(last.Time) >= Checks[check]-30*time.Second
}

// Start runs the schedule. The daily checks run at night and never in the panel's first
// 15 minutes, so a restart does not start them all at once.
func Start(ctx context.Context, db *sql.DB) {
	startMalware(ctx, db)
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		started := time.Now()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			hour := time.Now().UTC().Hour()
			for check, every := range Checks {
				if every >= 24*time.Hour && (time.Since(started) < 15*time.Minute || hour < 2 || hour > 5) {
					continue // 02:00-06:00 UTC
				}
				if check == "cloak" && !CloakEnabled(db) {
					continue
				}
				if due(db, check) {
					go Run(db, check)
				}
			}
		}
	}()
}

// CloakEnabled is the administrator's switch for the cloaking check (off by default).
func CloakEnabled(db *sql.DB) bool {
	var raw []byte
	var on bool
	if db.QueryRow("SELECT setting_value FROM settings WHERE setting_key='security.detect.cloak'").Scan(&raw) != nil {
		return false
	}
	return json.Unmarshal(raw, &on) == nil && on
}
