package metricssched

import (
	"database/sql"
	"regexp"
	"sync"
	"time"

	"otonopanel/v3/internal/agent"
)

// mailAlertKinds are the alert kinds the agent can report. A kind missing from its
// answer is resolved.
var mailAlertKinds = []string{"mail_queue", "mail_outbound", "mail_monitor", "mail_mailscanner", "mail_sendlimit", "mail_spammer", "mail_outspam"}

// mailAlertPerKey: kinds the agent reports once per account or mailbox, so each new one
// notifies (an open event of the same kind would hold the notice back).
var mailAlertPerKey = regexp.MustCompile(`^mail_(autohold|outspam):[a-z0-9_]{1,32}(/[0-9a-f]{8})?$`)

// mailAlertRuns remembers, per node, when the last check started and whether one is
// still running.
var mailAlertRuns struct {
	sync.Mutex
	last map[int64]time.Time
	busy map[int64]bool
}

// mailAlertsDue starts a check of a node every 5 minutes, in the background (counting a big
// queue takes a while) and never two at once for one node.
func mailAlertsDue(db *sql.DB, nodeID int64, endpoint string) {
	mailAlertRuns.Lock()
	if mailAlertRuns.last == nil {
		mailAlertRuns.last, mailAlertRuns.busy = map[int64]time.Time{}, map[int64]bool{}
	}
	due := !mailAlertRuns.busy[nodeID] && time.Since(mailAlertRuns.last[nodeID]) >= 5*time.Minute-10*time.Second
	if due {
		mailAlertRuns.busy[nodeID], mailAlertRuns.last[nodeID] = true, time.Now()
	}
	mailAlertRuns.Unlock()
	if !due {
		return
	}
	go func() {
		defer func() { mailAlertRuns.Lock(); mailAlertRuns.busy[nodeID] = false; mailAlertRuns.Unlock() }()
		mailAlerts(db, nodeID, endpoint)
	}()
}

// mailAlerts turns the agent's mail alerts (Mail filtering › Server settings) into monitor
// events: one notification when a condition starts, resolved when it is gone.
func mailAlerts(db *sql.DB, nodeID int64, endpoint string) {
	result, err := agent.Client{}.Call(endpoint, "mail.scan", map[string]any{"action": "alerts"})
	if err != nil {
		return
	} // an older agent, or no mail on this node
	active := map[string]string{}
	list, _ := result["alerts"].([]any)
	for _, v := range list {
		m, _ := v.(map[string]any)
		kind, _ := m["kind"].(string)
		message, _ := m["message"].(string)
		if len(message) > 500 {
			message = message[:500]
		}
		active[kind] = message
	}
	for _, kind := range mailAlertKinds {
		if message, ok := active[kind]; ok {
			alert(db, nodeID, kind, "warning", message)
		} else {
			resolve(db, nodeID, kind)
		}
	}
	for kind, message := range active {
		if mailAlertPerKey.MatchString(kind) {
			alert(db, nodeID, kind, "warning", message)
		}
	}
	rows, err := db.Query("SELECT kind FROM monitor_events WHERE node_id=? AND resolved_at IS NULL AND (kind LIKE 'mail\\_autohold:%' OR kind LIKE 'mail\\_outspam:%')", nodeID)
	if err != nil {
		return
	}
	gone := []string{}
	for rows.Next() {
		var kind string
		if rows.Scan(&kind) == nil {
			if _, ok := active[kind]; !ok {
				gone = append(gone, kind)
			}
		}
	}
	rows.Close()
	for _, kind := range gone {
		resolve(db, nodeID, kind)
	}
}
