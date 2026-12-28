// Package metricssched samples every node once a minute: server load, per-account
// usage and service state. It opens and resolves monitor events, and e-mails the
// administrator when a condition starts.
package metricssched

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/store"
)

// collectMu keeps the manual refresh and the minute timer apart: two samples at once would
// open the same alert and mail it twice.
var collectMu sync.Mutex

// Collect takes one sample from every node. A node that does not answer is skipped. Only the panel's
// own is marked online or offline here; the others by the check that asks them three times
// (api.WatchNodes), which also gives a server that is back what it missed. A server that was replaced
// as lost is left out. Old samples and events are deleted once an hour (prune).
func Collect(db *sql.DB) error {
	collectMu.Lock()
	defer collectMu.Unlock()
	var enabled, retentionDays int
	var diskWarn, memWarn float64
	if err := db.QueryRow("SELECT enabled,disk_warn_pct,memory_warn_pct,retention_days FROM monitor_settings WHERE id=1").Scan(&enabled, &diskWarn, &memWarn, &retentionDays); err != nil {
		return err
	}
	if enabled == 0 {
		return nil
	}
	rows, err := db.Query("SELECT id,endpoint,role FROM nodes WHERE status<>'joining' AND replaced_by IS NULL ORDER BY id")
	if err != nil {
		return err
	}
	type node struct {
		id             int64
		endpoint, role string
	}
	nodes := []node{}
	for rows.Next() {
		var n node
		if rows.Scan(&n.id, &n.endpoint, &n.role) == nil {
			nodes = append(nodes, n)
		}
	}
	rows.Close()
	// Every server is asked at once, and none is waited for longer than SnapshotWait: one that
	// hangs costs the others neither their sample nor their alerts. What follows runs one server
	// after another, in their order.
	type answer struct {
		metrics map[string]any
		err     error
	}
	answers := make([]chan answer, len(nodes))
	for i, n := range nodes {
		answers[i] = make(chan answer, 1)
		if _, out := snapshotOut.LoadOrStore(n.id, true); out {
			answers[i] <- answer{err: errors.New("the earlier question is still out")}
			continue
		}
		go func(id int64, endpoint string, to chan<- answer) {
			defer snapshotOut.Delete(id)
			metrics, err := agent.Client{}.Call(endpoint, "metrics.snapshot", map[string]any{})
			to <- answer{metrics, err}
		}(n.id, n.endpoint, answers[i])
	}
	late, stop := context.WithTimeout(context.Background(), SnapshotWait)
	defer stop()
	for i, n := range nodes {
		var got answer
		select {
		case got = <-answers[i]:
		default: // not there yet: wait, but an answer that is there always wins over the time
			select {
			case got = <-answers[i]:
			case <-late.Done():
				got.err = errors.New("no answer in time")
			}
		}
		metrics, err := got.metrics, got.err
		if err != nil {
			_, _ = db.Exec("UPDATE nodes SET status='offline' WHERE id=? AND is_local=1", n.id)
			continue
		}
		// Not status='online' for another server: api.nodeOnline must see it come back, or it would
		// get no DNS peers and none of the settings it missed.
		_, _ = db.Exec("UPDATE nodes SET status=IF(is_local=1,'online',status),last_seen_at=UTC_TIMESTAMP(3) WHERE id=? AND (is_local=1 OR status='online')", n.id)
		if n.role != store.DNSRole { // it has no mail
			mailAlertsDue(db, n.id, n.endpoint)
		}
		cpu := number(metrics["cpuPct"])
		memUsed := int64(number(metrics["memoryUsedMb"]))
		memTotal := int64(number(metrics["memoryTotalMb"]))
		load := number(metrics["load1"])
		disk := number(metrics["diskUsedPct"])
		free := int64(number(metrics["diskFreeMb"]))
		rx := number(metrics["netRxMb"])
		tx := number(metrics["netTxMb"])
		uptime := int64(number(metrics["uptimeSeconds"]))
		_, _ = db.Exec(`INSERT INTO metric_samples(node_id,cpu_pct,memory_used_mb,memory_total_mb,load1,disk_used_pct,disk_free_mb,net_rx_mb,net_tx_mb,uptime_seconds) VALUES (?,?,?,?,?,?,?,?,?,?)`,
			n.id, cpu, memUsed, memTotal, load, disk, free, rx, tx, uptime)
		if disk >= diskWarn {
			alert(db, n.id, "disk", "warning", fmt.Sprintf("disk usage %.1f%% (threshold %.1f%%)", disk, diskWarn))
		} else {
			resolve(db, n.id, "disk")
		}
		memPct := 0.0
		if memTotal > 0 {
			memPct = float64(memUsed) / float64(memTotal) * 100
		}
		if memPct >= memWarn {
			alert(db, n.id, "memory", "warning", fmt.Sprintf("memory usage %.1f%% (threshold %.1f%%)", memPct, memWarn))
		} else {
			resolve(db, n.id, "memory")
		}
		services, _ := metrics["services"].(map[string]any)
		// The agent leaves out services that are not enabled; close their old alerts.
		if services != nil {
			if rows, err := db.Query("SELECT DISTINCT kind FROM monitor_events WHERE node_id=? AND kind LIKE 'service:%' AND resolved_at IS NULL", n.id); err == nil {
				var gone []string
				for rows.Next() {
					var kind string
					if rows.Scan(&kind) == nil {
						if _, ok := services[strings.TrimPrefix(kind, "service:")]; !ok {
							gone = append(gone, kind)
						}
					}
				}
				rows.Close()
				for _, kind := range gone {
					resolve(db, n.id, kind)
				}
			}
		}
		for name, raw := range services {
			up, _ := raw.(bool)
			kind := "service:" + name
			if !up {
				alert(db, n.id, kind, "critical", name+" is not active")
			} else {
				resolve(db, n.id, kind)
			}
		}
		// Conditions the agent found itself; an agent from before leaves them out.
		if problems, ok := metrics["problems"].(map[string]any); ok {
			if why, _ := problems["htaccess"].(string); why != "" {
				alert(db, n.id, "htaccess", "warning", short(why))
			} else {
				resolve(db, n.id, "htaccess")
			}
			// docroot: the sites OpenLiteSpeed refuses for their document root (a link, another
			// owner). The agent leaves the key out until it has looked: an alert then stays as it is.
			if why, known := problems["docroot"].(string); known && why != "" {
				docrootAlert(db, n.id, short(why))
			} else if known {
				resolve(db, n.id, "docroot")
				delete(docrootUnsent, n.id)
			}
		}
		if accounts, ok := metrics["accounts"].([]any); ok {
			for _, raw := range accounts {
				entry, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				username, _ := entry["username"].(string)
				var accountID int64
				if err := db.QueryRow("SELECT id FROM accounts WHERE username=?", username).Scan(&accountID); err != nil {
					continue
				}
				memory := int64(number(entry["memoryMb"]))
				limit := int64(number(entry["memoryLimitMb"]))
				cpuUsec := int64(number(entry["cpuUsec"]))
				uid := int64(number(entry["uid"]))
				ioRead, ioWrite, ioOps := int64(number(entry["ioReadBytes"])), int64(number(entry["ioWriteBytes"])), int64(number(entry["ioOps"]))
				var previousUsec, prevRead, prevWrite, prevOps int64
				var previousAt time.Time
				_ = db.QueryRow("SELECT cpu_usec,io_read_total,io_write_total,io_ops_total,created_at FROM account_metric_samples WHERE account_id=? ORDER BY id DESC LIMIT 1", accountID).Scan(&previousUsec, &prevRead, &prevWrite, &prevOps, &previousAt)
				// The agent reports total CPU time. The percentage is the difference from the
				// last sample over the time between the two.
				cpuPct := 0.0
				if previousUsec > 0 && cpuUsec > previousUsec {
					elapsed := time.Since(previousAt).Seconds()
					if elapsed <= 0 {
						elapsed = 60
					}
					cpuPct = (float64(cpuUsec-previousUsec) / 1e6 / elapsed) * 100
				}
				// I/O counters, like CPU time, only grow: a rate is the difference over the time
				// between the two samples. A counter that went down (the slice was made again)
				// or a first sample gives 0.
				elapsed := time.Since(previousAt).Seconds()
				rate := func(now, before int64) float64 {
					if before <= 0 || now < before || elapsed <= 0 {
						return 0
					}
					return float64(now-before) / elapsed
				}
				_, _ = db.Exec(`INSERT INTO account_metric_samples(account_id,node_id,uid,memory_mb,memory_limit_mb,cpu_pct,cpu_usec,
					ep,nproc,nproc_max,io_read_bps,io_write_bps,iops,io_read_total,io_write_total,io_ops_total) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
					accountID, n.id, uid, memory, limit, cpuPct, cpuUsec,
					int64(number(entry["ep"])), int64(number(entry["nproc"])), int64(number(entry["nprocMax"])),
					int64(rate(ioRead, prevRead)), int64(rate(ioWrite, prevWrite)), rate(ioOps, prevOps), ioRead, ioWrite, ioOps)
			}
		}
	}
	if time.Since(pruned) >= time.Hour {
		pruned = time.Now()
		prune(db, retentionDays)
	}
	return nil
}

// SnapshotWait is how long one round waits for the servers' answers. A sample is read in well
// under a second; the agent's own limit for the call is 10 minutes. A test shortens it.
var SnapshotWait = 30 * time.Second

// snapshotOut holds the servers whose question from an earlier round is still out, so that a
// server that hangs is asked once and not again every minute.
var snapshotOut sync.Map

// pruned is when old rows were last deleted (under collectMu).
var pruned time.Time

// eventDays is how long a resolved event is kept; an open one stays.
const eventDays = 90

// prune deletes the samples older than the retention time and the long-resolved events. Once an hour
// is enough, and each delete walks an index on the time (migration 137).
func prune(db *sql.DB, retentionDays int) {
	for table, where := range map[string]string{
		"metric_samples":         fmt.Sprintf("created_at < DATE_SUB(UTC_TIMESTAMP(3), INTERVAL %d DAY)", retentionDays),
		"account_metric_samples": fmt.Sprintf("created_at < DATE_SUB(UTC_TIMESTAMP(3), INTERVAL %d DAY)", retentionDays),
		"monitor_events":         fmt.Sprintf("resolved_at < DATE_SUB(UTC_TIMESTAMP(3), INTERVAL %d DAY)", eventDays),
	} {
		if _, err := db.Exec("DELETE FROM " + table + " WHERE " + where); err != nil {
			log.Printf("monitoring: old rows of %s stay: %v", table, err)
		}
	}
}

// alert opens a monitor event and notifies the administrator, unless an open event of
// this kind already exists for the node. So a lasting condition sends one message. It
// reports whether the event is new.
func alert(db *sql.DB, nodeID int64, kind, severity, message string) bool {
	var count int
	_ = db.QueryRow("SELECT COUNT(*) FROM monitor_events WHERE node_id=? AND kind=? AND resolved_at IS NULL", nodeID, kind).Scan(&count)
	if count == 0 {
		_, _ = db.Exec("INSERT INTO monitor_events(node_id,severity,kind,message) VALUES (?,?,?,?)", nodeID, severity, kind, message)
		sendNotification(db, "["+severity+"] "+serverNamed(db, nodeID)+kind, message)
	}
	return count == 0
}

// serverNamed starts a message with the server's name when there are several.
func serverNamed(db *sql.DB, nodeID int64) string {
	var name string
	if db.QueryRow("SELECT name FROM nodes WHERE id=? AND (SELECT COUNT(*) FROM nodes WHERE status<>'joining')>1", nodeID).Scan(&name) != nil {
		return ""
	}
	return name + ": "
}

// Offline opens or closes the event of a server that stopped answering the panel.
func Offline(db *sql.DB, nodeID int64, offline bool) {
	var enabled int
	if !offline {
		resolve(db, nodeID, "offline")
	} else if db.QueryRow("SELECT enabled FROM monitor_settings WHERE id=1 AND NOT EXISTS (SELECT 1 FROM nodes WHERE id=? AND replaced_by IS NOT NULL)", nodeID).Scan(&enabled) == nil && enabled != 0 { // a replaced server was given up on purpose
		alert(db, nodeID, "offline", "critical", "the server does not answer the panel")
	}
}

// docrootMailed is when a docroot alert was last mailed, by node. Only Collect uses it.
var docrootMailed = map[int64]time.Time{}

// docrootUnsent: the node's open docroot alert changed since its last mail.
var docrootUnsent = map[int64]bool{}

// docrootAlert opens the docroot event, or gives the open one the sites of now: one account can keep
// it open while another site is refused. A new or changed event is mailed at most once an hour for a
// server, a later change after that hour: an account decides when its own root is refused, and must
// not get to send mail at will.
func docrootAlert(db *sql.DB, nodeID int64, message string) {
	changed := int64(0)
	if res, err := db.Exec("UPDATE monitor_events SET message=? WHERE node_id=? AND kind='docroot' AND resolved_at IS NULL AND message<>?", message, nodeID, message); err == nil {
		changed, _ = res.RowsAffected()
	}
	var open int
	_ = db.QueryRow("SELECT COUNT(*) FROM monitor_events WHERE node_id=? AND kind='docroot' AND resolved_at IS NULL", nodeID).Scan(&open)
	if open == 0 {
		_, _ = db.Exec("INSERT INTO monitor_events(node_id,severity,kind,message) VALUES (?,'warning','docroot',?)", nodeID, message)
		changed = 1
	}
	// A change inside the hour waits for its turn and is then mailed with the text of that moment.
	if changed > 0 {
		docrootUnsent[nodeID] = true
	}
	if docrootUnsent[nodeID] && time.Since(docrootMailed[nodeID]) >= time.Hour {
		docrootMailed[nodeID] = time.Now()
		delete(docrootUnsent, nodeID)
		sendNotification(db, "[warning] "+serverNamed(db, nodeID)+"docroot", message)
	}
}

// short cuts a message to what an event holds.
func short(message string) string {
	return string([]rune(message)[:min(500, len([]rune(message)))])
}

// sendNotification sends a monitor message. The "monitor" event cannot be switched off. A var for tests.
var sendNotification = func(db *sql.DB, subject, message string) {
	notify.Admin(db, "monitor", subject, message)
}

// SendTestAlert exercises the configured notification transports.
func SendTestAlert(db *sql.DB) {
	sendNotification(db, "[info] test", "Otono Panel monitoring test alert")
}

// resolve closes the open event of this kind, if there is one.
func resolve(db *sql.DB, nodeID int64, kind string) {
	_, _ = db.Exec("UPDATE monitor_events SET resolved_at=UTC_TIMESTAMP(3) WHERE node_id=? AND kind=? AND resolved_at IS NULL", nodeID, kind)
}

// number reads a JSON value as a float. Anything that is not a number gives 0.
func number(value any) float64 {
	switch v := value.(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case string:
		var parsed float64
		_, _ = fmt.Sscan(v, &parsed)
		return parsed
	}
	return 0
}

// Start collects now and then every minute, on one goroutine. The API can also call
// Collect (the manual refresh); collectMu makes one wait for the other.
func Start(ctx context.Context, db *sql.DB) {
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		_ = Collect(db)
		usageDue(db)
		backupsDue(db, time.Now())
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = Collect(db)
				usageDue(db)
				if now := time.Now(); now.Minute() == 30 {
					backupsDue(db, now)
				}
			}
		}
	}()
}
