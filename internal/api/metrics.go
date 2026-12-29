package api

// Monitoring: node and account metric samples, alert settings and manual collection.

import (
	"database/sql"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"otonopanel/v3/internal/metricssched"
	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/webhooks"
)

// listMetrics returns node samples of the last hours (admin).
func (s *Server) listMetrics(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	nodeID, _ := strconv.ParseInt(r.URL.Query().Get("nodeId"), 10, 64)
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours < 1 || hours > 720 {
		hours = 24
	}
	// hours is an integer in 1..720 here, so adding it to the SQL text is safe.
	query := `SELECT id,node_id,cpu_pct,memory_used_mb,memory_total_mb,load1,disk_used_pct,disk_free_mb,net_rx_mb,net_tx_mb,uptime_seconds,created_at FROM metric_samples WHERE created_at >= DATE_SUB(UTC_TIMESTAMP(3), INTERVAL ` + strconv.Itoa(hours) + ` HOUR)`
	args := []any{}
	if nodeID > 0 {
		query += " AND node_id=?"
		args = append(args, nodeID)
	}
	query += " ORDER BY id DESC LIMIT 2000"
	rows, err := s.Store.DB.Query(query, args...)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, node, memUsed, memTotal, free, uptime int64
		var cpu, load, disk, rx, tx float64
		var created time.Time
		if rows.Scan(&id, &node, &cpu, &memUsed, &memTotal, &load, &disk, &free, &rx, &tx, &uptime, &created) == nil {
			items = append(items, map[string]any{"id": id, "nodeId": node, "cpuPct": cpu, "memoryUsedMb": memUsed, "memoryTotalMb": memTotal, "load1": load, "diskUsedPct": disk, "diskFreeMb": free, "netRxMb": rx, "netTxMb": tx, "uptimeSeconds": uptime, "createdAt": created})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// latestMetrics returns the newest sample per node, recent alerts and per-account use (admin).
func (s *Server) latestMetrics(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT n.id,n.name,n.status,n.endpoint,COALESCE(m.cpu_pct,0),COALESCE(m.memory_used_mb,0),COALESCE(m.memory_total_mb,0),COALESCE(m.load1,0),COALESCE(m.disk_used_pct,0),COALESCE(m.disk_free_mb,0),COALESCE(m.uptime_seconds,0),m.created_at
		FROM nodes n LEFT JOIN metric_samples m ON m.id=(SELECT id FROM metric_samples x WHERE x.node_id=n.id ORDER BY x.id DESC LIMIT 1) ORDER BY n.id`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var name, status, endpoint string
		var cpu, load, disk float64
		var used, total, free, uptime int64
		var created sql.NullTime
		if rows.Scan(&id, &name, &status, &endpoint, &cpu, &used, &total, &load, &disk, &free, &uptime, &created) == nil {
			items = append(items, map[string]any{"nodeId": id, "name": name, "status": status, "endpoint": endpoint, "cpuPct": cpu, "memoryUsedMb": used, "memoryTotalMb": total, "load1": load, "diskUsedPct": disk, "diskFreeMb": free, "uptimeSeconds": uptime, "sampledAt": created.Time})
		}
	}
	events, _ := s.Store.DB.Query(`SELECT e.id,n.name,e.severity,e.kind,e.message,e.created_at,e.resolved_at FROM monitor_events e JOIN nodes n ON n.id=e.node_id ORDER BY e.id DESC LIMIT 100`)
	eventItems := []map[string]any{}
	if events != nil {
		for events.Next() {
			var id int64
			var name, severity, kind, message string
			var created time.Time
			var resolved sql.NullTime
			if events.Scan(&id, &name, &severity, &kind, &message, &created, &resolved) == nil {
				eventItems = append(eventItems, map[string]any{"id": id, "node": name, "severity": severity, "kind": kind, "message": message, "createdAt": created, "resolvedAt": resolved.Time})
			}
		}
		events.Close()
	}
	accountMetrics := []map[string]any{}
	accountRows, _ := s.Store.DB.Query(`SELECT a.id,a.username,m.uid,m.memory_mb,m.memory_limit_mb,m.cpu_pct,m.ep,m.nproc,m.nproc_max,m.io_read_bps,m.io_write_bps,m.iops,m.created_at
		FROM accounts a JOIN account_metric_samples m ON m.id=(SELECT id FROM account_metric_samples x WHERE x.account_id=a.id ORDER BY x.id DESC LIMIT 1)
		WHERE a.status='active' ORDER BY a.username`)
	if accountRows != nil {
		for accountRows.Next() {
			var id, uid, memory, limit, ep, nproc, nprocMax, readBps, writeBps int64
			var username string
			var cpu, iops float64
			var created time.Time
			if accountRows.Scan(&id, &username, &uid, &memory, &limit, &cpu, &ep, &nproc, &nprocMax, &readBps, &writeBps, &iops, &created) == nil {
				accountMetrics = append(accountMetrics, map[string]any{"accountId": id, "account": username, "uid": uid, "memoryMb": memory, "memoryLimitMb": limit, "cpuPct": cpu,
					"ep": ep, "nproc": nproc, "nprocMax": nprocMax, "ioReadKBs": float64(readBps) / 1024, "ioWriteKBs": float64(writeBps) / 1024, "iops": iops, "sampledAt": created})
			}
		}
		accountRows.Close()
	}
	writeJSON(w, 200, map[string]any{"nodes": items, "events": eventItems, "accountMetrics": accountMetrics})
}

// monitoringSettings reads (GET) or stores the alert thresholds and destinations (admin).
func (s *Server) monitoringSettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		var enabled, retention int
		var disk, memory float64
		var webhook, email string
		_ = s.Store.DB.QueryRow("SELECT enabled,disk_warn_pct,memory_warn_pct,retention_days,alert_webhook,alert_email FROM monitor_settings WHERE id=1").Scan(&enabled, &disk, &memory, &retention, &webhook, &email)
		writeJSON(w, 200, map[string]any{"enabled": enabled != 0, "diskWarnPct": disk, "memoryWarnPct": memory, "retentionDays": retention, "alertWebhook": webhook, "alertEmail": email})
		return
	}
	var body struct {
		Enabled                    bool
		DiskWarnPct, MemoryWarnPct float64
		RetentionDays              int
		AlertWebhook, AlertEmail   string
	}
	if !decode(w, r, &body) {
		return
	}
	if body.RetentionDays < 1 || body.RetentionDays > 365 {
		writeError(w, 400, "validation_failed", "Invalid retention")
		return
	}
	if len(body.AlertWebhook) > 500 || len(body.AlertEmail) > 255 {
		writeError(w, 400, "validation_failed", "Alert destination too long")
		return
	}
	if body.AlertWebhook = strings.TrimSpace(body.AlertWebhook); body.AlertWebhook != "" {
		parsed, err := url.Parse(body.AlertWebhook)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil {
			writeError(w, 400, "invalid_url", "URL must be http(s)://host/path without credentials")
			return
		}
		// The connection itself is checked again (webhooks.Transport): this is only the clear answer.
		if webhooks.LocalTarget(parsed.Hostname()) {
			writeError(w, 400, "local_url", "This address is local or private. Allow it under Tweak settings (Webhooks to local addresses) first.")
			return
		}
	}
	for _, addr := range strings.Split(body.AlertEmail, ",") {
		if addr = strings.TrimSpace(addr); addr != "" && !notify.AddrRE.MatchString(addr) {
			writeError(w, 400, "validation_failed", "Alert e-mail: plain addresses, comma-separated")
			return
		}
	}
	_, _ = s.Store.DB.Exec("UPDATE monitor_settings SET enabled=?,disk_warn_pct=?,memory_warn_pct=?,retention_days=?,alert_webhook=?,alert_email=? WHERE id=1", body.Enabled, body.DiskWarnPct, body.MemoryWarnPct, body.RetentionDays, body.AlertWebhook, body.AlertEmail)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// testMonitoringAlert sends a test alert to the configured destinations.
func (s *Server) testMonitoringAlert(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	metricssched.SendTestAlert(s.Store.DB)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// accountMetrics returns the caller's own CPU and memory samples.
func (s *Server) accountMetrics(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "metrics")
	if !ok {
		return
	}
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours < 1 || hours > 720 {
		hours = 24
	}
	rows, err := s.Store.DB.Query(`SELECT memory_mb,memory_limit_mb,cpu_pct,ep,nproc,nproc_max,io_read_bps,io_write_bps,iops,created_at FROM account_metric_samples WHERE account_id=? AND created_at >= DATE_SUB(UTC_TIMESTAMP(3), INTERVAL `+strconv.Itoa(hours)+` HOUR) ORDER BY id DESC LIMIT 2000`, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var memory, limit, ep, nproc, nprocMax, readBps, writeBps int64
		var cpu, iops float64
		var created time.Time
		if rows.Scan(&memory, &limit, &cpu, &ep, &nproc, &nprocMax, &readBps, &writeBps, &iops, &created) == nil {
			items = append(items, map[string]any{"memoryMb": memory, "memoryLimitMb": limit, "cpuPct": cpu, "ep": ep, "nproc": nproc, "nprocMax": nprocMax,
				"ioReadKBs": float64(readBps) / 1024, "ioWriteKBs": float64(writeBps) / 1024, "ioKBs": float64(readBps+writeBps) / 1024, "iops": iops, "createdAt": created})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// collectMetrics takes a sample now instead of waiting for the scheduler.
func (s *Server) collectMetrics(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if err := metricssched.Collect(s.Store.DB); err != nil {
		writeError(w, 500, "collect_failed", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
