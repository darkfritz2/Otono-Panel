package api

// The points of the charts on the Metrics page (docs/METRICS.md): averages of the samples, so that
// a month of samples is as quick to send and to draw as an hour of them.

import (
	"net/http"
	"strconv"
	"time"
)

// seriesStep is the time one point stands for: 30 to 360 points for any span.
func seriesStep(hours int) int64 {
	switch {
	case hours <= 1:
		return 120
	case hours <= 24:
		return 300
	case hours <= 168:
		return 1800
	}
	return 7200
}

// metricSeries: GET /api/metrics/series?hours= gives {from, to, step, items: {"<node id>": [{t, cpu,
// load, memory, disk, received, sent}]}} (administrators). Times are seconds since 1970. A step without a
// sample is left out: the chart shows a gap. received and sent are KB a second.
func (s *Server) metricSeries(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours < 1 || hours > 720 {
		hours = 24
	}
	step := seriesStep(hours)
	to := time.Now().Unix() / step * step
	from := (time.Now().Unix() - int64(hours)*3600) / step * step
	// The network values count up from the start of the server: a rate is the difference to the sample
	// before. A restart (the count is lower) or a longer silence gives none.
	rows, err := s.Store.DB.Query(`SELECT node_id,at DIV ? * ?,AVG(cpu_pct),AVG(load1),AVG(IF(memory_total_mb>0,100*memory_used_mb/memory_total_mb,0)),AVG(disk_used_pct),
		AVG(IF(net_rx_mb>=rx AND at-before_at BETWEEN 1 AND 600,1024*(net_rx_mb-rx)/(at-before_at),NULL)),
		AVG(IF(net_tx_mb>=tx AND at-before_at BETWEEN 1 AND 600,1024*(net_tx_mb-tx)/(at-before_at),NULL))
		FROM (SELECT node_id,cpu_pct,load1,memory_used_mb,memory_total_mb,disk_used_pct,net_rx_mb,net_tx_mb,
			TIMESTAMPDIFF(SECOND,'1970-01-01',created_at) at,
			LAG(net_rx_mb) OVER w rx,LAG(net_tx_mb) OVER w tx,LAG(TIMESTAMPDIFF(SECOND,'1970-01-01',created_at)) OVER w before_at
			FROM metric_samples WHERE created_at>=? WINDOW w AS (PARTITION BY node_id ORDER BY id)) x
		GROUP BY node_id,at DIV ? ORDER BY node_id,2`, step, step, time.Unix(from, 0).UTC().Format(time.DateTime), step)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	type point struct {
		T        int64    `json:"t"`
		CPU      float64  `json:"cpu"`
		Load     float64  `json:"load"`
		Memory   float64  `json:"memory"`
		Disk     float64  `json:"disk"`
		Received *float64 `json:"received"`
		Sent     *float64 `json:"sent"`
	}
	items := map[int64][]point{}
	for rows.Next() {
		var node int64
		var p point
		if err := rows.Scan(&node, &p.T, &p.CPU, &p.Load, &p.Memory, &p.Disk, &p.Received, &p.Sent); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		items[node] = append(items[node], p)
	}
	if err := rows.Err(); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"from": from, "to": to, "step": step, "items": items})
}

type serverProblem struct {
	Server   string    `json:"server"`
	Severity string    `json:"severity"`
	Message  string    `json:"message"`
	Since    time.Time `json:"since"`
}

// openProblems lists what is wrong on the servers now, for Home: the open monitoring events, and a
// server that does not answer also when monitoring is turned off.
func (s *Server) openProblems() ([]serverProblem, error) {
	rows, err := s.Store.DB.Query(`SELECT name,severity,message,since FROM (SELECT n.name,e.severity,e.message,e.created_at since FROM monitor_events e JOIN nodes n ON n.id=e.node_id WHERE e.resolved_at IS NULL AND n.replaced_by IS NULL
		UNION ALL SELECT n.name,'critical','the server does not answer the panel',COALESCE(n.last_seen_at,UTC_TIMESTAMP(3)) FROM nodes n
		WHERE n.status='offline' AND n.replaced_by IS NULL AND NOT EXISTS (SELECT 1 FROM monitor_events e WHERE e.node_id=n.id AND e.kind='offline' AND e.resolved_at IS NULL)
		) x ORDER BY severity='critical' DESC,since LIMIT 50`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []serverProblem{}
	for rows.Next() {
		var p serverProblem
		if err := rows.Scan(&p.Server, &p.Severity, &p.Message, &p.Since); err != nil {
			return nil, err
		}
		list = append(list, p)
	}
	return list, rows.Err()
}

// serverProblems: GET /api/server/problems, asked by Home every minute (administrators).
func (s *Server) serverProblems(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	list, err := s.openProblems()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	// The panel's own server starts as 'unknown' and only monitoring changes that: it counts unless monitoring found it offline.
	var online, total int
	if err := s.Store.DB.QueryRow("SELECT COALESCE(SUM(status='online' OR is_local=1 AND status<>'offline'),0),COUNT(*) FROM nodes WHERE status<>'joining' AND replaced_by IS NULL").Scan(&online, &total); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": list, "online": online, "servers": total})
}
