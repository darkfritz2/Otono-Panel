package api

// Monitor (docs/MONITOR.md), admin only (/api/monitoring is in adminOnlyPrefixes):
// the PHP tracer, the checks' results with the issues they show, the actions an admin
// can take, and the approval queue of the rules.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"otonopanel/v3/internal/monitorsched"
	"otonopanel/v3/internal/phprt"
	"otonopanel/v3/internal/security"
)

// panelDBUser is the MariaDB user otonod connects as: never killed or limited.
func (s *Server) panelDBUser() string {
	user, _, _ := strings.Cut(s.Cfg.DSN, ":")
	user, _, _ = strings.Cut(user, "@")
	return user
}

// ---- PHP tracer ----------------------------------------------------------------

// traceList: GET /api/monitoring/trace. Sites (for the picker) and running traces with
// their totals since they started.
func (s *Server) traceList(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	sites, err := monitorsched.Sites(s.Store.DB)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	list := []map[string]any{}
	for _, site := range sites {
		list = append(list, map[string]any{"id": site.ID, "domain": site.Domain, "account": site.Username, "php": site.PHP, "engine": site.Engine})
	}
	traces := []map[string]any{}
	rows, err := s.Store.DB.Query(`SELECT t.site_id, s.domain, t.mode, t.threshold_ms, t.until_at, t.created_at,
		(SELECT IFNULL(SUM(requests),0) FROM php_script_stats x WHERE x.site_id=t.site_id AND x.hour >= t.created_at - INTERVAL 1 HOUR),
		(SELECT IFNULL(SUM(errors),0) FROM php_script_stats x WHERE x.site_id=t.site_id AND x.hour >= t.created_at - INTERVAL 1 HOUR),
		(SELECT IFNULL(SUM(slow),0) FROM php_script_stats x WHERE x.site_id=t.site_id AND x.hour >= t.created_at - INTERVAL 1 HOUR)
		FROM php_trace_sites t JOIN sites s ON s.id=t.site_id ORDER BY t.created_at DESC`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var id, threshold, req, errs, slow int64
			var domain, mode string
			var until, created time.Time
			if rows.Scan(&id, &domain, &mode, &threshold, &until, &created, &req, &errs, &slow) == nil {
				traces = append(traces, map[string]any{"siteId": id, "domain": domain, "mode": mode, "thresholdMs": threshold, "until": until, "started": created, "requests": req, "errors": errs, "slow": slow})
			}
		}
	}
	writeJSON(w, 200, map[string]any{"sites": list, "traces": traces})
}

// traceSet: POST /api/monitoring/trace {siteId, mode: off|log|deep, hours, thresholdMs}.
func (s *Server) traceSet(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		SiteID      int64  `json:"siteId"`
		Mode        string `json:"mode"`
		Hours       int    `json:"hours"`
		ThresholdMs int    `json:"thresholdMs"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Mode != "off" && body.Mode != "log" && body.Mode != "deep" {
		writeError(w, 400, "invalid_mode", "mode must be off, log or deep")
		return
	}
	if body.Hours < 1 || body.Hours > 168 {
		body.Hours = 24
	}
	if body.ThresholdMs < 100 || body.ThresholdMs > 60000 {
		body.ThresholdMs = 1000
	}
	site, err := monitorsched.SiteByID(s.Store.DB, body.SiteID)
	if err != nil && body.Mode == "off" {
		site, err = monitorsched.SiteAnyByID(s.Store.DB, body.SiteID) // a suspended site's trace can still be stopped
	}
	if err != nil {
		writeError(w, 404, "not_found", err.Error())
		return
	}
	// LiteSpeed runs lsphp: the agent writes the site's stub and the vhost gets it from a
	// re-render (traceRerender). "litespeed" is an old name of lsws.
	engine := ""
	switch site.Engine {
	case "lsws", "litespeed":
		engine = "lsws"
	case "openlitespeed":
		if phprt.HandlerFor(site.Engine, site.PHP) == phprt.LSPHP { // else its PHP-FPM pool is traced
			engine = "openlitespeed"
		}
	}
	until := time.Now().Add(time.Duration(body.Hours) * time.Hour).UTC()
	if body.Mode == "off" {
		// The last lines of the log are read before the trace goes.
		if res, err := s.Agent.Call(site.Endpoint, "phptrace.collect", map[string]any{"poolKey": site.PoolKey()}); err == nil {
			monitorsched.StoreTrace(s.Store.DB, site.ID, res)
		}
	}
	res, err := s.Agent.Call(site.Endpoint, "phptrace.set", map[string]any{"poolKey": site.PoolKey(), "mode": body.Mode, "untilUnix": until.Unix(), "thresholdMs": body.ThresholdMs, "engine": engine, "version": site.PHP})
	if err != nil {
		writeError(w, 400, "trace_failed", err.Error())
		return
	}
	monitorsched.Rerender(s.Store.DB, site.ID, res)
	u := currentUser(r)
	if body.Mode == "off" {
		_, _ = s.Store.DB.Exec("DELETE FROM php_trace_sites WHERE site_id=?", site.ID)
	} else {
		_, err = s.Store.DB.Exec(`INSERT INTO php_trace_sites(site_id,mode,threshold_ms,until_at,started_by) VALUES (?,?,?,?,?)
			ON DUPLICATE KEY UPDATE mode=VALUES(mode), threshold_ms=VALUES(threshold_ms), until_at=VALUES(until_at), started_by=VALUES(started_by)`,
			site.ID, body.Mode, body.ThresholdMs, until, u.ID)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
	}
	_ = s.Store.Audit(u.ID, u.Username, "monitor.trace", "site", security.Itoa(site.ID), map[string]any{"domain": site.Domain, "mode": body.Mode, "hours": body.Hours, "thresholdMs": body.ThresholdMs})
	warning, _ := res["warning"].(string)
	writeJSON(w, 200, map[string]any{"mode": body.Mode, "until": until, "warning": warning})
}

// traceSite: GET /api/monitoring/trace/{id}?hours=24. The scripts of one site by total
// time, the hourly totals and the profiled slow requests (without their stacks).
func (s *Server) traceSite(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid site")
		return
	}
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours < 1 || hours > 336 {
		hours = 24
	}
	since := time.Now().UTC().Add(-time.Duration(hours) * time.Hour).Truncate(time.Hour)
	scripts := []map[string]any{}
	rows, err := s.Store.DB.Query(`SELECT script, SUM(requests), SUM(errors), SUM(slow), SUM(total_ms), MAX(max_ms), SUM(cpu_ms), MAX(max_mem_kb),
		SUBSTRING_INDEX(GROUP_CONCAT(sample_uri ORDER BY max_ms DESC SEPARATOR '\n'), '\n', 1)
		FROM php_script_stats WHERE site_id=? AND hour>=? GROUP BY script ORDER BY SUM(total_ms) DESC LIMIT 200`, id, since)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	for rows.Next() {
		var script, uri string
		var req, errs, slow, total, maxMs, cpu, mem int64
		if rows.Scan(&script, &req, &errs, &slow, &total, &maxMs, &cpu, &mem, &uri) == nil {
			avg := int64(0)
			if req > 0 {
				avg = total / req
			}
			scripts = append(scripts, map[string]any{"script": script, "requests": req, "errors": errs, "slow": slow, "totalMs": total, "avgMs": avg, "maxMs": maxMs, "cpuMs": cpu, "maxMemKb": mem, "sampleUri": uri})
		}
	}
	rows.Close()
	hourly := []map[string]any{}
	if hrows, err := s.Store.DB.Query(`SELECT hour, SUM(requests), SUM(errors), SUM(slow), SUM(total_ms), SUM(cpu_ms) FROM php_script_stats WHERE site_id=? AND hour>=? GROUP BY hour ORDER BY hour`, id, since); err == nil {
		for hrows.Next() {
			var hour time.Time
			var req, errs, slow, total, cpu int64
			if hrows.Scan(&hour, &req, &errs, &slow, &total, &cpu) == nil {
				hourly = append(hourly, map[string]any{"hour": hour, "requests": req, "errors": errs, "slow": slow, "totalMs": total, "cpuMs": cpu})
			}
		}
		hrows.Close()
	}
	// The slowest profiles, then the newest slow log stacks: those carry the threshold as
	// their time, so one list sorted by time would drop them.
	samples := []map[string]any{}
	for _, q := range []string{
		`SELECT id, created_at, uri, method, status, duration_ms, cpu_ms, mem_kb, '' FROM php_trace_samples WHERE site_id=? AND created_at>=? AND IFNULL(JSON_VALUE(data,'$.source'),'')<>'slowlog' ORDER BY duration_ms DESC LIMIT 100`,
		`SELECT id, created_at, uri, method, status, duration_ms, cpu_ms, mem_kb, 'slowlog' FROM php_trace_samples WHERE site_id=? AND created_at>=? AND JSON_VALUE(data,'$.source')='slowlog' ORDER BY id DESC LIMIT 50`,
	} {
		srows, err := s.Store.DB.Query(q, id, since)
		if err != nil {
			continue
		}
		for srows.Next() {
			var sid, status, ms, cpu, mem int64
			var at time.Time
			var uri, method, source string
			if srows.Scan(&sid, &at, &uri, &method, &status, &ms, &cpu, &mem, &source) == nil {
				samples = append(samples, map[string]any{"id": sid, "at": at, "uri": uri, "method": method, "status": status, "ms": ms, "cpuMs": cpu, "memKb": mem, "source": source})
			}
		}
		srows.Close()
	}
	writeJSON(w, 200, map[string]any{"scripts": scripts, "hourly": hourly, "samples": samples, "summary": traceSummary(s.Store.DB, id, since)})
}

// traceCount is one name with its sample count in a stored sample.
type traceCount struct {
	Name    string `json:"name"`
	Samples int64  `json:"samples"`
}

// traceSummary adds up the profiled samples: time per wait kind and per component.
func traceSummary(db *sql.DB, siteID int64, since time.Time) map[string]any {
	waits, comps := map[string]int64{}, map[string]int64{}
	rows, err := db.Query("SELECT data FROM php_trace_samples WHERE site_id=? AND created_at>=? AND IFNULL(JSON_VALUE(data,'$.source'),'')<>'slowlog' ORDER BY id DESC LIMIT 300", siteID, since)
	if err != nil {
		return map[string]any{}
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		var d struct {
			Waits      []traceCount `json:"waits"`
			Components []traceCount `json:"components"`
			Source     string       `json:"source"`
		}
		if rows.Scan(&raw) != nil || json.Unmarshal([]byte(raw), &d) != nil || d.Source == "slowlog" { // a slow log stack is a moment, not 10 ms samples
			continue
		}
		for _, x := range d.Waits {
			waits[x.Name] += x.Samples
		}
		for _, x := range d.Components {
			comps[x.Name] += x.Samples
		}
	}
	return map[string]any{"waits": sortedCounts(waits, 10), "components": sortedCounts(comps, 20)}
}

func sortedCounts(m map[string]int64, n int) []map[string]any {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return m[keys[i]] > m[keys[j]] })
	if len(keys) > n {
		keys = keys[:n]
	}
	out := []map[string]any{}
	for _, k := range keys {
		out = append(out, map[string]any{"name": k, "samples": m[k]})
	}
	return out
}

// traceSample: GET /api/monitoring/trace/samples/{id}. One profiled request with its stacks.
func (s *Server) traceSample(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid sample")
		return
	}
	var raw string
	var siteID int64
	if err := s.Store.DB.QueryRow("SELECT site_id, data FROM php_trace_samples WHERE id=?", id).Scan(&siteID, &raw); err != nil {
		writeError(w, 404, "not_found", "No such sample")
		return
	}
	var data map[string]any
	_ = json.Unmarshal([]byte(raw), &data)
	writeJSON(w, 200, map[string]any{"siteId": siteID, "sample": data})
}

// traceStatus: GET /api/monitoring/trace/status. Per node and PHP version: Excimer loaded.
func (s *Server) traceStatus(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query("SELECT id, name, endpoint FROM nodes WHERE status<>'joining' AND role<>'dns' AND replaced_by IS NULL ORDER BY id")
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	type node struct {
		id       int64
		name, ep string
	}
	nodes := []node{}
	for rows.Next() {
		var n node
		if rows.Scan(&n.id, &n.name, &n.ep) == nil {
			nodes = append(nodes, n)
		}
	}
	rows.Close()
	out := []map[string]any{}
	for _, n := range nodes {
		item := map[string]any{"nodeId": n.id, "node": n.name, "versions": []any{}}
		if res, err := s.Agent.Call(n.ep, "phptrace.status", map[string]any{}); err != nil {
			item["error"] = err.Error()
		} else {
			item["versions"] = res["versions"]
		}
		out = append(out, item)
	}
	writeJSON(w, 200, map[string]any{"nodes": out})
}

var phpVersionRE = regexp.MustCompile(`^[78]\.[0-9]$`)

// traceInstall: POST /api/monitoring/trace/install {nodeId, version}. Installs Excimer
// for one Remi PHP version and restarts that version's PHP-FPM masters.
func (s *Server) traceInstall(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		NodeID  int64  `json:"nodeId"`
		Version string `json:"version"`
		Handler string `json:"handler"` // "fpm" (default) or "lsphp"
	}
	if !decode(w, r, &body) {
		return
	}
	if !phpVersionRE.MatchString(body.Version) {
		writeError(w, 400, "invalid_version", "Invalid PHP version")
		return
	}
	var ep string
	if err := s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=?", body.NodeID).Scan(&ep); err != nil {
		writeError(w, 404, "not_found", "No such server")
		return
	}
	if body.Handler != "lsphp" {
		body.Handler = "fpm"
	}
	res, err := s.Agent.Call(ep, "phptrace.install", map[string]any{"version": body.Version, "handler": body.Handler})
	u := currentUser(r)
	meta := map[string]any{"version": body.Version, "handler": body.Handler}
	if err != nil {
		meta["error"] = err.Error()
	}
	_ = s.Store.Audit(u.ID, u.Username, "monitor.trace.install", "node", security.Itoa(body.NodeID), meta)
	if err != nil {
		writeError(w, 400, "install_failed", err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// ---- Checks, issues and actions ----------------------------------------------

// monitorOverview: GET /api/monitoring/monitor. The latest results of every check, the
// latest probe per site, the issues they show with a health score, and the queue.
func (s *Server) monitorOverview(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	db := s.Store.DB
	updated := map[string]time.Time{}
	rows, err := db.Query("SELECT n.name, m.kind, m.data, m.updated_at FROM monitor_snapshots m JOIN nodes n ON n.id=m.node_id ORDER BY n.id")
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	nodes := map[string]map[string]any{}
	for rows.Next() {
		var node, kind, raw string
		var at time.Time
		if rows.Scan(&node, &kind, &raw, &at) != nil {
			continue
		}
		var data map[string]any
		_ = json.Unmarshal([]byte(raw), &data)
		if nodes[node] == nil {
			nodes[node] = map[string]any{}
		}
		nodes[node][kind] = data
		if at.After(updated[kind]) {
			updated[kind] = at
		}
	}
	rows.Close()
	nodeIDs := map[string]int64{}
	if nrows, err := db.Query("SELECT id, name FROM nodes"); err == nil {
		for nrows.Next() {
			var id int64
			var name string
			if nrows.Scan(&id, &name) == nil {
				nodeIDs[name] = id
			}
		}
		nrows.Close()
	}
	sites, _ := monitorsched.Sites(db)
	probes := map[int64]map[string]any{}
	if prow, err := db.Query(`SELECT p.site_id, p.status, p.ttfb_ms, p.ssl_days, p.error, p.created_at,
		(SELECT ROUND(AVG(ttfb_ms)) FROM site_probe_samples x WHERE x.site_id=p.site_id AND x.created_at > UTC_TIMESTAMP(3) - INTERVAL 24 HOUR AND x.status BETWEEN 200 AND 399),
		(SELECT COUNT(*) FROM site_probe_samples x WHERE x.site_id=p.site_id AND x.created_at > UTC_TIMESTAMP(3) - INTERVAL 24 HOUR AND (x.status=0 OR x.status>=500))
		FROM site_probe_samples p JOIN (SELECT site_id, MAX(created_at) m FROM site_probe_samples GROUP BY site_id) l ON l.site_id=p.site_id AND l.m=p.created_at`); err == nil {
		for prow.Next() {
			var id, status, ttfb, fails int64
			var ssl, avg sql.NullInt64
			var errText string
			var at time.Time
			if prow.Scan(&id, &status, &ttfb, &ssl, &errText, &at, &avg, &fails) == nil {
				p := map[string]any{"status": status, "ttfbMs": ttfb, "error": errText, "at": at, "avgTtfbMs": avg.Int64, "failures24h": fails}
				if ssl.Valid {
					p["sslDays"] = ssl.Int64
				}
				probes[id] = p
			}
		}
		prow.Close()
	}
	siteList := []map[string]any{}
	for _, site := range sites {
		item := map[string]any{"id": site.ID, "accountId": site.AccountID, "domain": site.Domain, "account": site.Username, "node": site.Node, "engine": site.Engine, "php": site.PHP, "pool": site.PoolKey(), "htaccess": site.HtaccessEngine()}
		if p, ok := probes[site.ID]; ok {
			item["probe"] = p
		}
		siteList = append(siteList, item)
	}
	approvals := []map[string]any{}
	if arow, err := db.Query("SELECT id, rule, title, action, status, result, created_at, decided_at FROM monitor_approvals ORDER BY (status='pending') DESC, id DESC LIMIT 100"); err == nil {
		for arow.Next() {
			var id int64
			var rule, title, action, status, result string
			var created time.Time
			var decided sql.NullTime
			if arow.Scan(&id, &rule, &title, &action, &status, &result, &created, &decided) == nil {
				a := map[string]any{"id": id, "rule": rule, "title": title, "action": action, "status": status, "result": result, "created": created}
				if decided.Valid {
					a["decided"] = decided.Time
				}
				approvals = append(approvals, a)
			}
		}
		arow.Close()
	}
	rules := []map[string]any{}
	for name, desc := range monitorsched.Rules {
		rules = append(rules, map[string]any{"rule": name, "description": desc, "mode": monitorsched.RuleMode(db, name)})
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i]["rule"].(string) < rules[j]["rule"].(string) })
	issues := monitorIssues(db, nodes, siteList)
	score := 100
	for _, is := range issues {
		switch is["severity"] {
		case "critical":
			score -= 15
		case "warning":
			score -= 5
		default:
			score--
		}
	}
	if score < 0 {
		score = 0
	}
	writeJSON(w, 200, map[string]any{"nodes": nodes, "nodeIds": nodeIDs, "updated": updated, "sites": siteList, "issues": issues, "score": score, "approvals": approvals, "rules": rules})
}

// monitorIssues turns the latest results into a list of problems, worst first.
func monitorIssues(db *sql.DB, nodes map[string]map[string]any, sites []map[string]any) []map[string]any {
	issues := []map[string]any{}
	add := func(sev, area, title, detail string) {
		issues = append(issues, map[string]any{"severity": sev, "area": area, "title": title, "detail": detail})
	}
	// Server: the newest metric sample of each node.
	if rows, err := db.Query(`SELECT n.name, m.cpu_pct, m.memory_used_mb, m.memory_total_mb, m.disk_used_pct FROM nodes n
		JOIN metric_samples m ON m.id=(SELECT id FROM metric_samples x WHERE x.node_id=n.id ORDER BY x.id DESC LIMIT 1)`); err == nil {
		for rows.Next() {
			var name string
			var cpu, disk float64
			var used, total int64
			if rows.Scan(&name, &cpu, &used, &total, &disk) != nil {
				continue
			}
			if total > 0 && used*100/total >= 92 {
				add("critical", "server", name+": memory almost full", strconv.FormatInt(used*100/total, 10)+"% used")
			}
			if disk >= 90 {
				add("critical", "server", name+": disk almost full", strconv.FormatFloat(disk, 'f', 0, 64)+"% used")
			} else if disk >= 80 {
				add("warning", "server", name+": disk filling up", strconv.FormatFloat(disk, 'f', 0, 64)+"% used")
			}
			if cpu >= 90 {
				add("warning", "server", name+": CPU busy", strconv.FormatFloat(cpu, 'f', 0, 64)+"% CPU")
			}
		}
		rows.Close()
	}
	for _, site := range sites {
		p, ok := site["probe"].(map[string]any)
		if !ok {
			continue
		}
		d, _ := site["domain"].(string)
		status, _ := p["status"].(int64)
		errText, _ := p["error"].(string)
		switch {
		case status == 0:
			add("critical", "sites", d+" does not answer", errText)
		case status >= 500:
			add("critical", "sites", d+" answers "+strconv.FormatInt(status, 10), "server error on the home page")
		case status >= 400:
			add("warning", "sites", d+" answers "+strconv.FormatInt(status, 10), "the home page is refused or missing")
		}
		if t, _ := p["ttfbMs"].(int64); t > 3000 {
			add("critical", "sites", d+" is very slow", strconv.FormatInt(t, 10)+" ms to the first byte")
		} else if t > 1200 {
			add("warning", "sites", d+" is slow", strconv.FormatInt(t, 10)+" ms to the first byte")
		}
		if days, ok := p["sslDays"].(int64); ok {
			if days < 7 {
				add("critical", "ssl", d+": certificate ends in "+strconv.FormatInt(days, 10)+" days", "")
			} else if days < 20 {
				add("warning", "ssl", d+": certificate ends in "+strconv.FormatInt(days, 10)+" days", "")
			}
		}
	}
	for name, n := range nodes {
		if dbs, ok := n["db"].(map[string]any); ok {
			for _, raw := range asList(dbs["running"]) {
				q, _ := raw.(map[string]any)
				if sec := num64(q["seconds"]); sec >= 30 {
					add("critical", "database", name+": a query has run for "+strconv.FormatInt(sec, 10)+" s", strOf(q["user"])+" on "+strOf(q["db"]))
				} else if sec >= 3 {
					add("warning", "database", name+": slow query running ("+strconv.FormatInt(sec, 10)+" s)", strOf(q["user"])+" on "+strOf(q["db"]))
				}
			}
			for _, raw := range asList(dbs["lockWaits"]) {
				q, _ := raw.(map[string]any)
				add("critical", "database", name+": a query waits for a lock", "thread "+strconv.FormatInt(num64(q["waitingId"]), 10)+" waits on "+strconv.FormatInt(num64(q["blockingId"]), 10))
			}
			for _, raw := range asList(dbs["idleTransactions"]) {
				q, _ := raw.(map[string]any)
				if num64(q["seconds"]) >= 300 {
					add("warning", "database", name+": a transaction is left open", strOf(q["user"])+", "+strconv.FormatInt(num64(q["seconds"]), 10)+" s")
				}
			}
			st, _ := dbs["status"].(map[string]any)
			vars, _ := dbs["variables"].(map[string]any)
			maxc, _ := strconv.Atoi(strOf(vars["max_connections"]))
			used, _ := strconv.Atoi(strOf(st["Max_used_connections"]))
			if maxc > 0 && used*100 >= maxc*90 {
				add("warning", "database", name+": connections near the limit", strconv.Itoa(used)+" of "+strconv.Itoa(maxc)+" used at the peak")
			}
		}
		if errs, ok := n["errors"].(map[string]any); ok {
			for _, raw := range asList(errs["sites"]) {
				e, _ := raw.(map[string]any)
				if num64(e["size"]) > 100<<20 {
					add("warning", "php", strOf(e["pool"])+": PHP error log is "+strconv.FormatInt(num64(e["size"])>>20, 10)+" MB", "")
				}
				for _, g := range asList(e["groups"]) {
					gm, _ := g.(map[string]any)
					lv := strings.ToLower(strOf(gm["level"]))
					if strings.Contains(lv, "fatal") || strings.Contains(lv, "parse") {
						add("critical", "php", strOf(e["pool"])+": "+strOf(gm["level"])+" ("+strconv.FormatInt(num64(gm["count"]), 10)+"×)", strOf(gm["message"]))
					}
				}
			}
		}
		if cron, ok := n["cron"].(map[string]any); ok {
			for _, raw := range asList(cron["issues"]) {
				c, _ := raw.(map[string]any)
				add("info", "cron", strOf(c["user"])+": cron line "+strconv.FormatInt(num64(c["line"]), 10), strOf(c["text"]))
			}
		}
		if bots, ok := n["bots"].(map[string]any); ok {
			for _, raw := range asList(bots["sites"]) {
				b, _ := raw.(map[string]any)
				if lines := num64(b["lines"]); lines >= 500 && num64(b["bots"])*100 >= lines*45 {
					add("warning", "bots", strOf(b["domain"])+": bots make "+strconv.FormatInt(num64(b["bots"])*100/lines, 10)+"% of requests", "")
				}
			}
		}
	}
	rank := map[string]int{"critical": 0, "warning": 1, "info": 2}
	sort.SliceStable(issues, func(i, j int) bool {
		return rank[issues[i]["severity"].(string)] < rank[issues[j]["severity"].(string)]
	})
	if len(issues) > 300 {
		issues = issues[:300]
	}
	return issues
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func strOf(v any) string {
	s, _ := v.(string)
	return s
}

func num64(v any) int64 {
	f, _ := v.(float64)
	return int64(f)
}

// monitorRefresh: POST /api/monitoring/monitor/refresh. Runs the checks now.
func (s *Server) monitorRefresh(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if err := monitorsched.Checks(s.Store.DB); err != nil {
		writeError(w, 409, "busy", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// monitorDisk: GET /api/monitoring/monitor/disk?accountId=. Largest folders and files.
func (s *Server) monitorDisk(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, _ := strconv.ParseInt(r.URL.Query().Get("accountId"), 10, 64)
	var username, ep string
	if err := s.Store.DB.QueryRow("SELECT a.username, n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?", id).Scan(&username, &ep); err != nil {
		writeError(w, 404, "not_found", "No such account")
		return
	}
	res, err := s.Agent.Call(ep, "monitor.check", map[string]any{"kind": "disk", "user": username})
	if err != nil {
		writeError(w, 400, "check_failed", err.Error())
		return
	}
	writeJSON(w, 200, res)
}

var monitorActionRE = regexp.MustCompile(`^[a-z_]{1,32}$`)

// monitorActionHTTP: POST /api/monitoring/monitor/action {action, params}.
func (s *Server) monitorActionHTTP(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		Action string         `json:"action"`
		Params map[string]any `json:"params"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !monitorActionRE.MatchString(body.Action) {
		writeError(w, 400, "invalid_action", "Unknown action")
		return
	}
	res, err := s.runMonitorAction(body.Action, body.Params)
	u := currentUser(r)
	meta := map[string]any{"params": body.Params}
	if err != nil {
		meta["error"] = err.Error()
	}
	_ = s.Store.Audit(u.ID, u.Username, "monitor.action."+body.Action, "monitor", "", meta)
	if err != nil {
		writeError(w, 400, "action_failed", err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// runMonitorAction checks the parameters against the panel's own records and calls the
// agent. Used by a manual action and by an approved proposal.
func (s *Server) runMonitorAction(action string, p map[string]any) (map[string]any, error) {
	db := s.Store.DB
	idOf := func(key string) int64 {
		f, _ := p[key].(float64)
		return int64(f)
	}
	nodeEndpoint := func() (string, error) {
		var ep string
		if err := db.QueryRow("SELECT endpoint FROM nodes WHERE id=?", idOf("nodeId")).Scan(&ep); err != nil {
			return "", errors.New("no such server")
		}
		return ep, nil
	}
	switch action {
	case "kill_query":
		ep, err := nodeEndpoint()
		if err != nil {
			return nil, err
		}
		return s.Agent.Call(ep, "monitor.action", map[string]any{"action": "kill_query", "id": idOf("id"), "panelUser": s.panelDBUser()})
	case "statement_limit":
		dbUser, _ := p["dbUser"].(string)
		var ep string
		err := db.QueryRow(`SELECT n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id IN
			(SELECT account_id FROM account_databases WHERE username=? UNION SELECT account_id FROM account_database_users WHERE username=?) LIMIT 1`, dbUser, dbUser).Scan(&ep)
		if err != nil {
			return nil, errors.New("this database user does not belong to an account")
		}
		return s.Agent.Call(ep, "monitor.action", map[string]any{"action": "statement_limit", "dbUser": dbUser, "seconds": idOf("seconds"), "panelUser": s.panelDBUser()})
	case "block_bot", "unblock_bot", "create_robots":
		site, err := monitorsched.SiteByID(db, idOf("siteId"))
		if err != nil {
			return nil, err
		}
		if action != "create_robots" && !site.HtaccessEngine() {
			return nil, errors.New("this site's web server does not read .htaccess")
		}
		bot, _ := p["bot"].(string)
		return s.Agent.Call(site.Endpoint, "monitor.action", map[string]any{"action": action, "username": site.Username, "homeDir": site.Home, "docroot": site.RelDocRoot(), "bot": bot, "domain": site.Domain})
	case "truncate_log":
		site, err := monitorsched.SiteByID(db, idOf("siteId"))
		if err != nil {
			return nil, err
		}
		return s.Agent.Call(site.Endpoint, "monitor.action", map[string]any{"action": "truncate_log", "poolKey": site.PoolKey()})
	case "perfschema":
		ep, err := nodeEndpoint()
		if err != nil {
			return nil, err
		}
		enable, _ := p["enable"].(bool)
		return s.Agent.Call(ep, "monitor.action", map[string]any{"action": "perfschema", "enable": enable})
	}
	return nil, errors.New("unknown action")
}

// monitorApproval: POST /api/monitoring/approvals/{id} {approve}. Approving runs the
// proposed action now; rejecting keeps the same proposal away for 7 days.
func (s *Server) monitorApproval(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid proposal")
		return
	}
	var body struct {
		Approve bool `json:"approve"`
	}
	if !decode(w, r, &body) {
		return
	}
	u := currentUser(r)
	// Claim the row first, so two clicks cannot run the action twice.
	res, err := s.Store.DB.Exec("UPDATE monitor_approvals SET status='running', decided_by=?, decided_at=UTC_TIMESTAMP(3) WHERE id=? AND status='pending'", u.ID, id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, 409, "not_pending", "This proposal was already decided")
		return
	}
	var action, raw string
	_ = s.Store.DB.QueryRow("SELECT action, params FROM monitor_approvals WHERE id=?", id).Scan(&action, &raw)
	if !body.Approve {
		_, _ = s.Store.DB.Exec("UPDATE monitor_approvals SET status='rejected' WHERE id=?", id)
		_ = s.Store.Audit(u.ID, u.Username, "monitor.approval.reject", "monitor", security.Itoa(id), map[string]any{"action": action})
		writeJSON(w, 200, map[string]any{"status": "rejected"})
		return
	}
	var params map[string]any
	_ = json.Unmarshal([]byte(raw), &params)
	out, err := s.runMonitorAction(action, params)
	status, result := "done", "done"
	if err != nil {
		status, result = "failed", err.Error()
	}
	if len(result) > 500 {
		result = result[:500]
	}
	_, _ = s.Store.DB.Exec("UPDATE monitor_approvals SET status=?, result=? WHERE id=?", status, result, id)
	_ = s.Store.Audit(u.ID, u.Username, "monitor.approval.approve", "monitor", security.Itoa(id), map[string]any{"action": action, "params": params, "result": result})
	if err != nil {
		writeError(w, 400, "action_failed", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"status": status, "result": out})
}

// monitorRule: POST /api/monitoring/rules {rule, mode: off|approve}.
func (s *Server) monitorRule(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		Rule string `json:"rule"`
		Mode string `json:"mode"`
	}
	if !decode(w, r, &body) {
		return
	}
	if _, ok := monitorsched.Rules[body.Rule]; !ok || (body.Mode != "off" && body.Mode != "approve") {
		writeError(w, 400, "invalid_rule", "Unknown rule or mode")
		return
	}
	if _, err := s.Store.DB.Exec("INSERT INTO monitor_rules(rule,mode) VALUES (?,?) ON DUPLICATE KEY UPDATE mode=VALUES(mode)", body.Rule, body.Mode); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if body.Mode == "off" {
		_, _ = s.Store.DB.Exec("UPDATE monitor_approvals SET status='dismissed', decided_at=UTC_TIMESTAMP(3) WHERE rule=? AND status='pending'", body.Rule)
	}
	u := currentUser(r)
	_ = s.Store.Audit(u.ID, u.Username, "monitor.rule", "monitor", body.Rule, map[string]any{"mode": body.Mode})
	writeJSON(w, 200, map[string]any{"rule": body.Rule, "mode": body.Mode})
}
