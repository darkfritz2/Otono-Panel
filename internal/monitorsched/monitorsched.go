// Package monitorsched runs the monitor (docs/MONITOR.md): every minute it collects the
// PHP tracer's data of traced sites; every ten minutes it runs the checks (MariaDB,
// site probes, PHP error logs, cron, bots), stores their results and lets the rules
// propose actions into the approval queue. Nothing here changes a site: actions run
// only from the API, after an admin chose or approved them.
package monitorsched

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/agent"
)

// Site is an active site with what the agent operations need.
type Site struct {
	ID, AccountID, NodeID          int64
	Domain, Engine, PHP, DocRoot   string
	Username, Home, Endpoint, Node string
}

// PoolKey names the site's PHP-FPM pool (the agent's site.apply makes the same name).
func (s Site) PoolKey() string { return s.Username + "-" + strings.ReplaceAll(s.Domain, ".", "_") }

// RelDocRoot is the document root below the home ("public_html/x").
func (s Site) RelDocRoot() string {
	return strings.TrimPrefix(s.DocRoot, strings.TrimSuffix(s.Home, "/")+"/")
}

// HtaccessEngine reports whether the site's web server reads .htaccess rewrite rules.
func (s Site) HtaccessEngine() bool { return s.Engine != "nginx" && s.Engine != "openlitespeed" }

const siteCols = `SELECT s.id,s.account_id,s.node_id,s.domain,s.engine,s.php_version,s.document_root,a.username,a.home_dir,n.endpoint,n.name
	FROM sites s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=s.node_id`

const siteSelect = siteCols + ` WHERE s.status='active' AND a.status='active'`

// Sites lists the active sites of active accounts.
func Sites(db *sql.DB) ([]Site, error) {
	rows, err := db.Query(siteSelect + " ORDER BY s.domain")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Site{}
	for rows.Next() {
		var s Site
		if rows.Scan(&s.ID, &s.AccountID, &s.NodeID, &s.Domain, &s.Engine, &s.PHP, &s.DocRoot, &s.Username, &s.Home, &s.Endpoint, &s.Node) == nil {
			out = append(out, s)
		}
	}
	return out, rows.Err()
}

// SiteByID is one active site.
func SiteByID(db *sql.DB, id int64) (Site, error) {
	var s Site
	err := db.QueryRow(siteSelect+" AND s.id=?", id).Scan(&s.ID, &s.AccountID, &s.NodeID, &s.Domain, &s.Engine, &s.PHP, &s.DocRoot, &s.Username, &s.Home, &s.Endpoint, &s.Node)
	if err == sql.ErrNoRows {
		return s, errors.New("no active site with this id")
	}
	return s, err
}

// SiteAnyByID is one site whatever its status (to stop a trace of a suspended site).
func SiteAnyByID(db *sql.DB, id int64) (Site, error) {
	var s Site
	err := db.QueryRow(siteCols+" WHERE s.id=?", id).Scan(&s.ID, &s.AccountID, &s.NodeID, &s.Domain, &s.Engine, &s.PHP, &s.DocRoot, &s.Username, &s.Home, &s.Endpoint, &s.Node)
	if err == sql.ErrNoRows {
		return s, errors.New("no site with this id")
	}
	return s, err
}

// running: one check run at a time (the API's "check now" and the ticker).
var running sync.Mutex

// TraceCollect reads the tracer data of every traced site and stops traces that ended.
func TraceCollect(db *sql.DB) {
	rows, err := db.Query("SELECT site_id FROM php_trace_sites")
	if err != nil {
		return
	}
	ids := []int64{}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		site, err := SiteByID(db, id)
		if err != nil {
			// Suspended or gone: stop the trace where the site still exists (the agent's
			// sweep stops any it misses), and drop the row.
			if old, err := SiteAnyByID(db, id); err == nil {
				_, _ = (agent.Client{}).Call(old.Endpoint, "phptrace.set", map[string]any{"poolKey": old.PoolKey(), "mode": "off"})
			}
			_, _ = db.Exec("DELETE FROM php_trace_sites WHERE site_id=?", id)
			continue
		}
		res, err := (agent.Client{}).Call(site.Endpoint, "phptrace.collect", map[string]any{"poolKey": site.PoolKey()})
		if err != nil {
			continue
		}
		StoreTrace(db, site.ID, res)
		Rerender(db, site.ID, res)
		if active, _ := res["active"].(bool); !active {
			_, _ = db.Exec("DELETE FROM php_trace_sites WHERE site_id=?", id)
		}
	}
	// Rows of removed sites go too (the tables have no foreign key to sites).
	for _, t := range []string{"php_script_stats", "php_trace_samples", "site_probe_samples", "php_trace_sites"} {
		_, _ = db.Exec("DELETE FROM " + t + " WHERE site_id NOT IN (SELECT id FROM sites)")
	}
	_, _ = db.Exec("DELETE FROM php_script_stats WHERE hour < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 14 DAY)")
	_, _ = db.Exec("DELETE FROM php_trace_samples WHERE created_at < DATE_SUB(UTC_TIMESTAMP(3), INTERVAL 7 DAY)")
}

// StoreTrace adds one collect answer to the tables. The agent typed the values; numbers
// are read as numbers again here and strings are capped to the columns.
func StoreTrace(db *sql.DB, siteID int64, res map[string]any) {
	// On LiteSpeed the account writes its own request lines and can make up script names
	// (the agent checks they lie in its home): past 20000 rows a site gets no new scripts,
	// only its known ones are added to.
	// shortcut: a fixed cap per site; a site with that many real scripts loses the new ones.
	rows := 0
	_ = db.QueryRow("SELECT COUNT(*) FROM php_script_stats WHERE site_id=?", siteID).Scan(&rows)
	stats, _ := res["stats"].([]any)
	for _, raw := range stats {
		s, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		hour, _ := s["hour"].(string)
		if _, err := time.Parse("2006-01-02 15:04:05", hour); err != nil {
			continue
		}
		script, _ := s["script"].(string)
		uri, _ := s["sampleUri"].(string)
		if rows >= 20000 {
			// MariaDB sets left to right: sample_uri reads max_ms before it changes.
			_, _ = db.Exec(`UPDATE php_script_stats SET requests=requests+?, errors=errors+?, slow=slow+?, total_ms=total_ms+?,
				sample_uri=IF(?>=max_ms, ?, sample_uri), max_ms=GREATEST(max_ms,?), cpu_ms=cpu_ms+?, max_mem_kb=GREATEST(max_mem_kb,?)
				WHERE site_id=? AND hour=? AND script=?`,
				num(s["requests"]), num(s["errors"]), num(s["slow"]), num(s["totalMs"]), num(s["maxMs"]), clip(uri, 255), num(s["maxMs"]), num(s["cpuMs"]), num(s["maxMemKb"]),
				siteID, hour, clip(script, 255))
			continue
		}
		r, err := db.Exec(`INSERT INTO php_script_stats(site_id,hour,script,requests,errors,slow,total_ms,max_ms,cpu_ms,max_mem_kb,sample_uri) VALUES (?,?,?,?,?,?,?,?,?,?,?)
			ON DUPLICATE KEY UPDATE requests=requests+VALUES(requests), errors=errors+VALUES(errors), slow=slow+VALUES(slow), total_ms=total_ms+VALUES(total_ms),
			sample_uri=IF(VALUES(max_ms)>=max_ms, VALUES(sample_uri), sample_uri), max_ms=GREATEST(max_ms,VALUES(max_ms)), cpu_ms=cpu_ms+VALUES(cpu_ms), max_mem_kb=GREATEST(max_mem_kb,VALUES(max_mem_kb))`,
			siteID, hour, clip(script, 255), num(s["requests"]), num(s["errors"]), num(s["slow"]), num(s["totalMs"]), num(s["maxMs"]), num(s["cpuMs"]), num(s["maxMemKb"]), clip(uri, 255))
		if err == nil {
			if n, _ := r.RowsAffected(); n == 1 { // 1: a new row, 2: an update
				rows++
			}
		}
	}
	samples, _ := res["samples"].([]any)
	for _, raw := range samples {
		s, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		data, _ := json.Marshal(s)
		if len(data) > 4<<20 {
			continue
		}
		uri, _ := s["uri"].(string)
		method, _ := s["method"].(string)
		_, _ = db.Exec("INSERT INTO php_trace_samples(site_id,uri,method,status,duration_ms,cpu_ms,mem_kb,data) VALUES (?,?,?,?,?,?,?,?)",
			siteID, clip(uri, 255), clip(method, 8), num(s["status"]), num(s["ms"]), num(s["cpuMs"]), num(s["memKb"]), string(data))
	}
	if len(samples) > 0 {
		// At most 200 profiles and 100 slow log stacks per site, the oldest go: each kind
		// has its own cap, so a slow site's slow log does not push out the profiles.
		for _, keep := range []struct {
			source string
			n      int
		}{{"", 200}, {"slowlog", 100}} {
			_, _ = db.Exec(`DELETE FROM php_trace_samples WHERE site_id=? AND IFNULL(JSON_VALUE(data,'$.source'),'')=? AND id < (SELECT id FROM (SELECT id FROM php_trace_samples WHERE site_id=? AND IFNULL(JSON_VALUE(data,'$.source'),'')=? ORDER BY id DESC LIMIT 1 OFFSET ?) x)`,
				siteID, keep.source, siteID, keep.source, keep.n-1)
		}
	}
}

// Rerender queues site.apply when the agent says a LiteSpeed vhost must change (a trace
// started, stopped or ended): the vhost names the trace stub (cmd/otono-agent/phptrace.go).
func Rerender(db *sql.DB, siteID int64, res map[string]any) {
	if again, _ := res["rerender"].(bool); again {
		_, _ = db.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('site.apply','queued',?)`, fmt.Sprintf(`{"siteId":%d}`, siteID))
	}
}

func num(v any) int64 {
	f, _ := v.(float64)
	if f < 0 || f > 1e15 {
		return 0
	}
	return int64(f)
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// Checks runs every check on every node and stores the results.
func Checks(db *sql.DB) error {
	if !running.TryLock() {
		return errors.New("a check is already running")
	}
	defer running.Unlock()
	sites, err := Sites(db)
	if err != nil {
		return err
	}
	type node struct {
		endpoint             string
		domains, pools, user []any
		seen                 map[string]bool
	}
	nodes := map[int64]*node{}
	rows, err := db.Query("SELECT id, endpoint FROM nodes WHERE status<>'joining' AND role<>'dns' AND replaced_by IS NULL")
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		var ep string
		if rows.Scan(&id, &ep) == nil {
			nodes[id] = &node{endpoint: ep, seen: map[string]bool{}}
		}
	}
	rows.Close()
	byDomain := map[string]Site{}
	for _, s := range sites {
		n := nodes[s.NodeID]
		if n == nil {
			continue
		}
		byDomain[s.Domain] = s
		n.domains = append(n.domains, s.Domain)
		n.pools = append(n.pools, s.PoolKey())
		if !n.seen[s.Username] {
			n.seen[s.Username] = true
			n.user = append(n.user, s.Username)
		}
	}
	for id, n := range nodes {
		call := func(kind string, extra map[string]any) map[string]any {
			p := map[string]any{"kind": kind}
			for k, v := range extra {
				p[k] = v
			}
			res, err := (agent.Client{}).Call(n.endpoint, "monitor.check", p)
			if err != nil {
				res = map[string]any{"error": err.Error()}
			}
			raw, _ := json.Marshal(res)
			_, _ = db.Exec("INSERT INTO monitor_snapshots(node_id,kind,data) VALUES (?,?,?) ON DUPLICATE KEY UPDATE data=VALUES(data), updated_at=CURRENT_TIMESTAMP(3)", id, kind, string(raw))
			return res
		}
		call("db", nil)
		probes := call("sites", map[string]any{"domains": n.domains})
		list, _ := probes["sites"].([]any)
		for _, raw := range list {
			p, _ := raw.(map[string]any)
			domain, _ := p["domain"].(string)
			site, ok := byDomain[domain]
			if !ok {
				continue
			}
			var ssl any
			if d, ok := p["sslDays"].(float64); ok {
				ssl = int64(d)
			}
			errText, _ := p["error"].(string)
			_, _ = db.Exec("INSERT INTO site_probe_samples(site_id,status,ttfb_ms,ssl_days,error) VALUES (?,?,?,?,?)", site.ID, num(p["status"]), num(p["ttfbMs"]), ssl, clip(errText, 255))
		}
		errs := call("errors", map[string]any{"pools": n.pools})
		call("cron", map[string]any{"users": n.user})
		bots := call("bots", map[string]any{"domains": n.domains})
		propose(db, sites, errs, bots)
	}
	_, _ = db.Exec("DELETE FROM site_probe_samples WHERE created_at < DATE_SUB(UTC_TIMESTAMP(3), INTERVAL 7 DAY)")
	_, _ = db.Exec("DELETE FROM monitor_approvals WHERE status<>'pending' AND created_at < DATE_SUB(UTC_TIMESTAMP(3), INTERVAL 180 DAY)")
	return nil
}

// Rules propose one kind of action each into the approval queue.
var Rules = map[string]string{
	"truncate_logs": "Truncate PHP error logs over 200 MB (keeps the last 2000 lines)",
	"block_bots":    "Block a bot that makes a quarter or more of a site's requests (search engines are never proposed)",
}

// RuleMode is "off" or "approve" (the default).
func RuleMode(db *sql.DB, rule string) string {
	mode := "approve"
	_ = db.QueryRow("SELECT mode FROM monitor_rules WHERE rule=?", rule).Scan(&mode)
	return mode
}

// searchBots are never proposed (the agent refuses to block them too).
var searchBots = map[string]bool{"googlebot": true, "bingbot": true, "adsbot-google": true, "google-inspectiontool": true, "duckduckbot": true, "applebot": true, "yandexbot": true, "baiduspider": true, "googleother": true}

// protectedBot: a search engine or a name that is part of one (the block matches a
// User-Agent substring, so "lebot" would also block Googlebot).
func protectedBot(name string) bool {
	l := strings.ToLower(name)
	if len(l) < 3 {
		return true
	}
	for s := range searchBots {
		if strings.Contains(s, l) || strings.Contains(l, s) {
			return true
		}
	}
	return false
}

func propose(db *sql.DB, sites []Site, errs, bots map[string]any) {
	byPool, byDomain := map[string]Site{}, map[string]Site{}
	for _, s := range sites {
		byPool[s.PoolKey()] = s
		byDomain[s.Domain] = s
	}
	if RuleMode(db, "truncate_logs") == "approve" {
		list, _ := errs["sites"].([]any)
		for _, raw := range list {
			e, _ := raw.(map[string]any)
			pool, _ := e["pool"].(string)
			site, ok := byPool[pool]
			if !ok || num(e["size"]) < 200<<20 {
				continue
			}
			queue(db, "truncate_logs", "truncate:"+pool, fmt.Sprintf("Truncate the PHP error log of %s (%d MB)", site.Domain, num(e["size"])>>20), "truncate_log", map[string]any{"siteId": site.ID})
		}
	}
	if RuleMode(db, "block_bots") == "approve" {
		list, _ := bots["sites"].([]any)
		for _, raw := range list {
			b, _ := raw.(map[string]any)
			domain, _ := b["domain"].(string)
			site, ok := byDomain[domain]
			lines := num(b["lines"])
			if !ok || lines < 1000 || !site.HtaccessEngine() {
				continue
			}
			names, _ := b["botNames"].([]any)
			for _, rn := range names {
				n, _ := rn.(map[string]any)
				name, _ := n["name"].(string)
				if name == "" || protectedBot(name) || num(n["samples"])*4 < lines {
					continue
				}
				queue(db, "block_bots", "bot:"+domain+":"+strings.ToLower(name), fmt.Sprintf("Block %s on %s (%d of %d requests)", name, domain, num(n["samples"]), lines), "block_bot", map[string]any{"siteId": site.ID, "bot": name})
			}
		}
	}
}

// queue adds a proposal unless the same one is pending or was decided in the last 7 days.
func queue(db *sql.DB, rule, key, title, action string, params map[string]any) {
	var n int
	_ = db.QueryRow("SELECT COUNT(*) FROM monitor_approvals WHERE dedupe_key=? AND (status='pending' OR decided_at > DATE_SUB(UTC_TIMESTAMP(3), INTERVAL 7 DAY))", clip(key, 191)).Scan(&n)
	if n > 0 {
		return
	}
	raw, _ := json.Marshal(params)
	_, _ = db.Exec("INSERT INTO monitor_approvals(rule,dedupe_key,title,action,params) VALUES (?,?,?,?,?)", rule, clip(key, 191), clip(title, 255), action, string(raw))
}

// Sweep has every server's agent stop the traces nobody collects any more.
func Sweep(db *sql.DB) {
	rows, err := db.Query("SELECT endpoint FROM nodes WHERE status<>'joining' AND role<>'dns' AND replaced_by IS NULL")
	if err != nil {
		return
	}
	eps := []string{}
	for rows.Next() {
		var ep string
		if rows.Scan(&ep) == nil {
			eps = append(eps, ep)
		}
	}
	rows.Close()
	for _, ep := range eps {
		_, _ = (agent.Client{}).Call(ep, "phptrace.sweep", map[string]any{})
	}
}

// Start runs the tracer collection every minute and the checks every ten minutes.
func Start(ctx context.Context, db *sql.DB) {
	go func() {
		minute := time.NewTicker(time.Minute)
		defer minute.Stop()
		for tick := 0; ; tick++ {
			select {
			case <-ctx.Done():
				return
			case <-minute.C:
				// Collect first: it reads an ended trace's last lines and re-renders a
				// LiteSpeed vhost; the sweep then takes only what nobody collects.
				TraceCollect(db)
				Sweep(db)
				// Checks can take minutes (probes, log tails): they run on their own, so the
				// collection keeps its minute; the running mutex skips an overlapping run.
				if tick%10 == 0 { // the first checks a minute after start
					go func() { _ = Checks(db) }()
				}
			}
		}
	}()
}
