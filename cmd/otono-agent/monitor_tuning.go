package main

import (
	"fmt"
	"strconv"
)

// MariaDB configuration advice for the monitor (docs/MONITOR.md). Read-only by design: the
// monitor never changes a setting; an admin applies advice on the MariaDB tuning page
// (mariadbTuning) or in my.cnf. The rules are our own, from SHOW GLOBAL STATUS / VARIABLES,
// the data size per engine and the server's memory.

// tuningMinUptime: counters since the last restart say little before a day of traffic, so
// ratio rules wait for it (size rules do not).
const tuningMinUptime = 86400

type tuningAdvice struct {
	Severity string `json:"severity"` // "warning" or "info"
	Setting  string `json:"setting"`
	Current  string `json:"current"`
	Suggest  string `json:"suggest"`
	Why      string `json:"why"`
}

// monitorTuning returns the advice and the uptime it is based on.
func monitorTuning() map[string]any {
	status, vars := map[string]int64{}, map[string]string{}
	if rows, err := mysqlRows("SHOW GLOBAL STATUS"); err == nil {
		for _, r := range rows {
			if len(r) == 2 {
				if n, err := strconv.ParseInt(r[1], 10, 64); err == nil {
					status[r[0]] = n
				}
			}
		}
	}
	if rows, err := mysqlRows("SHOW GLOBAL VARIABLES"); err == nil {
		for _, r := range rows {
			if len(r) == 2 {
				vars[r[0]] = r[1]
			}
		}
	}
	data := map[string]int64{} // engine -> data+index bytes; "MyISAM-index" -> index bytes
	if rows, err := mysqlRows(`SELECT ENGINE, SUM(DATA_LENGTH+INDEX_LENGTH), SUM(INDEX_LENGTH) FROM information_schema.TABLES WHERE TABLE_SCHEMA NOT IN ('mysql','information_schema','performance_schema','sys') AND ENGINE IS NOT NULL GROUP BY ENGINE`); err == nil {
		for _, r := range rows {
			if len(r) == 3 {
				all, _ := strconv.ParseInt(r[1], 10, 64)
				idx, _ := strconv.ParseInt(r[2], 10, 64)
				data[r[0]] = all
				if r[0] == "MyISAM" {
					data["MyISAM-index"] = idx
				}
			}
		}
	}
	_, ramMB := readMemory()
	return map[string]any{"uptime": status["Uptime"], "settled": status["Uptime"] >= tuningMinUptime, "advice": tuningRules(status, vars, data, int64(ramMB)<<20)}
}

// tuningRules is the rule set, apart from the queries so a test can feed it numbers.
func tuningRules(status map[string]int64, vars map[string]string, data map[string]int64, ram int64) []tuningAdvice {
	v := func(name string) int64 { n, _ := strconv.ParseInt(vars[name], 10, 64); return n }
	ratio := func(a, b int64) float64 {
		if b <= 0 {
			return 0
		}
		return float64(a) / float64(b)
	}
	mb := humanBytes
	out := []tuningAdvice{}
	add := func(sev, setting, current, suggest, why string) {
		out = append(out, tuningAdvice{sev, setting, current, suggest, why})
	}
	settled := status["Uptime"] >= tuningMinUptime

	// Memory: the buffer pool against the InnoDB data and the server's RAM.
	bp, innodb := v("innodb_buffer_pool_size"), data["InnoDB"]
	want := innodb + innodb/4
	if ram > 0 {
		want = min(want, ram/2)
	}
	want = max((want+64<<20-1)/(64<<20)*(64<<20), 128<<20) // whole 64 MB steps, 128 MB floor
	if ram > 0 && innodb > 0 && bp < innodb && bp < want {
		add("warning", "innodb_buffer_pool_size", mb(bp), mb(want), fmt.Sprintf("InnoDB data and indexes are %s; a pool smaller than that reads from disk. Keep it under half of the RAM (%s) on a shared server.", mb(innodb), mb(ram)))
	} else if bp > 2*innodb && bp-want >= 128<<20 {
		add("info", "innodb_buffer_pool_size", mb(bp), mb(want), fmt.Sprintf("The pool is more than twice the InnoDB data (%s); the rest is better left to PHP and the page cache.", mb(innodb)))
	}
	perConn := v("sort_buffer_size") + v("read_buffer_size") + v("read_rnd_buffer_size") + v("join_buffer_size") + v("thread_stack") + v("binlog_cache_size")
	tmp := min(v("tmp_table_size"), v("max_heap_table_size"))
	global := bp + v("key_buffer_size") + v("aria_pagecache_buffer_size") + v("query_cache_size") + v("innodb_log_buffer_size")
	if used := status["Max_used_connections"]; ram > 0 && used > 0 {
		// Every connection at once with a full in-memory temporary table: the worst case.
		if peak := global + used*(perConn+tmp); peak > ram*7/10 {
			add("warning", "max_connections", vars["max_connections"], "lower, or smaller per-connection buffers", fmt.Sprintf("With the %d connections seen at the busiest moment the server can take %s, %.0f%% of the RAM; PHP and the web server need the rest.", used, mb(peak), 100*ratio(peak, ram)))
		}
	}
	if my := data["MyISAM-index"]; my == 0 && v("key_buffer_size") > 64<<20 {
		add("info", "key_buffer_size", mb(v("key_buffer_size")), "16 MB", "No MyISAM tables hold data; this memory sits unused.")
	} else if my > v("key_buffer_size") && settled && ratio(status["Key_reads"], status["Key_read_requests"]) > 0.01 {
		add("warning", "key_buffer_size", mb(v("key_buffer_size")), mb(min(my, max(ram/8, 16<<20))), fmt.Sprintf("MyISAM indexes are %s and %.1f%% of index reads go to disk.", mb(my), 100*ratio(status["Key_reads"], status["Key_read_requests"])))
	}
	if v("query_cache_size") > 0 && vars["query_cache_type"] != "OFF" {
		add("info", "query_cache_type", vars["query_cache_type"], "OFF, and query_cache_size 0", "The query cache serialises writes behind one lock; with more than a few connections it costs more than it saves.")
	}
	if vars["innodb_file_per_table"] == "OFF" {
		add("warning", "innodb_file_per_table", "OFF", "ON", "Without it every table lives in one shared file that never shrinks after a DROP.")
	}
	if vars["slow_query_log"] == "OFF" {
		add("info", "slow_query_log", "OFF", "1, with long_query_time 2", "The slow log names the queries to look at first; it costs almost nothing.")
	}

	// Ratios from the counters: only after a day of uptime.
	if !settled {
		return out
	}
	if r := ratio(status["Innodb_buffer_pool_reads"], status["Innodb_buffer_pool_read_requests"]); r > 0.01 && (ram == 0 || bp < ram/2) {
		add("warning", "innodb_buffer_pool_size", mb(bp), "larger, up to "+mb(want), fmt.Sprintf("%.1f%% of InnoDB page reads miss the pool and go to disk.", 100*r))
	}
	if r := ratio(status["Created_tmp_disk_tables"], status["Created_tmp_tables"]); r > 0.25 && status["Created_tmp_tables"] > 1000 {
		add("warning", "tmp_table_size", mb(tmp), mb(min(tmp*2, 256<<20))+", max_heap_table_size the same", fmt.Sprintf("%.0f%% of temporary tables go to disk; the smaller of the two settings counts. Queries that sort TEXT columns go to disk at any size: check Heavy queries first.", 100*r))
	}
	if r := ratio(status["Max_used_connections"], v("max_connections")); r > 0.85 {
		add("warning", "max_connections", vars["max_connections"], fmt.Sprintf("%d, or find what holds connections open", v("max_connections")*3/2), fmt.Sprintf("The busiest moment used %d of %d connections; at the limit sites fail with \"Too many connections\".", status["Max_used_connections"], v("max_connections")))
	} else if r < 0.1 && v("max_connections") > 200 {
		add("info", "max_connections", vars["max_connections"], fmt.Sprint(max(status["Max_used_connections"]*3, 100)), fmt.Sprintf("At most %d connections were used; a lower limit caps the memory a burst can take.", status["Max_used_connections"]))
	}
	if r := ratio(status["Threads_created"], status["Connections"]); r > 0.1 && status["Connections"] > 1000 {
		add("info", "thread_cache_size", vars["thread_cache_size"], fmt.Sprint(max(v("thread_cache_size")*2, 32)), fmt.Sprintf("%.0f%% of connections start a new thread.", 100*r))
	}
	if r := ratio(status["Table_open_cache_misses"], status["Table_open_cache_hits"]+status["Table_open_cache_misses"]); r > 0.1 && status["Table_open_cache_misses"] > 1000 {
		add("info", "table_open_cache", vars["table_open_cache"], fmt.Sprint(v("table_open_cache")*2), fmt.Sprintf("%.0f%% of table opens miss the cache.", 100*r))
	}
	if r := ratio(status["Sort_merge_passes"], status["Sort_scan"]+status["Sort_range"]); r > 0.1 && status["Sort_merge_passes"] > 1000 {
		add("info", "sort_buffer_size", mb(v("sort_buffer_size")), "check the queries first", fmt.Sprintf("%.0f%% of sorts need extra passes. A larger buffer costs memory per connection; an index for the ORDER BY is usually the better fix.", 100*r))
	}
	if status["Innodb_log_waits"] > 0 {
		add("info", "innodb_log_buffer_size", mb(v("innodb_log_buffer_size")), mb(v("innodb_log_buffer_size")*2), fmt.Sprintf("Writes waited for the log buffer %d times.", status["Innodb_log_waits"]))
	}
	if r := ratio(status["Aborted_connects"], status["Connections"]); r > 0.05 && status["Aborted_connects"] > 100 {
		add("warning", "failed logins", fmt.Sprintf("%d (%.0f%%)", status["Aborted_connects"], 100*r), "check application passwords and remote hosts", "Many connections fail: a site with a wrong password, or someone guessing.")
	}
	if n := float64(status["Select_full_join"]) * 86400 / float64(status["Uptime"]); n > 1000 {
		add("info", "joins without an index", fmt.Sprintf("%.0f a day", n), "see Heavy queries", "Joins that scan a whole table; a larger join_buffer_size only hides them.")
	}
	return out
}
