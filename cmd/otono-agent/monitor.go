package main

// Monitor checks and actions (docs/MONITOR.md). "monitor.check" reads: MariaDB state,
// site probes, PHP error logs, cron jobs, bots in the access logs and disk use. It
// changes nothing. "monitor.action" runs one small change an admin chose (or approved
// from the queue): kill a query, a statement time limit, a bot block, robots.txt, a log
// truncation, the query statistics (performance_schema) switch.
//
// Everything read from an account (logs, crontabs, files) is data the customer controls:
// files in a home are read as the user (userRead, userRun); root-owned logs under
// /var/log are opened without following links; sizes are capped.

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// monitorCheck is "monitor.check": {kind, ...}.
func monitorCheck(payload map[string]any) (map[string]any, error) {
	switch str(payload, "kind") {
	case "db":
		return monitorDB()
	case "sites":
		return monitorSites(payload)
	case "errors":
		return monitorErrors(payload)
	case "cron":
		return monitorCron(payload)
	case "bots":
		return monitorBots(payload)
	case "disk":
		return monitorDisk(payload)
	}
	return nil, errors.New("unknown check")
}

// monitorAction is "monitor.action": {action, ...}.
func monitorAction(payload map[string]any) (map[string]any, error) {
	switch str(payload, "action") {
	case "kill_query":
		return monitorKillQuery(payload)
	case "statement_limit":
		return monitorStatementLimit(payload)
	case "block_bot", "unblock_bot":
		return monitorBotBlock(payload)
	case "create_robots":
		return monitorCreateRobots(payload)
	case "truncate_log":
		return monitorTruncateLog(payload)
	case "perfschema":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return monitorPerfSchema(payload)
	}
	return nil, errors.New("unknown action")
}

// ---- MariaDB ------------------------------------------------------------------

// mysqlRows runs a query as root over the socket and splits the batch output. Batch
// mode escapes tabs, newlines and backslashes inside values, so a row is one line.
func mysqlRows(query string) ([][]string, error) {
	out, err := runFor(20*time.Second, "mariadb", "-N", "-B", "-e", query)
	if err != nil {
		return nil, fmt.Errorf("mysql: %s", lastLines(out, 2))
	}
	rows := [][]string{}
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if line != "" {
			rows = append(rows, strings.Split(line, "\t"))
		}
	}
	return rows, nil
}

// systemDBUsers are never killed or limited from the monitor (the API adds the panel's
// own database user).
var systemDBUsers = map[string]bool{"root": true, "mysql": true, "mariadb.sys": true, "otono_detect": true, "system user": true, "event_scheduler": true, "": true}

func monitorDB() (map[string]any, error) {
	status := map[string]string{}
	rows, err := mysqlRows(`SHOW GLOBAL STATUS WHERE Variable_name IN ('Questions','Threads_connected','Threads_running','Max_used_connections','Innodb_buffer_pool_read_requests','Innodb_buffer_pool_reads','Slow_queries','Uptime','Innodb_row_lock_waits','Innodb_row_lock_time_max','Innodb_deadlocks','Created_tmp_disk_tables','Created_tmp_tables','Aborted_connects')`)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if len(r) == 2 {
			status[r[0]] = r[1]
		}
	}
	vars := map[string]string{}
	rows, _ = mysqlRows(`SHOW GLOBAL VARIABLES WHERE Variable_name IN ('max_connections','innodb_buffer_pool_size','performance_schema','version','slow_query_log','long_query_time','max_statement_time')`)
	for _, r := range rows {
		if len(r) == 2 {
			vars[r[0]] = r[1]
		}
	}
	running := []map[string]any{}
	rows, _ = mysqlRows(`SELECT ID, USER, IFNULL(DB,''), COMMAND, TIME, IFNULL(STATE,''), LEFT(IFNULL(INFO,''),400) FROM information_schema.PROCESSLIST WHERE COMMAND NOT IN ('Sleep','Daemon','Binlog Dump') AND TIME >= 2 AND ID <> CONNECTION_ID() ORDER BY TIME DESC LIMIT 30`)
	for _, r := range rows {
		if len(r) == 7 {
			running = append(running, map[string]any{"id": atoi64(r[0]), "user": r[1], "db": r[2], "command": r[3], "seconds": atoi64(r[4]), "state": r[5], "query": hideSecrets(r[6])})
		}
	}
	idle := []map[string]any{}
	rows, _ = mysqlRows(`SELECT t.trx_mysql_thread_id, IFNULL(p.USER,''), IFNULL(p.DB,''), TIMESTAMPDIFF(SECOND, t.trx_started, NOW()), t.trx_rows_locked, t.trx_tables_locked FROM information_schema.INNODB_TRX t LEFT JOIN information_schema.PROCESSLIST p ON p.ID = t.trx_mysql_thread_id WHERE (p.COMMAND = 'Sleep' OR p.COMMAND IS NULL) AND t.trx_started < NOW() - INTERVAL 30 SECOND ORDER BY t.trx_started LIMIT 20`)
	for _, r := range rows {
		if len(r) == 6 {
			idle = append(idle, map[string]any{"id": atoi64(r[0]), "user": r[1], "db": r[2], "seconds": atoi64(r[3]), "rowsLocked": atoi64(r[4]), "tablesLocked": atoi64(r[5])})
		}
	}
	waits := []map[string]any{}
	rows, _ = mysqlRows(`SELECT r.trx_mysql_thread_id, LEFT(IFNULL(r.trx_query,''),300), TIMESTAMPDIFF(SECOND, r.trx_wait_started, NOW()), b.trx_mysql_thread_id, LEFT(IFNULL(b.trx_query,''),300) FROM information_schema.INNODB_LOCK_WAITS w JOIN information_schema.INNODB_TRX r ON r.trx_id = w.requesting_trx_id JOIN information_schema.INNODB_TRX b ON b.trx_id = w.blocking_trx_id LIMIT 20`)
	for _, r := range rows {
		if len(r) == 5 {
			waits = append(waits, map[string]any{"waitingId": atoi64(r[0]), "waitingQuery": hideSecrets(r[1]), "seconds": atoi64(r[2]), "blockingId": atoi64(r[3]), "blockingQuery": hideSecrets(r[4])})
		}
	}
	sizes := []map[string]any{}
	rows, _ = mysqlRows(`SELECT TABLE_SCHEMA, SUM(DATA_LENGTH+INDEX_LENGTH), SUM(DATA_FREE), COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA NOT IN ('mysql','information_schema','performance_schema','sys') GROUP BY TABLE_SCHEMA ORDER BY 2 DESC LIMIT 200`)
	for _, r := range rows {
		if len(r) == 4 {
			sizes = append(sizes, map[string]any{"schema": r[0], "bytes": atoi64(r[1]), "free": atoi64(r[2]), "tables": atoi64(r[3])})
		}
	}
	big := []map[string]any{}
	rows, _ = mysqlRows(`SELECT TABLE_SCHEMA, TABLE_NAME, IFNULL(ENGINE,''), IFNULL(TABLE_ROWS,0), DATA_LENGTH+INDEX_LENGTH, IFNULL(DATA_FREE,0) FROM information_schema.TABLES WHERE TABLE_SCHEMA NOT IN ('mysql','information_schema','performance_schema','sys') AND (DATA_LENGTH+INDEX_LENGTH > 104857600 OR TABLE_ROWS > 1000000 OR DATA_FREE > 104857600) ORDER BY DATA_LENGTH+INDEX_LENGTH DESC LIMIT 25`)
	for _, r := range rows {
		if len(r) == 6 {
			big = append(big, map[string]any{"schema": r[0], "table": r[1], "engine": r[2], "rows": atoi64(r[3]), "bytes": atoi64(r[4]), "free": atoi64(r[5])})
		}
	}
	deadlock := ""
	if rows, err := mysqlRows(`SHOW ENGINE INNODB STATUS`); err == nil && len(rows) > 0 && len(rows[0]) == 3 {
		text := strings.ReplaceAll(rows[0][2], `\n`, "\n")
		if i := strings.Index(text, "LATEST DETECTED DEADLOCK"); i >= 0 {
			rest := text[i:]
			if j := strings.Index(rest, "\nTRANSACTIONS\n"); j > 0 {
				rest = rest[:j]
			}
			deadlock = cutRunes(rest, 3000)
		}
	}
	limits := []map[string]any{}
	rows, _ = mysqlRows(`SELECT User, Host, IFNULL(JSON_VALUE(Priv,'$.max_statement_time'),0) FROM mysql.global_priv WHERE IFNULL(JSON_VALUE(Priv,'$.max_statement_time'),0) > 0 LIMIT 500`)
	for _, r := range rows {
		if len(r) == 3 {
			sec, _ := strconv.ParseFloat(r[2], 64)
			limits = append(limits, map[string]any{"user": r[0], "host": r[1], "seconds": sec})
		}
	}
	res := map[string]any{"status": status, "variables": vars, "running": running, "idleTransactions": idle, "lockWaits": waits, "schemas": sizes, "bigTables": big, "deadlock": deadlock, "statementLimits": limits, "perfSchemaFile": fileExists(perfSchemaConf)}
	res["tuning"] = monitorTuning()
	if vars["performance_schema"] == "ON" {
		res["digests"] = monitorDigests()
		res["userTime"] = monitorUserTime()
	}
	return res, nil
}

func atoi64(s string) int64 {
	if i := strings.IndexByte(s, '.'); i >= 0 {
		s = s[:i]
	}
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

// monitorDigests: the heaviest statement shapes (digests carry no literal values).
// An index hint is text only: the monitor never changes a customer's table.
func monitorDigests() []map[string]any {
	rows, err := mysqlRows(`SELECT IFNULL(SCHEMA_NAME,''), LEFT(IFNULL(DIGEST_TEXT,''),1500), COUNT_STAR, ROUND(SUM_TIMER_WAIT/1000000000), ROUND(AVG_TIMER_WAIT/1000000000,1), SUM_ROWS_EXAMINED, SUM_ROWS_SENT, SUM_NO_INDEX_USED, SUM_CREATED_TMP_DISK_TABLES, LAST_SEEN FROM performance_schema.events_statements_summary_by_digest WHERE SCHEMA_NAME IS NOT NULL AND SCHEMA_NAME NOT IN ('mysql','information_schema','performance_schema','sys') ORDER BY SUM_TIMER_WAIT DESC LIMIT 25`)
	if err != nil {
		return []map[string]any{}
	}
	out := []map[string]any{}
	for _, r := range rows {
		if len(r) != 10 {
			continue
		}
		d := map[string]any{"schema": r[0], "digest": r[1], "calls": atoi64(r[2]), "totalMs": atoi64(r[3]), "avgMs": r[4], "rowsExamined": atoi64(r[5]), "rowsSent": atoi64(r[6]), "noIndex": atoi64(r[7]), "tmpDisk": atoi64(r[8]), "lastSeen": r[9]}
		d["hints"] = digestHints(r[0], r[1], atoi64(r[2]), atoi64(r[5]), atoi64(r[6]), atoi64(r[7]))
		out = append(out, d)
	}
	return out
}

var (
	digestTableRE = regexp.MustCompile("(?i)\\bFROM\\s+(?:`?[A-Za-z0-9_$]{1,64}`?\\.)?`?([A-Za-z0-9_$]{1,64})`?")
	digestWhereRE = regexp.MustCompile("(?i)\\bWHERE\\b(.*)")
	digestColRE   = regexp.MustCompile("`?([A-Za-z0-9_$]{1,64})`?\\s*(?:=|IN\\s*\\(|LIKE|>|<)")
	identRE       = regexp.MustCompile(`^[A-Za-z0-9_$]{1,64}$`)
)

// digestHints explains a heavy statement in words: full scans, rows read per row
// returned, LIKE with a leading wildcard, ORDER BY RAND, and columns in WHERE that no
// index starts with.
func digestHints(schema, digest string, calls, examined, sent, noIndex int64) []string {
	hints := []string{}
	if calls > 0 && noIndex*2 >= calls {
		hints = append(hints, "runs without an index in most calls")
	}
	if examined > 1000 && examined > 50*max64(sent, 1) {
		hints = append(hints, fmt.Sprintf("reads %d rows for every row it returns", examined/max64(sent, 1)))
	}
	up := strings.ToUpper(digest)
	if strings.Contains(up, "ORDER BY RAND") {
		hints = append(hints, "ORDER BY RAND() sorts the whole table")
	}
	if strings.Count(up, "LIKE") > 0 {
		hints = append(hints, "uses LIKE: an index helps only when the value does not start with %")
	}
	t := digestTableRE.FindStringSubmatch(digest)
	w := digestWhereRE.FindStringSubmatch(digest)
	if t == nil || w == nil || !identRE.MatchString(schema) || !identRE.MatchString(t[1]) || noIndex == 0 {
		return hints
	}
	cols := map[string]bool{}
	for _, m := range digestColRE.FindAllStringSubmatch(w[1], 8) {
		if identRE.MatchString(m[1]) && !strings.EqualFold(m[1], "AND") && !strings.EqualFold(m[1], "OR") {
			cols[strings.ToLower(m[1])] = true
		}
	}
	if len(cols) == 0 {
		return hints
	}
	// Names passed the identifier check above, so the literals below cannot break out.
	rows, err := mysqlRows(fmt.Sprintf(`SELECT DISTINCT COLUMN_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA='%s' AND TABLE_NAME='%s' AND SEQ_IN_INDEX=1`, schema, t[1]))
	if err != nil {
		return hints
	}
	indexed := map[string]bool{}
	for _, r := range rows {
		indexed[strings.ToLower(r[0])] = true
	}
	missing := []string{}
	for c := range cols {
		if !indexed[strings.ToLower(c)] {
			missing = append(missing, c)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		hints = append(hints, fmt.Sprintf("no index starts with %s on %s.%s: an index there may help (check with the site's developer)", strings.Join(missing, ", "), schema, t[1]))
	}
	return hints
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// monitorUserTime: statement time per database user since MariaDB started.
func monitorUserTime() []map[string]any {
	rows, err := mysqlRows(`SELECT USER, ROUND(SUM(SUM_TIMER_WAIT)/1000000000), SUM(COUNT_STAR), SUM(SUM_ROWS_EXAMINED) FROM performance_schema.events_statements_summary_by_user_by_event_name WHERE USER IS NOT NULL GROUP BY USER ORDER BY 2 DESC LIMIT 200`)
	if err != nil {
		return []map[string]any{}
	}
	out := []map[string]any{}
	for _, r := range rows {
		if len(r) == 4 {
			out = append(out, map[string]any{"user": r[0], "totalMs": atoi64(r[1]), "statements": atoi64(r[2]), "rowsExamined": atoi64(r[3])})
		}
	}
	return out
}

// monitorKillQuery stops one statement (KILL QUERY keeps the connection). The thread
// is looked up again here: its user must not be a system or panel user.
func monitorKillQuery(payload map[string]any) (map[string]any, error) {
	id := intValue(payload, "id", 0)
	if id <= 0 {
		return nil, errors.New("invalid thread")
	}
	rows, err := mysqlRows(fmt.Sprintf("SELECT USER FROM information_schema.PROCESSLIST WHERE ID=%d", id))
	if err != nil || len(rows) != 1 {
		return nil, errors.New("the query has already ended")
	}
	user := rows[0][0]
	if systemDBUsers[user] || user == str(payload, "panelUser") {
		return nil, errors.New("queries of system users are not killed from the monitor")
	}
	if _, err := mysqlRows(fmt.Sprintf("KILL QUERY %d", id)); err != nil {
		return nil, err
	}
	return map[string]any{"killed": id, "user": user}, nil
}

var dbUserRE = regexp.MustCompile(`^[a-z0-9_]{1,80}$`)
var dbHostRE = regexp.MustCompile(`^[A-Za-z0-9.%:_-]{1,255}$`)

// monitorStatementLimit sets MAX_STATEMENT_TIME (seconds, 0 = none) for every host of a
// database user. The API checked that the user belongs to an account.
func monitorStatementLimit(payload map[string]any) (map[string]any, error) {
	user := str(payload, "dbUser")
	seconds := intValue(payload, "seconds", -1)
	if !dbUserRE.MatchString(user) || systemDBUsers[user] || user == str(payload, "panelUser") {
		return nil, errors.New("invalid database user")
	}
	if seconds < 0 || seconds > 3600 {
		return nil, errors.New("seconds must be 0-3600")
	}
	rows, err := mysqlRows(fmt.Sprintf("SELECT Host FROM mysql.global_priv WHERE User='%s'", user))
	if err != nil || len(rows) == 0 {
		return nil, errors.New("no such database user")
	}
	for _, r := range rows {
		if !dbHostRE.MatchString(r[0]) {
			continue
		}
		if _, err := mysqlRows(fmt.Sprintf("ALTER USER '%s'@'%s' WITH MAX_STATEMENT_TIME %d", user, r[0], seconds)); err != nil {
			return nil, err
		}
	}
	return map[string]any{"dbUser": user, "seconds": seconds}, nil
}

// perfSchemaConf: the drop-in that turns on statement statistics. Only statement
// instruments are on, with a small digest table, to keep the memory cost low.
const perfSchemaConf = "/etc/my.cnf.d/otono-perfschema.cnf"

const perfSchemaText = `# Otono Panel: statement statistics for the monitor (docs/MONITOR.md). Remove the
# file and restart MariaDB to turn them off.
[mysqld]
performance_schema = ON
performance_schema_digests_size = 2000
performance_schema_max_digest_length = 1024
performance-schema-instrument = '%=OFF'
performance-schema-instrument = 'statement/%=ON'
performance-schema-consumer-events-statements-current = OFF
performance-schema-consumer-statements-digest = ON
`

// monitorPerfSchema writes or removes the drop-in and restarts MariaDB. When MariaDB
// does not come back, the previous state is put back and MariaDB restarted again.
func monitorPerfSchema(payload map[string]any) (map[string]any, error) {
	enable := boolValue(payload, "enable")
	previous, hadFile := os.ReadFile(perfSchemaConf)
	if enable {
		if err := writeFileAtomic(perfSchemaConf, []byte(perfSchemaText), 0644); err != nil {
			return nil, err
		}
		_ = os.Chmod(perfSchemaConf, 0644)
	} else if err := os.Remove(perfSchemaConf); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	unit := dbUnit()
	restart := func() error {
		if out, err := runFor(5*time.Minute, "systemctl", "restart", unit); err != nil {
			return fmt.Errorf("%s restart: %s", unit, lastLines(out, 3))
		}
		for i := 0; i < 30; i++ {
			if _, err := mysqlRows("SELECT 1"); err == nil {
				return nil
			}
			time.Sleep(2 * time.Second)
		}
		return errors.New("MariaDB does not answer after the restart")
	}
	if err := restart(); err != nil {
		if hadFile == nil {
			_ = writeFileAtomic(perfSchemaConf, previous, 0644)
		} else {
			_ = os.Remove(perfSchemaConf)
		}
		if err2 := restart(); err2 != nil {
			return nil, fmt.Errorf("%v; putting the old settings back also failed: %v", err, err2)
		}
		return nil, fmt.Errorf("%v; the old settings are back", err)
	}
	rows, _ := mysqlRows("SELECT @@performance_schema")
	on := len(rows) == 1 && rows[0][0] == "1"
	return map[string]any{"performanceSchema": on}, nil
}

// ---- Site probes ----------------------------------------------------------------

type probeResult struct {
	Domain   string `json:"domain"`
	Status   int    `json:"status"`
	TTFBMs   int    `json:"ttfbMs"`
	SSLDays  *int   `json:"sslDays"`
	SSLValid bool   `json:"sslValid"`
	Error    string `json:"error,omitempty"`
	Server   string `json:"server,omitempty"`
	Location string `json:"location,omitempty"`
}

// monitorSites probes every site on this server: https://<domain>/ connected to
// 127.0.0.1 (the web servers listen on every address), so DNS cannot send the probe
// elsewhere. Redirects are reported, never followed. The certificate is read and
// checked separately (valid for the name and trusted).
func monitorSites(payload map[string]any) (map[string]any, error) {
	raw, _ := payload["domains"].([]any)
	domains := []string{}
	for _, d := range raw {
		if s, ok := d.(string); ok && domainRE.MatchString(s) && len(domains) < 500 {
			domains = append(domains, s)
		}
	}
	results := make([]probeResult, len(domains))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, d := range domains {
		wg.Add(1)
		go func(i int, d string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = probeSite(d)
		}(i, d)
	}
	wg.Wait()
	return map[string]any{"sites": results}, nil
}

func probeSite(domain string) probeResult {
	res := probeResult{Domain: domain}
	var peer *x509.Certificate
	var chain []*x509.Certificate
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(addr)
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", port))
		},
		// The certificate is checked below with the name; the request itself must reach
		// sites with a self-signed or expired one too.
		TLSClientConfig: &tls.Config{ServerName: domain, InsecureSkipVerify: true, VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 {
				peer, chain = cs.PeerCertificates[0], cs.PeerCertificates[1:]
			}
			return nil
		}},
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	try := func(scheme string) error {
		var start, first time.Time
		trace := &httptrace.ClientTrace{GotFirstResponseByte: func() { first = time.Now() }}
		req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), "GET", scheme+"://"+domain+"/", nil)
		req.Header.Set("User-Agent", "OtonoPanel-Monitor/1.0")
		start = time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 256<<10))
		resp.Body.Close()
		res.Status = resp.StatusCode
		if !first.IsZero() {
			res.TTFBMs = int(first.Sub(start).Milliseconds())
		}
		res.Server = cutRunes(resp.Header.Get("Server"), 60)
		if loc := resp.Header.Get("Location"); loc != "" {
			res.Location = cutRunes(loc, 200)
		}
		return nil
	}
	if err := try("https"); err != nil {
		if err2 := try("http"); err2 != nil {
			res.Error = cutRunes(err.Error(), 200)
		}
	}
	if peer != nil {
		days := int(time.Until(peer.NotAfter).Hours() / 24)
		res.SSLDays = &days
		pool := x509.NewCertPool()
		for _, c := range chain {
			pool.AddCert(c)
		}
		_, err := peer.Verify(x509.VerifyOptions{DNSName: domain, Intermediates: pool})
		res.SSLValid = err == nil
	}
	return res
}

// ---- PHP error logs -------------------------------------------------------------

var (
	errTimeRE  = regexp.MustCompile(`^\[[^\]]{8,40}\]\s*`)
	errLevelRE = regexp.MustCompile(`(?i)PHP (Fatal error|Parse error|Warning|Notice|Deprecated|Recoverable fatal error)`)
	errNumRE   = regexp.MustCompile(`\b[0-9]+\b|0x[0-9a-fA-F]+`)
	errQuoteRE = regexp.MustCompile(`"[^"]{0,200}"|'[^']{0,200}'`)
	poolErrRE  = regexp.MustCompile(`(?m)^php_value\[error_log\] = (/home2?/[^\n]+)$`)
)

// monitorErrors groups the last 512 KiB of each site's PHP error log. The log path is
// taken from the site's pool (root's file), the log itself read as the account user.
func monitorErrors(payload map[string]any) (map[string]any, error) {
	raw, _ := payload["pools"].([]any)
	out := []map[string]any{}
	for _, p := range raw {
		poolKey, _ := p.(string)
		if !poolKeyRE.MatchString(poolKey) || len(out) >= 300 {
			continue
		}
		account, _, err := panelUser(poolUser(poolKey))
		if err != nil {
			continue
		}
		_, poolPath, err := phptraceMaster(poolKey)
		if err != nil {
			continue
		}
		conf, _ := os.ReadFile(poolPath)
		m := poolErrRE.FindSubmatch(conf)
		if m == nil {
			continue
		}
		logPath := filepath.Clean(string(m[1]))
		home := filepath.Clean(account.HomeDir)
		if !strings.HasPrefix(logPath, home+"/") {
			continue
		}
		size := int64(-1)
		if st, err := userRun(account.Username, home, 10*time.Second, "", nil, "/usr/bin/stat", "-c", "%s", "--", logPath); err == nil {
			size, _ = strconv.ParseInt(strings.TrimSpace(st), 10, 64)
		}
		if size <= 0 {
			out = append(out, map[string]any{"pool": poolKey, "size": max64(size, 0), "groups": []any{}})
			continue
		}
		text, _ := userRun(account.Username, home, 20*time.Second, "", nil, "/usr/bin/tail", "-c", "524288", "--", logPath)
		out = append(out, map[string]any{"pool": poolKey, "size": size, "groups": groupErrors(text)})
	}
	return map[string]any{"sites": out}, nil
}

// groupErrors: one entry per message shape (numbers and quoted values replaced).
func groupErrors(text string) []map[string]any {
	type group struct {
		level, sample, last string
		count               int
	}
	groups := map[string]*group{}
	for _, line := range strings.Split(text, "\n") {
		lv := errLevelRE.FindStringSubmatch(line)
		if lv == nil {
			continue
		}
		when := ""
		if t := errTimeRE.FindString(line); t != "" {
			when = strings.Trim(strings.TrimSpace(t), "[]")
		}
		msg := errTimeRE.ReplaceAllString(line, "")
		key := errNumRE.ReplaceAllString(errQuoteRE.ReplaceAllString(msg, "…"), "N")
		if len(key) > 300 {
			key = key[:300]
		}
		g := groups[key]
		if g == nil {
			if len(groups) >= 200 {
				continue
			}
			g = &group{level: lv[1], sample: cutRunes(msg, 400)}
			groups[key] = g
		}
		g.count++
		g.last = cutRunes(when, 40)
	}
	list := make([]*group, 0, len(groups))
	for _, g := range groups {
		list = append(list, g)
	}
	rank := func(l string) int {
		switch strings.ToLower(l) {
		case "fatal error", "parse error", "recoverable fatal error":
			return 0
		case "warning":
			return 1
		}
		return 2
	}
	sort.Slice(list, func(i, j int) bool {
		if rank(list[i].level) != rank(list[j].level) {
			return rank(list[i].level) < rank(list[j].level)
		}
		return list[i].count > list[j].count
	})
	if len(list) > 30 {
		list = list[:30]
	}
	out := make([]map[string]any, 0, len(list))
	for _, g := range list {
		out = append(out, map[string]any{"level": g.level, "message": g.sample, "count": g.count, "last": g.last})
	}
	return out
}

// monitorTruncateLog empties a site's PHP error log but its last 2000 lines, as the
// account user (same file, so its owner and mode stay).
func monitorTruncateLog(payload map[string]any) (map[string]any, error) {
	poolKey := str(payload, "poolKey")
	if !poolKeyRE.MatchString(poolKey) {
		return nil, errors.New("invalid pool")
	}
	account, _, err := panelUser(poolUser(poolKey))
	if err != nil {
		return nil, err
	}
	_, poolPath, err := phptraceMaster(poolKey)
	if err != nil {
		return nil, err
	}
	conf, _ := os.ReadFile(poolPath)
	m := poolErrRE.FindSubmatch(conf)
	home := filepath.Clean(account.HomeDir)
	if m == nil || !strings.HasPrefix(filepath.Clean(string(m[1])), home+"/") {
		return nil, errors.New("the site has no PHP error log in its home")
	}
	logPath := filepath.Clean(string(m[1]))
	script := `set -e; t=$(mktemp "$1.otono-XXXXXX"); tail -n 2000 -- "$1" > "$t"; cat -- "$t" > "$1"; rm -f -- "$t"`
	if out, err := userRun(account.Username, home, 2*time.Minute, "", nil, "/bin/sh", "-c", script, "sh", logPath); err != nil {
		return nil, fmt.Errorf("truncate: %s", lastLines(out, 2))
	}
	return map[string]any{"truncated": filepath.Base(logPath)}, nil
}

// ---- Cron ----------------------------------------------------------------------

// monitorCron reads the crontabs of the given accounts and flags: every minute of an
// hour ("* 3 * * *" runs 60 times), PHP/wget/curl jobs that run 288 or more times a day,
// and the same command twice on the same schedule.
func monitorCron(payload map[string]any) (map[string]any, error) {
	raw, _ := payload["users"].([]any)
	issues := []map[string]any{}
	for _, u := range raw {
		username, _ := u.(string)
		if _, _, err := panelUser(username); err != nil {
			continue
		}
		// /var/spool/cron is root's folder: a user cannot plant a link there.
		path := filepath.Join("/var/spool/cron", username)
		fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		f := os.NewFile(uintptr(fd), path)
		data, _ := io.ReadAll(io.LimitReader(f, 256<<10))
		f.Close()
		seen := map[string]int{}
		for n, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.Contains(strings.SplitN(line, " ", 2)[0], "=") {
				continue
			}
			f := strings.Fields(line)
			if len(f) < 6 || strings.HasPrefix(f[0], "@") {
				continue
			}
			sched, cmd := strings.Join(f[:5], " "), strings.Join(f[5:], " ")
			add := func(kind, text string) {
				issues = append(issues, map[string]any{"user": username, "line": n + 1, "schedule": sched, "command": cutRunes(cmd, 300), "kind": kind, "text": text})
			}
			if f[0] == "*" && f[1] != "*" {
				add("every_minute_in_hour", "runs every minute of the hours "+f[1]+" (60 runs an hour): use one minute, such as 0 "+f[1]+" * * *")
			}
			perDay := cronCount(f[0], 60) * cronCount(f[1], 24)
			low := strings.ToLower(cmd)
			if perDay >= 288 && (strings.Contains(low, "php") || strings.Contains(low, "wget") || strings.Contains(low, "curl")) {
				add("frequent", fmt.Sprintf("starts PHP or an HTTP request %d times a day", perDay))
			}
			key := sched + "\x00" + cmd
			if prev, ok := seen[key]; ok {
				add("duplicate", fmt.Sprintf("same command and schedule as line %d", prev))
			} else {
				seen[key] = n + 1
			}
		}
	}
	return map[string]any{"issues": issues}, nil
}

// cronCount: how many values a cron field matches (an estimate for lists and ranges).
func cronCount(field string, size int) int {
	total := 0
	for _, part := range strings.Split(field, ",") {
		step := 1
		if b, s, ok := strings.Cut(part, "/"); ok {
			part = b
			if v, err := strconv.Atoi(s); err == nil && v > 0 {
				step = v
			}
		}
		span := 1
		if part == "*" {
			span = size
		} else if a, b, ok := strings.Cut(part, "-"); ok {
			x, e1 := strconv.Atoi(a)
			y, e2 := strconv.Atoi(b)
			if e1 == nil && e2 == nil && y >= x {
				span = y - x + 1
			}
		}
		total += (span + step - 1) / step
	}
	if total < 1 {
		total = 1
	}
	if total > size {
		total = size
	}
	return total
}

// ---- Bots ----------------------------------------------------------------------

var (
	combinedRE = regexp.MustCompile(`^"?(\S+) \S+ \S+ \[[^\]]*\] "[^"]*" (\d{3}) \S+ "[^"]*" "([^"]*)"`)
	botRE      = regexp.MustCompile(`(?i)bot|crawl|spider|slurp|scrap|fetch|python-requests|curl/|wget|go-http|java/|headless|httpclient|okhttp|axios`)
	botNameRE  = regexp.MustCompile(`(?i)([A-Za-z][A-Za-z0-9._-]{1,38}(?:bot|Bot|crawler|Crawler|spider|Spider))`)
)

// searchBots are never blocked from the monitor.
var searchBots = map[string]bool{"googlebot": true, "bingbot": true, "adsbot-google": true, "google-inspectiontool": true, "duckduckbot": true, "applebot": true, "yandexbot": true, "baiduspider": true, "googleother": true}

// protectedBot: a search engine, or a name that is part of one (or holds one): the block
// is a User-Agent substring match, so "lebot" would also block Googlebot.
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

// monitorBots reads the end (2 MiB) of each site's Apache access log, a root-owned file
// under /var/log/httpd.
func monitorBots(payload map[string]any) (map[string]any, error) {
	raw, _ := payload["domains"].([]any)
	out := []map[string]any{}
	for _, d := range raw {
		domain, _ := d.(string)
		if !domainRE.MatchString(domain) || len(out) >= 300 {
			continue
		}
		path := filepath.Join("/var/log/httpd", "otono-"+strings.ReplaceAll(domain, ".", "_")+"-access.log")
		fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		f := os.NewFile(uintptr(fd), path)
		if st, err := f.Stat(); err == nil && st.Size() > 2<<20 {
			_, _ = f.Seek(st.Size()-2<<20, io.SeekStart)
		}
		lines, bots := 0, 0
		agents, ips, botNames := map[string]int{}, map[string]int{}, map[string]int{}
		classes := map[string]int{}
		sc := bufio.NewScanner(io.LimitReader(f, 2<<20))
		sc.Buffer(make([]byte, 64<<10), 64<<10)
		for sc.Scan() {
			m := combinedRE.FindStringSubmatch(sc.Text())
			if m == nil {
				continue
			}
			lines++
			classes[m[2][:1]+"xx"]++
			ips[cutRunes(m[1], 45)]++
			if botRE.MatchString(m[3]) {
				bots++
				agents[cutRunes(m[3], 160)]++
				if n := botNameRE.FindStringSubmatch(m[3]); n != nil {
					botNames[n[1]]++
				}
			}
		}
		f.Close()
		out = append(out, map[string]any{"domain": domain, "lines": lines, "bots": bots, "statuses": classes, "topAgents": traceTop(agents, 10), "topIps": traceTop(ips, 10), "botNames": traceTop(botNames, 10)})
	}
	return map[string]any{"sites": out}, nil
}

const (
	botBlockBegin = "# BEGIN OTONO BOT BLOCK"
	botBlockEnd   = "# END OTONO BOT BLOCK"
)

var botBlockNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,39}$`)

// monitorBotBlock adds or removes a bot (User-Agent substring) in a marked block of the
// site's .htaccess and robots.txt, as the account user. Apache and LiteSpeed only:
// NGINX ignores .htaccess (the API refuses other engines).
func monitorBotBlock(payload map[string]any) (map[string]any, error) {
	username, home, root, err := accountPath(payload, "docroot")
	if err != nil {
		return nil, err
	}
	bot := str(payload, "bot")
	block := str(payload, "action") == "block_bot"
	// Unblocking any listed name stays possible.
	if !botBlockNameRE.MatchString(bot) || (block && protectedBot(bot)) {
		return nil, errors.New("this bot cannot be blocked from the monitor")
	}
	for _, w := range []string{"bot", "crawler", "spider", "mozilla", "chrome", "safari"} {
		if strings.EqualFold(bot, w) {
			return nil, errors.New("too general: name one bot")
		}
	}
	_ = home
	ht := filepath.Join(root, ".htaccess")
	old, err := userRead(username, ht)
	if err != nil {
		return nil, err
	}
	names := botBlockNames(string(old))
	names = setMember(names, bot, block)
	text := stripBlock(string(old), botBlockBegin, botBlockEnd)
	if len(names) > 0 {
		quoted := make([]string, len(names))
		for i, n := range names {
			quoted[i] = regexp.QuoteMeta(n)
		}
		text = botBlockBegin + "\n# bots: " + strings.Join(names, " ") + "\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteCond %{HTTP_USER_AGENT} (^|[^a-z0-9])(" + strings.Join(quoted, "|") + ") [NC]\nRewriteRule .* - [F,L]\n</IfModule>\n" + botBlockEnd + "\n" + text
	}
	if err := userWrite(username, ht, text, "0644"); err != nil {
		return nil, err
	}
	robots := filepath.Join(root, "robots.txt")
	if rold, err := userRead(username, robots); err == nil {
		rtext := stripBlock(string(rold), botBlockBegin, botBlockEnd)
		if len(names) > 0 {
			var b strings.Builder
			b.WriteString(botBlockBegin + "\n")
			for _, n := range names {
				b.WriteString("User-agent: " + n + "\nDisallow: /\n\n")
			}
			b.WriteString(botBlockEnd + "\n")
			rtext = b.String() + rtext
		}
		if strings.TrimSpace(rtext) != "" || len(rold) > 0 {
			_ = userWrite(username, robots, rtext, "0644")
		}
	}
	return map[string]any{"bots": names}, nil
}

func botBlockNames(text string) []string {
	i := strings.Index(text, botBlockBegin+"\n# bots: ")
	if i < 0 {
		return nil
	}
	line := text[i+len(botBlockBegin)+len("\n# bots: "):]
	if j := strings.IndexByte(line, '\n'); j >= 0 {
		line = line[:j]
	}
	out := []string{}
	for _, n := range strings.Fields(line) {
		if botBlockNameRE.MatchString(n) {
			out = append(out, n)
		}
	}
	return out
}

func setMember(list []string, item string, present bool) []string {
	out := []string{}
	for _, v := range list {
		if !strings.EqualFold(v, item) {
			out = append(out, v)
		}
	}
	if present {
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

// stripBlock removes a marked block (begin line through end line) from text.
func stripBlock(text, begin, end string) string {
	i := strings.Index(text, begin)
	if i < 0 {
		return text
	}
	j := strings.Index(text[i:], end)
	if j < 0 {
		return text
	}
	return text[:i] + strings.TrimPrefix(text[i+j+len(end):], "\n")
}

// monitorCreateRobots writes a basic robots.txt where there is none (or an empty one).
func monitorCreateRobots(payload map[string]any) (map[string]any, error) {
	username, home, root, err := accountPath(payload, "docroot")
	if err != nil {
		return nil, err
	}
	robots := filepath.Join(root, "robots.txt")
	old, err := userRead(username, robots)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(old)) != "" {
		return nil, errors.New("robots.txt already exists")
	}
	text := "User-agent: *\nDisallow:\n"
	for _, s := range []string{"sitemap.xml", "sitemap_index.xml", "wp-sitemap.xml"} {
		if _, err := userRun(username, home, 10*time.Second, "", nil, "/usr/bin/test", "-f", filepath.Join(root, s)); err == nil {
			if domain := str(payload, "domain"); domainRE.MatchString(domain) {
				text += "\nSitemap: https://" + domain + "/" + s + "\n"
			}
			break
		}
	}
	if err := userWrite(username, robots, text, "0644"); err != nil {
		return nil, err
	}
	return map[string]any{"created": "robots.txt"}, nil
}

// ---- Disk ----------------------------------------------------------------------

// monitorDisk: the largest folders (three levels) and files (50 MB and up) of one
// account, measured as the account user.
func monitorDisk(payload map[string]any) (map[string]any, error) {
	username := str(payload, "user")
	account, _, err := panelUser(username)
	if err != nil {
		return nil, err
	}
	home := filepath.Clean(account.HomeDir)
	folders := []map[string]any{}
	if out, err := userRun(username, home, 3*time.Minute, "", nil, "/usr/bin/du", "-x", "-k", "--max-depth=3", "--", home); err == nil || out != "" {
		type entry struct {
			kb   int64
			path string
		}
		list := []entry{}
		for _, line := range strings.Split(out, "\n") {
			kb, path, ok := strings.Cut(line, "\t")
			if !ok {
				continue
			}
			n, _ := strconv.ParseInt(kb, 10, 64)
			list = append(list, entry{n, path})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].kb > list[j].kb })
		for i, e := range list {
			if i >= 40 {
				break
			}
			folders = append(folders, map[string]any{"path": cutRunes(strings.TrimPrefix(e.path, home), 300), "kb": e.kb})
		}
	}
	files := []map[string]any{}
	if out, err := userRun(username, home, 3*time.Minute, "", nil, "/usr/bin/find", home, "-xdev", "-type", "f", "-size", "+50M", "-printf", "%s\t%T@\t%p\n"); err == nil || out != "" {
		for _, line := range strings.Split(out, "\n") {
			f := strings.SplitN(line, "\t", 3)
			if len(f) != 3 {
				continue
			}
			size, _ := strconv.ParseInt(f[0], 10, 64)
			mt, _ := strconv.ParseFloat(f[1], 64)
			files = append(files, map[string]any{"path": cutRunes(strings.TrimPrefix(f[2], home), 300), "bytes": size, "modified": int64(mt)})
		}
		sort.Slice(files, func(i, j int) bool { return files[i]["bytes"].(int64) > files[j]["bytes"].(int64) })
		if len(files) > 40 {
			files = files[:40]
		}
	}
	return map[string]any{"user": username, "folders": folders, "files": files}, nil
}
