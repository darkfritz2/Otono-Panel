package detectsched

// The checks: each calls one agent operation per node (or per account for the heavy ones)
// and turns its answer into findings.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// account is an account of a node, as the checks need it.
type account struct {
	id             int64
	username, home string
	active         bool
}

func accounts(db *sql.DB, nodeID int64) []account {
	rows, err := db.Query("SELECT id,username,home_dir,status FROM accounts WHERE node_id=? AND status IN ('active','suspended')", nodeID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []account{}
	for rows.Next() {
		var a account
		var status string
		if rows.Scan(&a.id, &a.username, &a.home, &status) == nil {
			a.active = status == "active"
			out = append(out, a)
		}
	}
	return out
}

// site is a live site of a node.
type site struct {
	id, accountID int64
	domain, root  string
}

func sites(db *sql.DB, nodeID int64) []site {
	rows, err := db.Query(`SELECT s.id,s.account_id,s.domain,s.document_root FROM sites s JOIN accounts a ON a.id=s.account_id
		WHERE s.node_id=? AND a.status='active' AND s.status NOT IN ('suspended','terminated','pending') ORDER BY s.id`, nodeID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []site{}
	for rows.Next() {
		var s site
		if rows.Scan(&s.id, &s.accountID, &s.domain, &s.root) == nil {
			out = append(out, s)
		}
	}
	return out
}

// siteOfPath is the site whose document root holds path (the longest root wins).
func siteOfPath(list []site, accountID int64, path string) int64 {
	best, bestLen := int64(0), 0
	for _, s := range list {
		root := strings.TrimSuffix(s.root, "/")
		if s.accountID == accountID && (path == root || strings.HasPrefix(path, root+"/")) && len(root) > bestLen {
			best, bestLen = s.id, len(root)
		}
	}
	return best
}

// siteOfHost is the account's site for a host name (www. ignored), or 0.
func siteOfHost(list []site, accountID int64, host string) int64 {
	host = strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(host, ".")), "www.")
	for _, s := range list {
		if s.accountID == accountID && strings.TrimPrefix(strings.ToLower(s.domain), "www.") == host {
			return s.id
		}
	}
	return 0
}

// ---- processes ----

func checkProcesses(db *sql.DB, n node, start time.Time) error {
	byUser := map[string]int64{}
	for _, a := range accounts(db, n.id) {
		byUser[a.username] = a.id
	}
	ports := map[string][]int{}
	if rows, err := db.Query("SELECT a.username,s.port FROM app_services s JOIN accounts a ON a.id=s.account_id WHERE a.node_id=? AND s.port>0", n.id); err == nil {
		for rows.Next() {
			var name string
			var port int
			if rows.Scan(&name, &port) == nil {
				ports[name] = append(ports[name], port)
			}
		}
		rows.Close()
	}
	var out struct {
		Findings []struct {
			Rule, Severity, Title, Key, User string
			UID, PID                         int
			Start                            uint64
			Comm, Exe, Cmdline, Detail       string
		}
	}
	if err := call(n.endpoint, "detect.processes", map[string]any{"appPorts": ports}, &out); err != nil {
		return err
	}
	for _, f := range out.Findings {
		Record(db, Finding{NodeID: n.id, AccountID: byUser[f.User], Kind: "process", Rule: f.Rule, Severity: f.Severity,
			Title: f.Title + ": " + f.Comm, Key: f.User + "|" + f.Key,
			Details: map[string]any{"user": f.User, "uid": f.UID, "pid": f.PID, "start": strconv.FormatUint(f.Start, 10),
				"comm": f.Comm, "exe": f.Exe, "cmdline": f.Cmdline, "detail": f.Detail}})
	}
	resolveStale(db, "process", n.id, nil, start)
	return nil
}

// ---- mail ----

func checkMail(db *sql.DB, n node, start time.Time) error {
	var out struct {
		Counts []struct {
			Hour, Kind, Sender string
			Count              int
		}
		Queue struct {
			Total, Deferred int
			BySenderDomain  []struct {
				Domain string
				Count  int
			}
		}
		LogError, QueueError string
	}
	if err := call(n.endpoint, "detect.mail", map[string]any{}, &out); err != nil {
		return err
	}
	list := accounts(db, n.id)
	byUser := map[string]int64{}
	for _, a := range list {
		byUser[a.username] = a.id
	}
	byDomain := func(domain string) int64 {
		var id int64
		_ = db.QueryRow("SELECT account_id FROM sites WHERE domain=? AND node_id=?", strings.ToLower(domain), n.id).Scan(&id)
		return id
	}
	perHour := map[int64]map[string]int{}
	for _, c := range out.Counts {
		var id int64
		switch c.Kind {
		case "user":
			id = byUser[c.Sender]
		case "sasl":
			if at := strings.LastIndexByte(c.Sender, '@'); at >= 0 {
				id = byDomain(c.Sender[at+1:])
			} else {
				id = byUser[c.Sender]
			}
		}
		if id == 0 {
			continue
		}
		if perHour[id] == nil {
			perHour[id] = map[string]int{}
		}
		perHour[id][c.Hour] += c.Count
	}
	for id, hours := range perHour {
		for hour, sent := range hours {
			at, err := time.Parse(time.RFC3339, hour)
			if err != nil {
				continue
			}
			// The log tail may start inside the oldest hour: keep the larger count.
			_, _ = db.Exec("INSERT INTO detection_mail_hours(account_id,hour,sent) VALUES (?,?,?) ON DUPLICATE KEY UPDATE sent=GREATEST(sent,VALUES(sent))", id, at, sent)
			var week int
			_ = db.QueryRow("SELECT COALESCE(SUM(sent),0) FROM detection_mail_hours WHERE account_id=? AND hour>=? AND hour<?", id, at.Add(-7*24*time.Hour), at).Scan(&week)
			avg := float64(week) / 168
			severity := ""
			switch {
			case sent >= 500 && float64(sent) >= 10*avg+100:
				severity = "critical"
			case sent >= 100 && float64(sent) >= 5*avg+50:
				severity = "warning"
			}
			if severity != "" {
				Record(db, Finding{NodeID: n.id, AccountID: id, Kind: "mail", Rule: "mail-burst", Severity: severity,
					Title: fmt.Sprintf("Outgoing mail burst: %d recipients in one hour", sent), Key: hour,
					Details: map[string]any{"hour": hour, "sent": sent, "hourlyAverage7d": fmt.Sprintf("%.1f", avg)}})
			}
		}
	}
	if out.QueueError == "" {
		severity := ""
		if out.Queue.Total >= 5000 {
			severity = "critical"
		} else if out.Queue.Total >= 1000 {
			severity = "warning"
		}
		if severity != "" {
			Record(db, Finding{NodeID: n.id, Kind: "mail", Rule: "queue-size", Severity: severity, Title: fmt.Sprintf("Mail queue holds %d messages", out.Queue.Total),
				Details: map[string]any{"total": out.Queue.Total, "deferred": out.Queue.Deferred, "topSenders": out.Queue.BySenderDomain}})
		}
		for _, d := range out.Queue.BySenderDomain {
			if d.Count < 200 {
				continue
			}
			if id := byDomain(d.Domain); id != 0 {
				Record(db, Finding{NodeID: n.id, AccountID: id, Kind: "mail", Rule: "queue-domain", Severity: "warning",
					Title: fmt.Sprintf("%d queued messages from %s", d.Count, d.Domain), Key: d.Domain,
					Details: map[string]any{"domain": d.Domain, "queued": d.Count}})
			}
		}
	}
	_, _ = db.Exec("DELETE FROM detection_mail_hours WHERE hour < UTC_TIMESTAMP() - INTERVAL 8 DAY")
	resolveStale(db, "mail", n.id, nil, start.Add(-24*time.Hour))
	return joinErrors(out.LogError, out.QueueError)
}

func joinErrors(messages ...string) error {
	parts := []string{}
	for _, m := range messages {
		if m != "" {
			parts = append(parts, m)
		}
	}
	if len(parts) == 0 {
		return nil
	}
	return errors.New(strings.Join(parts, "; "))
}

// ---- access logs ----

var webshellFileRE = regexp.MustCompile(`(?i)^(/[^\x00-\x1f%\\]*?\.(?:php\d?|phtml|pht|phar))(?:/|$)`)

// webshellFile is the script part of a request path ("/up/x.php/extra" gives "/up/x.php"),
// or "" when the path climbs out (..) or holds anything but a plain file name.
func webshellFile(path string) string {
	m := webshellFileRE.FindStringSubmatch(path)
	if m == nil || strings.Contains(m[1], "/../") || strings.Contains(m[1], "//") || strings.HasSuffix(m[1], "/..") || strings.Contains(m[1], "/./") {
		return ""
	}
	return m[1]
}

func checkWeblog(db *sql.DB, n node, start time.Time) error {
	list := sites(db, n.id)
	domains := []string{}
	byDomain := map[string]site{}
	for _, s := range list {
		d := strings.ToLower(s.domain)
		domains = append(domains, d)
		byDomain[d] = s
	}
	var out struct {
		Sites map[string][]struct {
			Hour        string
			LoginPosts  map[string]int
			TopIPs      map[string]int
			UploadsHits []struct {
				Path, IP      string
				Status, Count int
			} `json:"uploadHits"`
		}
		Errors map[string]string
	}
	if err := call(n.endpoint, "detect.weblog", map[string]any{"domains": domains}, &out); err != nil {
		return err
	}
	for domain, hours := range out.Sites {
		s, ok := byDomain[domain]
		if !ok {
			continue
		}
		for _, h := range hours {
			total := 0
			for _, c := range h.LoginPosts {
				total += c
			}
			severity := ""
			if total >= 3000 {
				severity = "critical"
			} else if total >= 300 {
				severity = "warning"
			}
			if severity != "" {
				Record(db, Finding{NodeID: n.id, AccountID: s.accountID, SiteID: s.id, Kind: "weblog", Rule: "login-flood", Severity: severity,
					Title: fmt.Sprintf("Password attack on %s: %d login attempts in one hour", domain, total), Key: h.Hour,
					Details: map[string]any{"hour": h.Hour, "attempts": h.LoginPosts, "topIPs": h.TopIPs}})
			}
			for _, hit := range h.UploadsHits {
				details := map[string]any{"hour": h.Hour, "path": hit.Path, "ip": hit.IP, "status": hit.Status, "count": hit.Count}
				// The quarantine action moves "file": only a plain path below the document root.
				if file := webshellFile(hit.Path); file != "" && s.root != "" {
					details["file"] = strings.TrimSuffix(s.root, "/") + file
				}
				Record(db, Finding{NodeID: n.id, AccountID: s.accountID, SiteID: s.id, Kind: "weblog", Rule: "webshell-hit", Severity: "critical",
					Title: "Request answered by PHP in an upload folder: " + hit.Path, Key: hit.Path, Details: details})
			}
		}
	}
	resolveStale(db, "weblog", n.id, nil, start.Add(-24*time.Hour))
	if len(out.Errors) > 0 {
		return fmt.Errorf("%d access logs could not be read", len(out.Errors))
	}
	return nil
}

// ---- databases ----

// baseline reads and writes detection_baselines.
func baseline(db *sql.DB, scope string) ([]string, bool) {
	var raw []byte
	if db.QueryRow("SELECT value FROM detection_baselines WHERE scope=?", scope).Scan(&raw) != nil {
		return nil, false
	}
	list := []string{}
	_ = json.Unmarshal(raw, &list)
	return list, true
}

// SetBaseline replaces a baseline.
func SetBaseline(db *sql.DB, scope string, list []string) {
	raw, _ := json.Marshal(list)
	_, _ = db.Exec("INSERT INTO detection_baselines(scope,value) VALUES (?,?) ON DUPLICATE KEY UPDATE value=VALUES(value)", scope, raw)
}

// AdminScope is the baseline key of one application's administrators.
func AdminScope(accountID int64, database, prefix string) string {
	return fmt.Sprintf("admins:%d:%s:%s", accountID, database, prefix)
}

func checkDatabases(db *sql.DB, n node, start time.Time) error {
	list := sites(db, n.id)
	scanned := []int64{}
	failed := 0
	for _, a := range accounts(db, n.id) {
		if !a.active {
			continue
		}
		names := []string{}
		if rows, err := db.Query("SELECT name FROM account_databases WHERE account_id=? AND engine IN ('mariadb','mysql')", a.id); err == nil {
			for rows.Next() {
				var name string
				if rows.Scan(&name) == nil {
					names = append(names, name)
				}
			}
			rows.Close()
		}
		if len(names) == 0 {
			continue
		}
		var out struct {
			Databases map[string][]struct {
				App, Prefix, UserPrefix  string
				Admins, Injected, Errors any
				URLs                     []string
			}
			Errors map[string]string
		}
		if err := call(n.endpoint, "detect.db", map[string]any{"username": a.username, "databases": names}, &out); err != nil {
			failed++
			continue
		}
		if len(out.Errors) > 0 {
			failed++
		} else {
			scanned = append(scanned, a.id)
		}
		for database, apps := range out.Databases {
			for _, app := range apps {
				admins, injected := rowsOf(app.Admins), rowsOf(app.Injected)
				scope := AdminScope(a.id, database, app.Prefix)
				known, have := baseline(db, scope)
				ids := []string{}
				for _, row := range admins {
					ids = append(ids, row[0])
				}
				siteID := int64(0)
				for _, raw := range app.URLs {
					host := raw
					if u, err := url.Parse(raw); err == nil && u.Host != "" {
						host = u.Hostname()
					}
					host = strings.ToLower(strings.TrimSpace(host))
					if host == "" {
						continue
					}
					if id := siteOfHost(list, a.id, host); id != 0 {
						siteID = id
						continue
					}
					Record(db, Finding{NodeID: n.id, AccountID: a.id, Kind: "db", Rule: "foreign-url", Severity: "critical",
						Title: "Site address in the database points to another host: " + host, Key: database + "|" + app.Prefix + "|" + host,
						Details: map[string]any{"database": database, "prefix": app.Prefix, "app": app.App, "value": raw}})
				}
				if !have {
					SetBaseline(db, scope, ids) // first run: what is there now is known
				} else {
					seen := map[string]bool{}
					for _, id := range known {
						seen[id] = true
					}
					for _, row := range admins {
						if seen[row[0]] {
							continue
						}
						Record(db, Finding{NodeID: n.id, AccountID: a.id, SiteID: siteID, Kind: "db", Rule: "new-admin", Severity: "critical",
							Title: fmt.Sprintf("New %s administrator: %s", app.App, row[1]), Key: database + "|" + app.Prefix + "|" + row[0],
							Details: map[string]any{"database": database, "prefix": app.Prefix, "userPrefix": app.UserPrefix, "app": app.App, "userId": row[0], "login": row[1], "email": row[2], "registered": row[3]}})
					}
				}
				for _, row := range injected {
					severity := "warning"
					if row[0] == "post" {
						severity = "critical"
					}
					Record(db, Finding{NodeID: n.id, AccountID: a.id, SiteID: siteID, Kind: "db", Rule: "injected-script", Severity: severity,
						Title: fmt.Sprintf("Obfuscated script in %s %s", row[0], row[1]), Key: database + "|" + app.Prefix + "|" + row[0] + "|" + row[1],
						Details: map[string]any{"database": database, "prefix": app.Prefix, "app": app.App, "where": row[0], "name": row[1], "sample": row[2]}})
				}
			}
		}
	}
	resolveStale(db, "db", n.id, scanned, start)
	if failed > 0 {
		return fmt.Errorf("%d accounts could not be checked fully", failed)
	}
	return nil
}

// rowsOf turns a JSON list of string lists into rows of 4 columns (missing ones empty).
func rowsOf(value any) [][]string {
	out := [][]string{}
	items, _ := value.([]any)
	for _, item := range items {
		cols, _ := item.([]any)
		row := make([]string, 4)
		for i := 0; i < len(cols) && i < 4; i++ {
			row[i] = fmt.Sprint(cols[i])
		}
		if row[0] != "" {
			out = append(out, row)
		}
	}
	return out
}

// ---- files ----

type fileFinding struct {
	Rule, Severity, Title, Path, Detail string
	Extra                               map[string]any `json:"-"` // more details (a local plugin baseline's)
}

// fileRecorder stores findings about the files of an account, except those on its ignore list.
func fileRecorder(db *sql.DB, n node, a account, list []site) func(fileFinding) {
	ignored := loadIgnores(db, a.id)
	return func(f fileFinding) {
		if ignored.match(FindingPath(map[string]any{"path": f.Path}, a.home), "") {
			return // the malware scanner's ignore list (docs/MALWARE.md)
		}
		details := map[string]any{"path": f.Path, "detail": f.Detail}
		for k, v := range f.Extra {
			details[k] = v
		}
		Record(db, Finding{NodeID: n.id, AccountID: a.id, SiteID: siteOfPath(list, a.id, f.Path), Kind: "file", Rule: f.Rule, Severity: f.Severity,
			Title: f.Title + ": " + f.Path, Key: f.Path, Details: details})
	}
}

func checkFiles(db *sql.DB, n node, start time.Time) error {
	list := sites(db, n.id)
	scanned := []int64{}
	failed := 0
	for _, a := range accounts(db, n.id) {
		if !a.active {
			continue
		}
		roots := []string{}
		for _, s := range list {
			if s.accountID == a.id {
				roots = append(roots, s.root)
			}
		}
		ok := true
		record := fileRecorder(db, n, a, list)
		if len(roots) > 0 {
			var out struct {
				Findings  []fileFinding
				WordPress []struct {
					Root, Version, Locale string
					Plugins               map[string]string
				}
				Errors []string
			}
			if err := call(n.endpoint, "detect.files", map[string]any{"username": a.username, "homeDir": a.home, "roots": roots}, &out); err != nil {
				failed++
				continue
			}
			ok = len(out.Errors) == 0
			for _, f := range out.Findings {
				record(f)
			}
			for _, wp := range out.WordPress {
				ok = verifyWordPress(db, n, a, wp.Root, wp.Version, wp.Locale, wp.Plugins, record) && ok
			}
		}
		if ok {
			scanned = append(scanned, a.id)
		} else {
			failed++
		}
	}
	resolveStale(db, "file", n.id, scanned, start)
	if failed > 0 {
		return fmt.Errorf("%d accounts could not be checked fully", failed)
	}
	return nil
}

// verifyWordPress compares core and each wordpress.org plugin with the official checksums,
// and each plugin that is not on wordpress.org with its local baseline (pluginbase.go). It
// returns false when any part could not be checked fully, so the account's file findings
// are not resolved.
func verifyWordPress(db *sql.DB, n node, a account, root, version, locale string, plugins map[string]string, record func(fileFinding)) bool {
	ok := verifyCore(n, a, root, version, locale, record)
	slugs := make([]string, 0, len(plugins))
	for slug := range plugins {
		slugs = append(slugs, slug)
	}
	sort.Strings(slugs)
	for i, slug := range slugs {
		if i >= 80 {
			return false // shortcut: 80 plugins per site per day, raise it if real sites need more
		}
		ok = verifyPlugin(db, n, a, root, slug, plugins[slug], record) && ok
	}
	return ok
}

// verifyFiles has the agent compare the PHP files below root/base with checksums.
func verifyFiles(n node, a account, root, base string, sums map[string]any, record func(fileFinding)) bool {
	var out struct {
		Findings   []fileFinding
		Incomplete bool
	}
	if err := call(n.endpoint, "detect.wpverify", map[string]any{"username": a.username, "homeDir": a.home, "root": root, "base": base, "sums": sums}, &out); err != nil {
		return false
	}
	for _, f := range out.Findings {
		record(f)
	}
	return !out.Incomplete
}

// verifyCore compares WordPress itself. The version comes from the site's own files: an edited
// version string must not turn the check off quietly. An unlisted release is a finding, and
// the run is incomplete so the account's file findings stay open.
func verifyCore(n node, a account, root, version, locale string, record func(fileFinding)) bool {
	sums, err := coreChecksums(version, locale)
	if err == nil {
		return verifyFiles(n, a, root, "", sums, record)
	}
	if errors.Is(err, errNoSums) {
		record(fileFinding{"wp-unverified", "warning", "WordPress version " + version + " is not listed by wordpress.org: core not verified", root, "version " + version, nil})
	}
	return false
}

// verifyPlugin compares one plugin.
func verifyPlugin(db *sql.DB, n node, a account, root, slug, version string, record func(fileFinding)) bool {
	dir := root + "/wp-content/plugins/" + slug
	sums, err := pluginChecksums(slug, version)
	if err == nil && len(sums) > 0 {
		return verifyFiles(n, a, root, "wp-content/plugins/"+slug, sums, record)
	}
	if err != nil && !errors.Is(err, errNoSums) {
		return false
	}
	// Not on wordpress.org (a premium plugin): its local baseline. Listed there under another
	// version: the version header may be forged.
	known, err := pluginListed(slug)
	if err != nil {
		return false
	}
	if known {
		record(fileFinding{"wp-unverified", "warning", "Plugin " + slug + " " + version + " is not a release wordpress.org lists: not verified", dir, "version " + version, nil})
		return false
	}
	// The baseline shows later changes only: a copy with planted code has been so from the start.
	// Not for a copy an administrator trusts.
	if base, _ := loadPluginBaseline(db, PluginScope(a.id, dir)); base.Source != "admin" || base.Version != version {
		record(fileFinding{"plugin-unverified", "info", "Plugin " + slug + " " + version + " is not on wordpress.org: it cannot be verified", dir,
			"version " + version + ". Compare it with a copy from its maker if it did not come from there.", nil})
	}
	return verifyLocalPlugin(db, n, a, root, slug, version, record)
}

// ---- cloaking ----

func checkCloak(db *sql.DB, n node, start time.Time) error {
	list := sites(db, n.id)
	byDomain := map[string]site{}
	domains := []string{}
	for _, s := range list {
		byDomain[s.domain] = s
		domains = append(domains, s.domain)
	}
	failed := 0
	// 10 sites per call: each takes up to 40 s, and one call must end within 10 minutes.
	for i := 0; i < len(domains); i += 10 {
		end := i + 10
		if end > len(domains) {
			end = len(domains)
		}
		var out struct {
			Findings []struct{ Domain, Severity, Detail string }
			Errors   map[string]string
		}
		if err := call(n.endpoint, "detect.cloak", map[string]any{"domains": domains[i:end]}, &out); err != nil {
			failed++
			continue
		}
		for _, f := range out.Findings {
			s := byDomain[f.Domain]
			Record(db, Finding{NodeID: n.id, AccountID: s.accountID, SiteID: s.id, Kind: "cloak", Rule: "cloaking", Severity: f.Severity,
				Title: "Search engines see a different page on " + f.Domain, Key: f.Domain, Details: map[string]any{"detail": f.Detail}})
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d groups of sites could not be fetched", failed)
	}
	resolveStale(db, "cloak", n.id, nil, start) // only after every site was fetched
	return nil
}
