package api

// Security › Detections (docs/DETECTIONS.md): the findings registry of internal/detectsched
// and the administrator's reactions. A reaction names only the finding; what it acts on
// (pid, path, address, WordPress user) comes from the stored finding, and the agent checks
// it again. Every reaction and status change is audit-logged; none runs on its own.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"otonopanel/v3/internal/detectsched"
)

// detectionFinding is one row of detection_findings with its account and site names.
type detectionFinding struct {
	ID        int64          `json:"id"`
	NodeID    int64          `json:"nodeId"`
	AccountID int64          `json:"accountId"`
	Account   string         `json:"account"`
	SiteID    int64          `json:"siteId"`
	Domain    string         `json:"domain"`
	Kind      string         `json:"kind"`
	Rule      string         `json:"rule"`
	Severity  string         `json:"severity"`
	Title     string         `json:"title"`
	Details   map[string]any `json:"details"`
	Status    string         `json:"status"`
	Note      string         `json:"note"`
	SeenCount int            `json:"seenCount"`
	FirstSeen any            `json:"firstSeen"`
	LastSeen  any            `json:"lastSeen"`
	Actions   []string       `json:"actions"`
}

const detectionSelect = `SELECT f.id,COALESCE(f.node_id,0),COALESCE(f.account_id,0),COALESCE(a.username,''),COALESCE(f.site_id,0),COALESCE(s.domain,''),
	f.kind,f.rule,f.severity,f.title,COALESCE(f.details,'{}'),f.status,f.note,f.seen_count,f.first_seen,f.last_seen
	FROM detection_findings f LEFT JOIN accounts a ON a.id=f.account_id LEFT JOIN sites s ON s.id=f.site_id`

func scanDetection(row interface{ Scan(...any) error }) (detectionFinding, error) {
	var f detectionFinding
	var details []byte
	err := row.Scan(&f.ID, &f.NodeID, &f.AccountID, &f.Account, &f.SiteID, &f.Domain, &f.Kind, &f.Rule, &f.Severity, &f.Title, &details,
		&f.Status, &f.Note, &f.SeenCount, &f.FirstSeen, &f.LastSeen)
	if err != nil {
		return f, err
	}
	f.Details = map[string]any{}
	_ = json.Unmarshal(details, &f.Details)
	f.Actions = detectionActions(f)
	return f, nil
}

// detectionActions lists the reactions a finding allows.
func detectionActions(f detectionFinding) []string {
	out := []string{}
	switch {
	case f.Kind == "process" && f.Details["pid"] != nil:
		out = append(out, "kill")
	case f.Rule == "plugin-too-large":
		// Its path is the plugin folder and a partial list cannot be trusted: no reaction.
	case (f.Rule == "plugin-version-changed" || f.Rule == "plugin-unverified") && f.AccountID > 0:
		out = append(out, "trust-baseline") // its path is the plugin folder: nothing to quarantine
	case (f.Rule == "plugin-changed" || f.Rule == "plugin-new-php") && f.AccountID > 0:
		out = append(out, "quarantine", "restore", "trust-baseline")
	case (f.Kind == "file" || f.Kind == "malware") && !slices.Contains(detectsched.MalwareProblem, f.Rule) && f.AccountID > 0:
		out = append(out, "quarantine", "restore")
	case f.Rule == "webshell-hit" && f.AccountID > 0:
		out = append(out, "quarantine", "restore", "block-ip")
	case f.Rule == "login-flood" && f.AccountID > 0:
		out = append(out, "block-ip")
	case f.Kind == "mail" && f.AccountID > 0:
		out = append(out, "hold-mail", "release-mail")
	case f.Rule == "new-admin" && (f.Details["app"] == "wordpress" || f.Details["app"] == "opencart" || f.Details["app"] == "prestashop"):
		out = append(out, "disable-admin", "restore-admin")
	}
	return out
}

// detections is GET /api/security/detections: the sites with their state, the findings
// (?status=open|all, ?kind=, ?accountId=), the last runs and the settings.
func (s *Server) detections(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	q := r.URL.Query()
	where, args := []string{"1=1"}, []any{}
	switch status := q.Get("status"); status {
	case "", "open":
		where = append(where, "f.status='open'")
	case "all":
	case "ignored", "false_positive", "resolved":
		where = append(where, "f.status=?")
		args = append(args, status)
	default:
		writeError(w, 400, "invalid_status", "Invalid status")
		return
	}
	if kind := q.Get("kind"); kind != "" {
		where = append(where, "f.kind=?")
		args = append(args, kind)
	}
	if id, err := parseInt64(q.Get("accountId")); err == nil && id > 0 {
		where = append(where, "f.account_id=?")
		args = append(args, id)
	}
	rows, err := s.Store.DB.Query(detectionSelect+" WHERE "+strings.Join(where, " AND ")+
		" ORDER BY f.status='open' DESC, FIELD(f.severity,'critical','warning','info'), f.last_seen DESC LIMIT 1000", args...)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	findings := []detectionFinding{}
	for rows.Next() {
		if f, err := scanDetection(rows); err == nil {
			findings = append(findings, f)
		}
	}
	rows.Close()
	// A site is compromised with an open critical finding, suspicious with an open warning.
	sites := []map[string]any{}
	if rows, err := s.Store.DB.Query(`SELECT s.id,s.domain,a.id,a.username,
		SUM(f.status='open' AND f.severity='critical'),SUM(f.status='open' AND f.severity='warning')
		FROM sites s JOIN accounts a ON a.id=s.account_id LEFT JOIN detection_findings f ON f.site_id=s.id
		WHERE a.status<>'terminated' GROUP BY s.id,s.domain,a.id,a.username ORDER BY 5 DESC, 6 DESC, s.domain LIMIT 5000`); err == nil {
		for rows.Next() {
			var id, accountID int64
			var domain, username string
			var critical, warning sql.NullInt64
			if rows.Scan(&id, &domain, &accountID, &username, &critical, &warning) == nil {
				state := "clean"
				if critical.Int64 > 0 {
					state = "compromised"
				} else if warning.Int64 > 0 {
					state = "suspicious"
				}
				sites = append(sites, map[string]any{"id": id, "domain": domain, "accountId": accountID, "account": username,
					"state": state, "critical": critical.Int64, "warning": warning.Int64})
			}
		}
		rows.Close()
	}
	runs := []map[string]any{}
	if rows, err := s.Store.DB.Query(`SELECT r.check_name,COALESCE(n.name,''),r.started_at,r.finished_at,r.error FROM detection_runs r
		LEFT JOIN nodes n ON n.id=r.node_id ORDER BY r.check_name,n.name`); err == nil {
		for rows.Next() {
			var check, node, msg string
			var started, finished any
			if rows.Scan(&check, &node, &started, &finished, &msg) == nil {
				runs = append(runs, map[string]any{"check": check, "node": node, "startedAt": started, "finishedAt": finished, "error": msg})
			}
		}
		rows.Close()
	}
	writeJSON(w, 200, map[string]any{"findings": findings, "sites": sites, "runs": runs, "running": detectsched.Running(),
		"cloak": detectsched.CloakEnabled(s.Store.DB)})
}

// detectionEvents is GET /api/security/detections/{id}: one finding with its history.
func (s *Server) detectionEvents(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid finding")
		return
	}
	f, err := scanDetection(s.Store.DB.QueryRow(detectionSelect+" WHERE f.id=?", id))
	if err != nil {
		writeError(w, 404, "not_found", "Finding not found")
		return
	}
	events := []map[string]any{}
	if rows, err := s.Store.DB.Query("SELECT action,actor,ok,COALESCE(result,'{}'),undone_at,created_at FROM detection_events WHERE finding_id=? ORDER BY id DESC LIMIT 200", id); err == nil {
		for rows.Next() {
			var action, actor string
			var okv bool
			var result []byte
			var undone, created any
			if rows.Scan(&action, &actor, &okv, &result, &undone, &created) == nil {
				detail := map[string]any{}
				_ = json.Unmarshal(result, &detail)
				delete(detail, "capabilities") // stays server-side: only the restore needs it
				if ids, ok := detail["ids"].([]any); ok {
					detail["ids"] = len(ids) // up to 20000 queue ids: the count is enough here
				}
				events = append(events, map[string]any{"action": action, "actor": actor, "ok": okv, "result": detail, "undoneAt": undone, "createdAt": created})
			}
		}
		rows.Close()
	}
	writeJSON(w, 200, map[string]any{"finding": f, "events": events})
}

// detectionEvent writes the history row and the audit log entry of one change.
func (s *Server) detectionEvent(r *http.Request, f detectionFinding, action string, ok bool, result map[string]any) {
	user := currentUser(r)
	raw, _ := json.Marshal(result)
	_, _ = s.Store.DB.Exec("INSERT INTO detection_events(finding_id,action,actor,ok,result) VALUES (?,?,?,?,?)", f.ID, action, user.Username, ok, raw)
	meta := map[string]any{"rule": f.Rule, "title": f.Title, "ok": ok, "accountId": f.AccountID}
	for k, v := range result {
		// A WordPress user's roles and the held queue ids (up to 20000) stay out of the audit log.
		if k != "capabilities" && k != "ids" {
			meta[k] = v
		}
	}
	_ = s.Store.Audit(user.ID, user.Username, "detection."+action, "detection", strconv.FormatInt(f.ID, 10), meta)
}

// detectionStatus is POST /api/security/detections/{id}/status {status, note}.
func (s *Server) detectionStatus(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid finding")
		return
	}
	var body struct{ Status, Note string }
	if !decode(w, r, &body) {
		return
	}
	if body.Status != "open" && body.Status != "ignored" && body.Status != "false_positive" && body.Status != "resolved" {
		writeError(w, 400, "invalid_status", "Status must be open, ignored, false_positive or resolved")
		return
	}
	body.Note = detectsched.Truncate(body.Note, 250)
	f, err := scanDetection(s.Store.DB.QueryRow(detectionSelect+" WHERE f.id=?", id))
	if err != nil {
		writeError(w, 404, "not_found", "Finding not found")
		return
	}
	_, err = s.Store.DB.Exec("UPDATE detection_findings SET status=?,note=?,resolved_at=IF(?='resolved',UTC_TIMESTAMP(3),NULL) WHERE id=?", body.Status, body.Note, body.Status, id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	// A known administrator joins the baseline, so the next check does not report it again.
	if f.Rule == "new-admin" && (body.Status == "ignored" || body.Status == "false_positive") {
		database, _ := f.Details["database"].(string)
		prefix, _ := f.Details["prefix"].(string)
		scope := detectsched.AdminScope(f.AccountID, database, prefix)
		var raw []byte
		list := []string{}
		if s.Store.DB.QueryRow("SELECT value FROM detection_baselines WHERE scope=?", scope).Scan(&raw) == nil {
			_ = json.Unmarshal(raw, &list)
		}
		detectsched.SetBaseline(s.Store.DB, scope, append(list, fmt.Sprint(f.Details["userId"])))
	}
	s.detectionEvent(r, f, "status."+body.Status, true, map[string]any{"note": body.Note})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// detectionAccount returns the account's user, home and its node's endpoint.
func (s *Server) detectionAccount(accountID int64) (username, home, endpoint string, err error) {
	err = s.Store.DB.QueryRow("SELECT a.username,a.home_dir,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?", accountID).Scan(&username, &home, &endpoint)
	return
}

// lastUndoable is the newest successful event of action not yet undone.
func (s *Server) lastUndoable(findingID int64, action string) (int64, map[string]any, bool) {
	var id int64
	var raw []byte
	if s.Store.DB.QueryRow("SELECT id,COALESCE(result,'{}') FROM detection_events WHERE finding_id=? AND action=? AND ok=1 AND undone_at IS NULL ORDER BY id DESC LIMIT 1", findingID, action).Scan(&id, &raw) != nil {
		return 0, nil, false
	}
	result := map[string]any{}
	_ = json.Unmarshal(raw, &result)
	return id, result, true
}

// findingIPs are the client addresses a finding names.
func findingIPs(f detectionFinding) map[string]bool {
	out := map[string]bool{}
	if ip, ok := f.Details["ip"].(string); ok {
		out[ip] = true
	}
	if top, ok := f.Details["topIPs"].(map[string]any); ok {
		for ip := range top {
			out[ip] = true
		}
	}
	return out
}

// detectionAction is POST /api/security/detections/{id}/action {action, ip}.
func (s *Server) detectionAction(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid finding")
		return
	}
	var body struct{ Action, IP string }
	if !decode(w, r, &body) {
		return
	}
	f, err := scanDetection(s.Store.DB.QueryRow(detectionSelect+" WHERE f.id=?", id))
	if err != nil {
		writeError(w, 404, "not_found", "Finding not found")
		return
	}
	allowed := false
	for _, a := range f.Actions {
		allowed = allowed || a == body.Action
	}
	if !allowed {
		writeError(w, 400, "invalid_action", "This finding does not allow that action")
		return
	}
	result, status, err := s.runDetectionAction(r, f, body.Action, body.IP)
	if err != nil {
		s.detectionEvent(r, f, body.Action, false, map[string]any{"error": err.Error()})
		writeError(w, status, "action_failed", err.Error())
		return
	}
	s.detectionEvent(r, f, body.Action, true, result)
	delete(result, "capabilities")
	delete(result, "ids")
	writeJSON(w, 200, map[string]any{"ok": true, "result": result})
}

// runDetectionAction does one reaction. It returns the result to keep (what an undo
// needs), or an HTTP status and the error.
func (s *Server) runDetectionAction(r *http.Request, f detectionFinding, action, ip string) (map[string]any, int, error) {
	var username, home, endpoint string
	if f.AccountID > 0 {
		var err error
		if username, home, endpoint, err = s.detectionAccount(f.AccountID); err != nil {
			return nil, 404, errors.New("the account is gone")
		}
	}
	str := func(key string) string { v, _ := f.Details[key].(string); return v }
	switch action {
	case "kill":
		// The process runs on the node that saw it, whatever account it belongs to.
		if err := s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=?", f.NodeID).Scan(&endpoint); err != nil {
			return nil, 404, errors.New("the server is gone")
		}
		result, err := s.Agent.Call(endpoint, "detect.kill", map[string]any{"pid": f.Details["pid"], "uid": f.Details["uid"], "start": str("start")})
		if err != nil {
			return nil, 502, err
		}
		if killed, _ := result["killed"].(bool); !killed {
			return nil, 409, fmt.Errorf("not killed: %v", result["reason"])
		}
		return map[string]any{"pid": f.Details["pid"]}, 0, nil
	case "quarantine":
		// The quarantine outside the home (docs/MALWARE.md). It finishes the finding.
		result, err := detectsched.MalwareTake(s.Store.DB, f.ID, "quarantine", currentUser(r).Username, "admin")
		if err != nil {
			return nil, 502, err
		}
		return result, 0, nil
	case "restore":
		var itemID int64
		if s.Store.DB.QueryRow("SELECT id FROM malware_quarantine WHERE finding_id=? AND status='kept' ORDER BY id DESC LIMIT 1", f.ID).Scan(&itemID) == nil {
			item, err := detectsched.LoadQuarantineItem(s.Store.DB, itemID)
			if err == nil {
				err = detectsched.MalwareEnd(s.Store.DB, item, "restore", currentUser(r).Username)
			}
			if err != nil {
				return nil, 502, err
			}
			return map[string]any{"path": item.Path}, 0, nil
		}
		// Files from before that quarantine existed are in the account's ~/.otono-quarantine.
		eventID, saved, ok := s.lastUndoable(f.ID, "quarantine")
		if !ok {
			return nil, 409, errors.New("nothing quarantined to restore")
		}
		if _, err := s.Agent.Call(endpoint, "detect.quarantine", map[string]any{"username": username, "homeDir": home, "action": "restore",
			"path": saved["path"], "quarantined": saved["quarantined"], "mode": saved["mode"]}); err != nil {
			return nil, 502, err
		}
		_, _ = s.Store.DB.Exec("UPDATE detection_events SET undone_at=UTC_TIMESTAMP(3) WHERE id=?", eventID)
		_, _ = s.Store.DB.Exec("UPDATE detection_findings SET status='open',resolved_at=NULL,note='file restored' WHERE id=?", f.ID)
		return map[string]any{"path": saved["path"]}, 0, nil
	case "block-ip":
		if !findingIPs(f)[ip] {
			return nil, 400, errors.New("choose an address this finding names")
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil || addr.Zone() != "" || addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
			return nil, 400, errors.New("this address cannot be blocked")
		}
		if s.ipAllowed(ip) || ip == clientIP(r) {
			return nil, 400, errors.New("this address is on the allowlist or is your own")
		}
		if panelServerAddr(s.Store.DB, addr) {
			return nil, 400, errors.New("this is a server of the panel")
		}
		if reason := stackModulesOff(s.nodeStack(s.accountNode(f.AccountID)))["ip_blocker"]; reason != "" {
			return nil, 409, errors.New(reason)
		}
		if _, err := s.Store.DB.Exec("INSERT IGNORE INTO ip_blocks(account_id,cidr,note) VALUES (?,?,?)", f.AccountID, ip, fmt.Sprintf("Detection #%d", f.ID)); err != nil {
			return nil, 500, err
		}
		if err := s.applyIPBlocks(f.AccountID); err != nil {
			return nil, 502, err
		}
		return map[string]any{"ip": ip, "undo": "Security > IP blocker"}, 0, nil
	case "hold-mail", "release-mail":
		// shortcut: holds the account's mail queued now, by the sender's domain; new mail is not stopped (the panel has no per-account outgoing suspend), add one when needed.
		if action == "release-mail" {
			// Only the messages the hold put aside: mail held for other reasons stays held.
			// Every hold of the finding that is still open, newest first (at most 50).
			released, holds := 0, 0
			for ; holds < 50; holds++ {
				eventID, saved, ok := s.lastUndoable(f.ID, "hold-mail")
				if !ok {
					break
				}
				result, err := s.Agent.Call(endpoint, "detect.mailhold", map[string]any{"action": "release", "ids": saved["ids"]})
				if err != nil {
					return nil, 502, err
				}
				if _, err := s.Store.DB.Exec("UPDATE detection_events SET undone_at=UTC_TIMESTAMP(3) WHERE id=?", eventID); err != nil {
					return nil, 500, err
				}
				if n, ok := result["count"].(float64); ok {
					released += int(n)
				}
			}
			if holds == 0 {
				return nil, 409, errors.New("nothing held to release")
			}
			return map[string]any{"messages": released, "holds": holds}, 0, nil
		}
		rows, err := s.Store.DB.Query("SELECT domain FROM sites WHERE account_id=?", f.AccountID)
		if err != nil {
			return nil, 500, err
		}
		domains := []string{}
		for rows.Next() {
			var d string
			if rows.Scan(&d) == nil {
				domains = append(domains, strings.ToLower(d))
			}
		}
		rows.Close()
		if len(domains) == 0 {
			return nil, 409, errors.New("the account has no domains")
		}
		result, err := s.Agent.Call(endpoint, "detect.mailhold", map[string]any{"action": "hold", "domains": domains})
		if err != nil {
			return nil, 502, err
		}
		return map[string]any{"messages": result["count"], "ids": result["ids"], "domains": domains}, 0, nil
	case "trust-baseline":
		// A new local baseline of the premium plugin from its files now (docs/DETECTIONS.md).
		dir, version := str("plugin"), str("version")
		if dir == "" || !strings.HasPrefix(dir, home+"/") {
			return nil, 409, errors.New("the finding names no plugin of the account")
		}
		count, err := detectsched.TrustPlugin(s.Store.DB, endpoint, f.AccountID, username, home, dir, version, str("digest"), currentUser(r).Username)
		if err != nil {
			return nil, 409, err
		}
		// Every open finding of that plugin folder is answered by the new baseline.
		res, _ := s.Store.DB.Exec(`UPDATE detection_findings SET status='resolved',resolved_at=UTC_TIMESTAMP(3),note='plugin baseline trusted'
			WHERE kind='file' AND status='open' AND account_id=? AND rule IN ('plugin-changed','plugin-new-php','plugin-version-changed','plugin-too-large','plugin-unverified') AND JSON_VALUE(details,'$.plugin')=?`, f.AccountID, dir)
		resolved := int64(0)
		if res != nil {
			resolved, _ = res.RowsAffected()
		}
		return map[string]any{"plugin": dir, "version": version, "files": count, "resolved": resolved}, 0, nil
	case "disable-admin", "restore-admin":
		database, prefix := str("database"), str("prefix")
		var owned int
		_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM account_databases WHERE account_id=? AND name=?", f.AccountID, database).Scan(&owned)
		if owned == 0 {
			return nil, 409, errors.New("the database no longer belongs to the account")
		}
		userID, err := strconv.Atoi(fmt.Sprint(f.Details["userId"]))
		if err != nil || userID <= 0 {
			return nil, 400, errors.New("invalid administrator")
		}
		app := str("app")
		payload := map[string]any{"username": username, "database": database, "prefix": prefix, "userPrefix": str("userPrefix"), "app": app, "userId": userID}
		if action == "disable-admin" {
			payload["action"] = "disable"
			result, err := s.Agent.Call(endpoint, "detect.wpadmin", payload)
			if err != nil {
				return nil, 502, err
			}
			return map[string]any{"userId": userID, "login": f.Details["login"], "capabilities": result["capabilities"]}, 0, nil
		}
		eventID, saved, ok := s.lastUndoable(f.ID, "disable-admin")
		if !ok {
			return nil, 409, errors.New("nothing disabled to restore")
		}
		payload["action"] = "restore"
		if app == "" || app == "wordpress" { // findings from before the app field are WordPress
			payload["capabilities"] = saved["capabilities"]
		}
		if _, err := s.Agent.Call(endpoint, "detect.wpadmin", payload); err != nil {
			return nil, 502, err
		}
		_, _ = s.Store.DB.Exec("UPDATE detection_events SET undone_at=UTC_TIMESTAMP(3) WHERE id=?", eventID)
		return map[string]any{"userId": userID, "login": f.Details["login"]}, 0, nil
	}
	return nil, 400, errors.New("unknown action")
}

// detectionRun is POST /api/security/detections/run {check}: runs one check now, in the
// background.
func (s *Server) detectionRun(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct{ Check string }
	if !decode(w, r, &body) {
		return
	}
	if _, ok := detectsched.Checks[body.Check]; !ok {
		writeError(w, 400, "invalid_check", "Unknown check")
		return
	}
	for _, c := range detectsched.Running() {
		if c == body.Check {
			writeError(w, 409, "running", "This check is already running")
			return
		}
	}
	go detectsched.Run(s.Store.DB, body.Check)
	user := currentUser(r)
	_ = s.Store.Audit(user.ID, user.Username, "detection.run", "detection", body.Check, nil)
	writeJSON(w, 202, map[string]any{"started": body.Check})
}

// detectionSettings is PUT /api/security/detections/settings {cloak}.
func (s *Server) detectionSettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct{ Cloak bool }
	if !decode(w, r, &body) {
		return
	}
	raw, _ := json.Marshal(body.Cloak)
	if _, err := s.Store.DB.Exec("INSERT INTO settings(setting_key,setting_value) VALUES ('security.detect.cloak',?) ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)", raw); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	user := currentUser(r)
	_ = s.Store.Audit(user.ID, user.Username, "detection.settings", "detection", "cloak", map[string]any{"cloak": body.Cloak})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// panelServerAddr reports whether addr is this server's own address or a node's host.
func panelServerAddr(db *sql.DB, addr netip.Addr) bool {
	if local, err := net.InterfaceAddrs(); err == nil {
		for _, a := range local {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap() == addr.Unmap() {
				return true
			}
		}
	}
	rows, err := db.Query("SELECT endpoint FROM nodes WHERE status<>'joining' AND replaced_by IS NULL")
	if err != nil {
		return true // unknown: refuse rather than block a server
	}
	defer rows.Close()
	for rows.Next() {
		var endpoint string
		if rows.Scan(&endpoint) != nil {
			continue
		}
		if u, err := url.Parse(endpoint); err == nil {
			if host, err := netip.ParseAddr(u.Hostname()); err == nil && host.Unmap() == addr.Unmap() {
				return true
			}
		}
	}
	return false
}
