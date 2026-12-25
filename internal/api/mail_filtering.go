package api

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Mail filtering (agent mailscan.go): message log, quarantine and per-domain spam policies.
// Admins see every domain; an account (feature mail_accounts) sees and changes only its own
// mail domains: the agent gets the list and refuses anything outside it. Server settings
// (server default policy, retention, digests) are admin only. It is on while MailScanner is on.

var mailFilterIDRE = regexp.MustCompile(`^[0-9a-f]{24}$`)

// mailFilterScope returns the agent endpoint and, for an account, its mail domains.
// domains is nil for an admin (every domain).
// An admin sees one server at a time (?node=, server_choice.go).
func (s *Server) mailFilterScope(w http.ResponseWriter, r *http.Request) (endpoint string, domains []string, ok bool) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return "", nil, false
	}
	if scope == 0 {
		server, ok := s.chosenServer(w, r)
		return server.endpoint, nil, ok
	}
	if err := s.Store.DB.QueryRow(`SELECT n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, scope).Scan(&endpoint); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return "", nil, false
	}
	rows, err := s.Store.DB.Query(`SELECT domain FROM mail_domains WHERE account_id=? ORDER BY domain`, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return "", nil, false
	}
	defer rows.Close()
	domains = []string{}
	for rows.Next() {
		var d string
		if rows.Scan(&d) == nil {
			domains = append(domains, strings.ToLower(d))
		}
	}
	return endpoint, domains, true
}

// mailFilterCall runs a mail.scan action; an account's calls always carry its domains.
func (s *Server) mailFilterCall(w http.ResponseWriter, endpoint string, domains []string, action string, payload map[string]any) (map[string]any, bool) {
	payload["action"] = action
	if domains != nil {
		payload["domains"] = domains
	} else {
		delete(payload, "domains")
	}
	result, err := s.Agent.Call(endpoint, "mail.scan", payload)
	if err != nil {
		if strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), "unknown domain") {
			writeError(w, 404, "not_found", err.Error())
		} else {
			writeError(w, 400, "mail_filter", err.Error())
		}
		return nil, false
	}
	return result, true
}

const mailFilterOffText = "Mail filtering is not turned on for this server."

// mailFilterOff: MailScanner and Mail filtering are off on the account's server. The agent refuses an
// account's calls then; this takes the page out of the menu. No answer within two
// seconds leaves the page there: the whole menu waits for this.
func (s *Server) mailFilterOff(accountID int64) bool {
	var endpoint string
	if s.Store.DB.QueryRow(`SELECT n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, accountID).Scan(&endpoint) != nil {
		return false
	}
	off := make(chan bool, 1)
	go func() {
		result, err := s.Agent.Call(endpoint, "mail.scan", map[string]any{"action": "state"})
		off <- err == nil && result["on"] == false
	}()
	select {
	case v := <-off:
		return v
	case <-time.After(2 * time.Second):
		return false
	}
}

func (s *Server) mailFilterAudit(r *http.Request, action, target string, meta map[string]any) {
	u := currentUser(r)
	if meta == nil {
		meta = map[string]any{}
	}
	meta["ip"] = clientIP(r)
	if u.Role == "admin" {
		meta = onNode(r, meta)
	}
	_ = s.Store.Audit(u.ID, u.Username, action, "mail_filter", target, meta)
}

// GET/PUT /api/mailfilter/config (admin)
func (s *Server) mailFilterConfig(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	server, ok := s.chosenServer(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		if result, ok := s.mailFilterCall(w, server.endpoint, nil, "config.get", map[string]any{}); ok {
			writeJSON(w, 200, result)
		}
		return
	}
	var body map[string]any
	if !decode(w, r, &body) {
		return
	}
	result, ok := s.mailFilterCall(w, server.endpoint, nil, "config.set", map[string]any{"config": body})
	if !ok {
		return
	}
	s.mailFilterAudit(r, "mailfilter.config", "server", map[string]any{"config": result["config"]})
	writeJSON(w, 200, result)
}

// GET /api/mailfilter/domains: the caller's mail domains with their policies.
func (s *Server) mailFilterDomains(w http.ResponseWriter, r *http.Request) {
	endpoint, domains, ok := s.mailFilterScope(w, r)
	if !ok {
		return
	}
	names := domains
	if names == nil {
		rows, err := s.Store.DB.Query(`SELECT m.domain FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id
			WHERE n.endpoint=? ORDER BY m.domain`, endpoint)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		defer rows.Close()
		names = []string{}
		for rows.Next() {
			var d string
			if rows.Scan(&d) == nil {
				names = append(names, strings.ToLower(d))
			}
		}
	}
	if result, ok := s.mailFilterCall(w, endpoint, domains, "domain.get", map[string]any{"names": names}); ok {
		writeJSON(w, 200, result)
	}
}

// PUT /api/mailfilter/domains/{domain} {policy}
func (s *Server) mailFilterDomainSet(w http.ResponseWriter, r *http.Request) {
	endpoint, domains, ok := s.mailFilterScope(w, r)
	if !ok {
		return
	}
	domain := strings.ToLower(r.PathValue("domain"))
	var exists int
	_ = s.Store.DB.QueryRow(`SELECT COUNT(*) FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id
		WHERE m.domain=? AND n.endpoint=?`, domain, endpoint).Scan(&exists)
	if exists == 0 || domains != nil && !slices.Contains(domains, domain) { // the agent checks it as well
		writeError(w, 404, "not_found", "Mail domain not found")
		return
	}
	var body map[string]any
	if !decode(w, r, &body) {
		return
	}
	result, ok := s.mailFilterCall(w, endpoint, domains, "domain.set", map[string]any{"domain": domain, "policy": body})
	if !ok {
		return
	}
	s.mailFilterAudit(r, "mailfilter.domain", domain, map[string]any{"policy": result["policy"]})
	writeJSON(w, 200, result)
}

// GET /api/mailfilter/log?days=&q=&verdict=&status=&limit=&offset=
func (s *Server) mailFilterLog(w http.ResponseWriter, r *http.Request) {
	endpoint, domains, ok := s.mailFilterScope(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	payload := map[string]any{"q": q.Get("q"), "verdict": q.Get("verdict"), "status": q.Get("status")}
	for _, k := range []string{"days", "limit", "offset"} {
		if n, err := strconv.Atoi(q.Get(k)); err == nil {
			payload[k] = n
		}
	}
	if result, ok := s.mailFilterCall(w, endpoint, domains, "log", payload); ok {
		writeJSON(w, 200, result)
	}
}

// GET /api/mailfilter/quarantine?q=&limit=&offset=
func (s *Server) mailFilterQuarantine(w http.ResponseWriter, r *http.Request) {
	endpoint, domains, ok := s.mailFilterScope(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	payload := map[string]any{"q": q.Get("q")}
	for _, k := range []string{"limit", "offset"} {
		if n, err := strconv.Atoi(q.Get(k)); err == nil {
			payload[k] = n
		}
	}
	if result, ok := s.mailFilterCall(w, endpoint, domains, "quarantine.list", payload); ok {
		writeJSON(w, 200, result)
	}
}

// GET /api/mailfilter/quarantine/{id}: headers and a text rendering (never HTML).
func (s *Server) mailFilterMessage(w http.ResponseWriter, r *http.Request) {
	endpoint, domains, ok := s.mailFilterScope(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !mailFilterIDRE.MatchString(id) {
		writeError(w, 404, "not_found", "Message not found")
		return
	}
	if result, ok := s.mailFilterCall(w, endpoint, domains, "quarantine.view", map[string]any{"id": id}); ok {
		writeJSON(w, 200, result)
	}
}

// POST /api/mailfilter/quarantine/{id}/{action}: release, delete, spam (learn) or ham (learn and release).
func (s *Server) mailFilterMessageAction(w http.ResponseWriter, r *http.Request) {
	endpoint, domains, ok := s.mailFilterScope(w, r)
	if !ok {
		return
	}
	id, action := r.PathValue("id"), r.PathValue("action")
	if !mailFilterIDRE.MatchString(id) {
		writeError(w, 404, "not_found", "Message not found")
		return
	}
	switch action {
	case "release", "delete", "spam", "ham":
	default:
		writeError(w, 400, "validation_failed", "Action must be release, delete, spam or ham")
		return
	}
	view, ok := s.mailFilterCall(w, endpoint, domains, "quarantine.view", map[string]any{"id": id})
	if !ok {
		return
	}
	result, ok := s.mailFilterCall(w, endpoint, domains, "quarantine."+action, map[string]any{"id": id})
	if !ok {
		return
	}
	meta, _ := view["meta"].(map[string]any)
	s.mailFilterAudit(r, "mailfilter.quarantine."+action, id, map[string]any{"recipient": meta["recipient"], "sender": meta["sender"], "subject": meta["subject"]})
	writeJSON(w, 200, result)
}

// POST /api/mailfilter/digest (admin): send today's digests now.
func (s *Server) mailFilterDigest(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	server, ok := s.chosenServer(w, r)
	if !ok {
		return
	}
	result, ok := s.mailFilterCall(w, server.endpoint, nil, "digest.run", map[string]any{})
	if !ok {
		return
	}
	s.mailFilterAudit(r, "mailfilter.digest", "server", map[string]any{"sent": result["sent"]})
	writeJSON(w, 200, result)
}

// GET /api/mailfilter/bans (admin): clients the auto-ban blocked, newest first.
func (s *Server) mailFilterBans(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	server, ok := s.chosenServer(w, r)
	if !ok {
		return
	}
	if result, ok := s.mailFilterCall(w, server.endpoint, nil, "bans", map[string]any{}); ok {
		writeJSON(w, 200, result)
	}
}

// GET /api/mailfilter/stats?days=7|30|90: daily counts and top lists (an account: its domains).
func (s *Server) mailFilterStats(w http.ResponseWriter, r *http.Request) {
	extendWriteDeadline(w, 2*time.Minute) // 90 days of log files
	endpoint, domains, ok := s.mailFilterScope(w, r)
	if !ok {
		return
	}
	payload := map[string]any{}
	if n, err := strconv.Atoi(r.URL.Query().Get("days")); err == nil {
		payload["days"] = n
	}
	if result, ok := s.mailFilterCall(w, endpoint, domains, "stats", payload); ok {
		writeJSON(w, 200, result)
	}
}

// GET /api/mailfilter/doctor (admin): health of the filter chain; POST .../doctor/fix {"id"} repairs
// the panel's own wiring.
func (s *Server) mailFilterDoctor(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	server, ok := s.chosenServer(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		if result, ok := s.mailFilterCall(w, server.endpoint, nil, "doctor", map[string]any{}); ok {
			writeJSON(w, 200, result)
		}
		return
	}
	var body struct{ ID string }
	if !decode(w, r, &body) {
		return
	}
	result, ok := s.mailFilterCall(w, server.endpoint, nil, "doctor.fix", map[string]any{"id": body.ID})
	if !ok {
		return
	}
	s.mailFilterAudit(r, "mailfilter.doctor.fix", body.ID, map[string]any{})
	writeJSON(w, 200, result)
}

// GET /api/mailfilter/conftest (admin): postfix check, postconf, doveconf, spamassassin --lint.
func (s *Server) mailFilterConfTest(w http.ResponseWriter, r *http.Request) {
	extendWriteDeadline(w, 3*time.Minute) // spamassassin --lint
	if !requireAdmin(w, r) {
		return
	}
	server, ok := s.chosenServer(w, r)
	if !ok {
		return
	}
	if result, ok := s.mailFilterCall(w, server.endpoint, nil, "conftest", map[string]any{}); ok {
		writeJSON(w, 200, result)
	}
}

// POST /api/mailfilter/simulate (admin) {"recipient","sender","sample":"clean|gtube|eicar"} or
// {"recipient","messageB64"}: what the filter would do; nothing is delivered.
func (s *Server) mailFilterSimulate(w http.ResponseWriter, r *http.Request) {
	extendWriteDeadline(w, 3*time.Minute) // spamc and clamdscan
	if !requireAdmin(w, r) {
		return
	}
	server, ok := s.chosenServer(w, r)
	if !ok {
		return
	}
	var body struct{ Recipient, Sender, Sample, MessageB64 string }
	if !decode(w, r, &body) {
		return
	}
	result, ok := s.mailFilterCall(w, server.endpoint, nil, "simulate", map[string]any{"recipient": body.Recipient, "sender": body.Sender, "sample": body.Sample, "messageB64": body.MessageB64})
	if ok {
		writeJSON(w, 200, result)
	}
}

// GET /api/mailfilter/delivery?target=&ip=&selector=&fresh=1: the delivery test. An account
// tests its own domains only, with this server's IP; the agent limits it to 20 runs an hour.
func (s *Server) mailFilterDelivery(w http.ResponseWriter, r *http.Request) {
	extendWriteDeadline(w, 4*time.Minute) // the agent stops a test after 150 s
	endpoint, domains, ok := s.mailFilterScope(w, r)
	if !ok {
		return
	}
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	q := r.URL.Query()
	payload := map[string]any{"target": q.Get("target"), "ip": q.Get("ip"), "selector": q.Get("selector"), "fresh": q.Get("fresh") == "1", "account": strconv.FormatInt(scope, 10)}
	result, ok := s.mailFilterCall(w, endpoint, domains, "delivery", payload)
	if !ok {
		return
	}
	if result["cached"] != true {
		s.mailFilterAudit(r, "mailfilter.delivery", strings.ToLower(q.Get("target")), map[string]any{"ip": q.Get("ip")})
	}
	writeJSON(w, 200, result)
}

// mailAuditDomains: the caller's mail domains with their ids and whether the panel serves their
// DNS zone (then missing records can be added). nodeID keeps the domains of one server (0: all).
func (s *Server) mailAuditDomains(scope, nodeID int64) (map[string]map[string]any, []string, error) {
	rows, err := s.Store.DB.Query(`SELECT m.id,m.domain,EXISTS(SELECT 1 FROM dns_zones z WHERE z.account_id=m.account_id AND z.domain=m.domain) FROM mail_domains m WHERE (?=0 OR m.account_id=?) AND (?=0 OR EXISTS(SELECT 1 FROM accounts a WHERE a.id=m.account_id AND a.node_id=?)) ORDER BY m.domain`, scope, scope, nodeID, nodeID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	info, names := map[string]map[string]any{}, []string{}
	for rows.Next() {
		var id int64
		var d string
		var zone bool
		if rows.Scan(&id, &d, &zone) == nil {
			d = strings.ToLower(d)
			info[d] = map[string]any{"mailDomainId": id, "zoneHere": zone}
			names = append(names, d)
		}
	}
	return info, names, rows.Err()
}

// GET /api/mailfilter/dnsaudit?fresh=1: SPF, DKIM and DMARC of each of the caller's mail domains.
func (s *Server) mailFilterDNSAudit(w http.ResponseWriter, r *http.Request) {
	extendWriteDeadline(w, 10*time.Minute) // up to 20 s a domain, six at a time
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	endpoint, domains, ok := s.mailFilterScope(w, r)
	if !ok {
		return
	}
	var nodeID int64
	if scope == 0 { // an administrator: the domains whose mail is on the chosen server
		server, ok := s.chosenServer(w, r)
		if !ok {
			return
		}
		nodeID = server.id
	}
	info, names, err := s.mailAuditDomains(scope, nodeID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	result, ok := s.mailFilterCall(w, endpoint, domains, "dnsaudit", map[string]any{"names": names, "fresh": r.URL.Query().Get("fresh") == "1", "account": strconv.FormatInt(scope, 10)})
	if !ok {
		return
	}
	if items, ok := result["items"].([]any); ok {
		for _, it := range items {
			if m, ok := it.(map[string]any); ok {
				if d, _ := m["domain"].(string); info[d] != nil {
					for k, v := range info[d] {
						m[k] = v
					}
				}
			}
		}
	}
	writeJSON(w, 200, result)
}

// POST /api/mailfilter/dnsaudit/repair {"domain"}: add the missing DKIM, SPF and DMARC records to
// a zone the panel serves (an existing SPF or DMARC record is kept as it is).
func (s *Server) mailFilterDNSRepair(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	var body struct{ Domain string }
	if !decode(w, r, &body) {
		return
	}
	info, _, err := s.mailAuditDomains(scope, 0)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	d := info[strings.ToLower(strings.TrimSpace(body.Domain))]
	if d == nil {
		writeError(w, 404, "not_found", "Mail domain not found")
		return
	}
	if d["zoneHere"] != true {
		writeError(w, 400, "validation_failed", "The domain's DNS zone is not on this panel: add the records where its DNS is hosted")
		return
	}
	if _, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'mail.auth','queued',? FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM jobs j WHERE j.type='mail.auth' AND j.status IN ('queued','running') AND JSON_VALUE(j.payload,'$.mailDomainId')=?)`,
		fmt.Sprintf(`{"mailDomainId":%d}`, d["mailDomainId"]), d["mailDomainId"]); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	s.mailFilterAudit(r, "mailfilter.dnsaudit.repair", strings.ToLower(body.Domain), map[string]any{})
	writeJSON(w, 200, map[string]any{"queued": true})
}

var mailArchiveIDRE = regexp.MustCompile(`^[0-9]{8}-[0-9a-f]{24}$`)

// GET /api/mailfilter/archive/{id}: an archived message, as text (never HTML).
func (s *Server) mailFilterArchive(w http.ResponseWriter, r *http.Request) {
	endpoint, domains, ok := s.mailFilterScope(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !mailArchiveIDRE.MatchString(id) {
		writeError(w, 404, "not_found", "Message not found")
		return
	}
	if result, ok := s.mailFilterCall(w, endpoint, domains, "archive.view", map[string]any{"id": id}); ok {
		writeJSON(w, 200, result)
	}
}

// POST /api/mailfilter/archive/{id}/deliver: put the archived copy in the recipient's mailbox again.
func (s *Server) mailFilterArchiveDeliver(w http.ResponseWriter, r *http.Request) {
	endpoint, domains, ok := s.mailFilterScope(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !mailArchiveIDRE.MatchString(id) {
		writeError(w, 404, "not_found", "Message not found")
		return
	}
	view, ok := s.mailFilterCall(w, endpoint, domains, "archive.view", map[string]any{"id": id})
	if !ok {
		return
	}
	result, ok := s.mailFilterCall(w, endpoint, domains, "archive.release", map[string]any{"id": id})
	if !ok {
		return
	}
	meta, _ := view["meta"].(map[string]any)
	s.mailFilterAudit(r, "mailfilter.archive.deliver", id, map[string]any{"recipient": meta["recipient"], "sender": meta["sender"], "subject": meta["subject"]})
	writeJSON(w, 200, result)
}

// GET /api/mailfilter/sarules?version= (admin): the panel's SpamAssassin rules and earlier versions.
// PUT {content}: check with spamassassin --lint, install, restart spamd (the old file comes back
// if spamd fails). POST /api/mailfilter/sarules/restore {version}: the same with an earlier version.
func (s *Server) mailFilterSARules(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	server, ok := s.chosenServer(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		if result, ok := s.mailFilterCall(w, server.endpoint, nil, "sa.get", map[string]any{"version": r.URL.Query().Get("version")}); ok {
			writeJSON(w, 200, result)
		}
		return
	}
	extendWriteDeadline(w, 5*time.Minute) // lint, then a spamd restart
	var body struct{ Content, Version string }
	if !decode(w, r, &body) {
		return
	}
	action, payload := "sa.set", map[string]any{"content": body.Content}
	if r.Method == http.MethodPost {
		action, payload = "sa.restore", map[string]any{"version": body.Version}
	}
	result, ok := s.mailFilterCall(w, server.endpoint, nil, action, payload)
	if !ok {
		return
	}
	s.mailFilterAudit(r, "mailfilter.sarules", "server", map[string]any{"action": action, "version": body.Version, "size": len(body.Content), "changed": result["changed"]})
	writeJSON(w, 200, result)
}

// mailFilterAdmin runs an admin-only mail.scan action on the chosen server.
func (s *Server) mailFilterAdmin(w http.ResponseWriter, r *http.Request, action string, payload map[string]any) (map[string]any, bool) {
	server, ok := s.chosenServer(w, r)
	if !ok {
		return nil, false
	}
	return s.mailFilterCall(w, server.endpoint, nil, action, payload)
}

var mailSnapIDRE = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[a-z-]{1,20}$`)

// /api/mailfilter/snapshots (admin): GET lists, POST takes one; GET {id}/export downloads it,
// DELETE {id} removes it; POST compare|restore {id or dataB64, files[]}.
func (s *Server) mailFilterSnapshots(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id := r.PathValue("id")
	if id != "" && !mailSnapIDRE.MatchString(id) {
		writeError(w, 404, "not_found", "snapshot not found")
		return
	}
	switch op := r.PathValue("op"); {
	case r.Method == http.MethodGet && id != "":
		result, ok := s.mailFilterAdmin(w, r, "snap.export", map[string]any{"id": id})
		if !ok {
			return
		}
		raw, err := base64.StdEncoding.DecodeString(fmt.Sprint(result["dataB64"]))
		if err != nil {
			writeError(w, 500, "internal_error", "bad snapshot data")
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", `attachment; filename="mail-config-`+id+`.tar.gz"`)
		_, _ = w.Write(raw)
	case r.Method == http.MethodGet:
		if result, ok := s.mailFilterAdmin(w, r, "snap.list", map[string]any{}); ok {
			writeJSON(w, 200, result)
		}
	case r.Method == http.MethodDelete:
		if result, ok := s.mailFilterAdmin(w, r, "snap.delete", map[string]any{"id": id}); ok {
			s.mailFilterAudit(r, "mailfilter.snapshot.delete", id, nil)
			writeJSON(w, 200, result)
		}
	case op == "compare" || op == "restore":
		extendWriteDeadline(w, 5*time.Minute) // a restore may lint the rules and restart spamd
		var body struct {
			ID      string   `json:"id"`
			DataB64 string   `json:"dataB64"`
			Files   []string `json:"files"`
		}
		if !decode(w, r, &body) {
			return
		}
		files := []any{}
		for _, f := range body.Files {
			files = append(files, f)
		}
		result, ok := s.mailFilterAdmin(w, r, "snap."+op, map[string]any{"id": body.ID, "dataB64": body.DataB64, "files": files})
		if !ok {
			return
		}
		if op == "restore" {
			s.mailFilterAudit(r, "mailfilter.snapshot.restore", body.ID, map[string]any{"files": body.Files, "restored": result["restored"], "upload": body.ID == ""})
		}
		writeJSON(w, 200, result)
	default:
		result, ok := s.mailFilterAdmin(w, r, "snap.take", map[string]any{})
		if !ok {
			return
		}
		s.mailFilterAudit(r, "mailfilter.snapshot.take", fmt.Sprint(result["id"]), nil)
		writeJSON(w, 200, result)
	}
}

// GET /api/mailfilter/archive/search?q=&from=&to=&subject=&days=: the archive, newest first.
func (s *Server) mailFilterArchiveSearch(w http.ResponseWriter, r *http.Request) {
	extendWriteDeadline(w, 2*time.Minute)
	endpoint, domains, ok := s.mailFilterScope(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	days, _ := strconv.Atoi(q.Get("days"))
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	payload := map[string]any{"q": q.Get("q"), "from": q.Get("from"), "to": q.Get("to"), "subject": q.Get("subject"), "days": days, "account": strconv.FormatInt(scope, 10)}
	if result, ok := s.mailFilterCall(w, endpoint, domains, "archive.search", payload); ok {
		writeJSON(w, 200, result)
	}
}

var mailMonitorIDRE = regexp.MustCompile(`^[0-9a-f]{12}$`)

// /api/mailfilter/monitors (admin): GET lists, POST saves {id?, name, targets[], hours, paused};
// DELETE {id}; POST {id}/run|accept; GET {id}/history.
func (s *Server) mailFilterMonitors(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, op := r.PathValue("id"), r.PathValue("op")
	if id != "" && !mailMonitorIDRE.MatchString(id) {
		writeError(w, 404, "not_found", "monitor not found")
		return
	}
	switch {
	case id == "" && r.Method == http.MethodGet:
		if result, ok := s.mailFilterAdmin(w, r, "mon.list", map[string]any{}); ok {
			writeJSON(w, 200, result)
		}
	case id == "":
		var body map[string]any
		if !decode(w, r, &body) {
			return
		}
		result, ok := s.mailFilterAdmin(w, r, "mon.save", map[string]any{"id": body["id"], "name": body["name"], "targets": body["targets"], "hours": body["hours"], "paused": body["paused"]})
		if !ok {
			return
		}
		s.mailFilterAudit(r, "mailfilter.monitor.save", fmt.Sprint(body["name"]), map[string]any{"targets": body["targets"], "hours": body["hours"], "paused": body["paused"]})
		writeJSON(w, 200, result)
	case r.Method == http.MethodDelete:
		if result, ok := s.mailFilterAdmin(w, r, "mon.delete", map[string]any{"id": id}); ok {
			s.mailFilterAudit(r, "mailfilter.monitor.delete", id, nil)
			writeJSON(w, 200, result)
		}
	case r.Method == http.MethodGet && op == "history":
		if result, ok := s.mailFilterAdmin(w, r, "mon.history", map[string]any{"id": id}); ok {
			writeJSON(w, 200, result)
		}
	// Not by GET: a link could start a check, and GET has no CSRF token.
	case r.Method == http.MethodPost && (op == "run" || op == "accept"):
		if result, ok := s.mailFilterAdmin(w, r, "mon."+op, map[string]any{"id": id}); ok {
			s.mailFilterAudit(r, "mailfilter.monitor."+op, id, nil)
			writeJSON(w, 200, result)
		}
	default:
		writeError(w, 404, "not_found", "unknown monitor action")
	}
}

// POST /api/mailfilter/lookup {email} or {ip} (admin, when lookups are on).
func (s *Server) mailFilterLookup(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	extendWriteDeadline(w, 2*time.Minute)
	var body struct{ Email, IP string }
	if !decode(w, r, &body) {
		return
	}
	action, payload, target := "lookup.ip", map[string]any{"ip": body.IP}, body.IP
	if body.Email != "" {
		action, payload, target = "lookup.email", map[string]any{"email": body.Email}, body.Email
	}
	result, ok := s.mailFilterAdmin(w, r, action, payload)
	if !ok {
		return
	}
	if result["cached"] != true {
		s.mailFilterAudit(r, "mailfilter."+action, strings.ToLower(target), nil)
	}
	writeJSON(w, 200, result)
}

// POST /api/mailfilter/analyse {messageB64, sender?, ip?} (admin): a saved message or bounce.
func (s *Server) mailFilterAnalyse(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	extendWriteDeadline(w, 3*time.Minute)
	var body map[string]any
	if !decode(w, r, &body) {
		return
	}
	if result, ok := s.mailFilterAdmin(w, r, "analyse", map[string]any{"messageB64": body["messageB64"], "sender": body["sender"], "ip": body["ip"]}); ok {
		writeJSON(w, 200, result)
	}
}

// GET /api/mailfilter/diag: the diagnostic addresses. POST {domain}: a new one.
// GET /api/mailfilter/diag/{token}: waiting, or the analysis of the message that came in.
func (s *Server) mailFilterDiag(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	extendWriteDeadline(w, 3*time.Minute)
	switch {
	case r.PathValue("token") != "":
		if result, ok := s.mailFilterAdmin(w, r, "diag.get", map[string]any{"token": r.PathValue("token")}); ok {
			writeJSON(w, 200, result)
		}
	case r.Method == http.MethodPost:
		var body struct{ Domain string }
		if !decode(w, r, &body) {
			return
		}
		result, ok := s.mailFilterAdmin(w, r, "diag.create", map[string]any{"domain": body.Domain})
		if !ok {
			return
		}
		s.mailFilterAudit(r, "mailfilter.diag.create", strings.ToLower(body.Domain), map[string]any{"address": result["address"]})
		writeJSON(w, 200, result)
	default:
		if result, ok := s.mailFilterAdmin(w, r, "diag.list", map[string]any{}); ok {
			writeJSON(w, 200, result)
		}
	}
}

// POST /api/mailfilter/testsend {from, to} (admin): one real test message. GET /api/mailfilter/testsend/{tag}: where it went.
func (s *Server) mailFilterTestSend(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if tag := r.PathValue("tag"); tag != "" {
		if result, ok := s.mailFilterAdmin(w, r, "testsend.status", map[string]any{"tag": tag}); ok {
			writeJSON(w, 200, result)
		}
		return
	}
	var body struct{ From, To string }
	if !decode(w, r, &body) {
		return
	}
	result, ok := s.mailFilterAdmin(w, r, "testsend", map[string]any{"from": body.From, "to": body.To})
	if !ok {
		return
	}
	s.mailFilterAudit(r, "mailfilter.testsend", strings.ToLower(body.To), map[string]any{"from": body.From, "messageId": result["messageId"]})
	writeJSON(w, 200, result)
}

// POST /api/mailfilter/bans/unban {"ip"} (admin): lift a ban early.
func (s *Server) mailFilterUnban(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	server, ok := s.chosenServer(w, r)
	if !ok {
		return
	}
	var body struct{ IP string }
	if !decode(w, r, &body) {
		return
	}
	result, ok := s.mailFilterCall(w, server.endpoint, nil, "unban", map[string]any{"ip": body.IP})
	if !ok {
		return
	}
	s.mailFilterAudit(r, "mailfilter.unban", body.IP, map[string]any{})
	writeJSON(w, 200, result)
}
