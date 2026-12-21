package api

// DMARC aggregate reports of a mail domain, the copy of a mailbox from another server, and how
// long an account's web logs are kept.

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

var dmarcRUARE = regexp.MustCompile(`(?i)(^|;)\s*rua\s*=\s*([^;]*)`)

// dmarcWithReports returns a DMARC record that sends aggregate reports to address. Other report
// addresses stay, except the panel's older default postmaster@domain, which few domains have.
func dmarcWithReports(record, address string) string {
	uri := "mailto:" + address
	_, domain, _ := strings.Cut(address, "@")
	m := dmarcRUARE.FindStringSubmatchIndex(record)
	if m == nil {
		return strings.TrimRight(strings.TrimSpace(record), "; ") + "; rua=" + uri
	}
	uris := []string{}
	for _, u := range strings.Split(record[m[4]:m[5]], ",") {
		if u = strings.TrimSpace(u); u != "" && !strings.EqualFold(u, uri) && !strings.EqualFold(u, "mailto:postmaster@"+domain) {
			uris = append(uris, u)
		}
	}
	return record[:m[4]] + strings.Join(append(uris, uri), ",") + record[m[5]:]
}

// mailDMARC: GET /api/mail/domains/{id}/dmarc lists the reports received; POST {"enabled":bool}
// turns the report address on or off. On also writes it into the zone's _dmarc record; a
// zone kept elsewhere gets the record in the answer.
func (s *Server) mailDMARC(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid mail domain")
		return
	}
	if !s.ownedRow(w, scope, ownerMailDomain, id) {
		return
	}
	var domain, endpoint string
	var accountID int64
	if err := s.Store.DB.QueryRow(`SELECT m.domain,a.id,n.endpoint FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.id=?`, id).Scan(&domain, &accountID, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Mail domain not found")
		return
	}
	payload := map[string]any{"action": "status", "domain": domain}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if r.Method == http.MethodPost {
		if !decode(w, r, &body) {
			return
		}
		payload["action"] = map[bool]string{true: "enable", false: "disable"}[body.Enabled]
	}
	result, err := s.Agent.Call(endpoint, "mail.dmarc", payload)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	// The record: as the zone here has it, or the one to publish elsewhere.
	address := "dmarc-reports@" + domain
	var zoneID, recordID int64
	record := "v=DMARC1; p=" + s.Store.TweakString("mail.dmarc_policy")
	_ = s.Store.DB.QueryRow("SELECT id FROM dns_zones WHERE domain=? AND account_id=?", domain, accountID).Scan(&zoneID)
	if zoneID > 0 {
		_ = s.Store.DB.QueryRow("SELECT id,content FROM dns_records WHERE zone_id=? AND name='_dmarc' AND type='TXT' AND content LIKE 'v=DMARC1%' ORDER BY id LIMIT 1", zoneID).Scan(&recordID, &record)
	}
	wanted := dmarcWithReports(record, address)
	if r.Method == http.MethodPost {
		if body.Enabled && zoneID > 0 && (recordID == 0 || wanted != record) {
			if recordID > 0 {
				_, err = s.Store.DB.Exec("UPDATE dns_records SET content=? WHERE id=?", wanted, recordID)
			} else {
				_, err = s.Store.DB.Exec("INSERT INTO dns_records(zone_id,name,type,content,ttl) VALUES (?,'_dmarc','TXT',?,?)", zoneID, wanted, store.DefaultDNSTTL)
			}
			if err == nil {
				err = s.applyZone(zoneID)
			}
			if err != nil {
				writeError(w, 500, "internal_error", err.Error())
				return
			}
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.dmarc", "mail_domain", security.Itoa(id), map[string]any{"domain": domain, "enabled": body.Enabled})
	}
	result["record"], result["zoneHere"], result["domain"] = wanted, zoneID > 0, domain
	writeJSON(w, 200, result)
}

// applyZone raises a zone's serial and queues its rewrite.
func (s *Server) applyZone(zoneID int64) error {
	if _, err := s.Store.DB.Exec("UPDATE dns_zones SET serial=serial+1,status='pending' WHERE id=?", zoneID); err != nil {
		return err
	}
	raw, _ := json.Marshal(map[string]any{"zoneId": zoneID})
	_, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','queued',?)`, raw)
	return err
}

// mailImport: POST /api/mail/mailboxes/{id}/import {host, username, password} copies the mail of
// another server's mailbox into this one; GET lists this mailbox's last imports.
func (s *Server) mailImport(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mail_accounts")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid mailbox")
		return
	}
	if !s.ownedRow(w, scope, ownerMailbox, id) {
		return
	}
	if r.Method == http.MethodGet {
		rows, err := s.Store.DB.Query(`SELECT id,status,COALESCE(error,''),JSON_VALUE(payload,'$.host'),created_at,finished_at FROM jobs WHERE type='mail.import' AND JSON_VALUE(payload,'$.mailboxId')=? ORDER BY id DESC LIMIT 10`, id)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		defer rows.Close()
		items := []map[string]any{}
		for rows.Next() {
			var jobID int64
			var status, message string
			var host *string
			var created, finished any
			if err := rows.Scan(&jobID, &status, &message, &host, &created, &finished); err != nil {
				writeError(w, 500, "internal_error", err.Error())
				return
			}
			items = append(items, map[string]any{"id": jobID, "status": status, "message": message, "host": host, "createdAt": created, "finishedAt": finished})
		}
		writeJSON(w, 200, map[string]any{"items": items})
		return
	}
	var body struct{ Host, Username, Password string }
	if !decode(w, r, &body) {
		return
	}
	body.Host = strings.ToLower(strings.TrimSpace(body.Host))
	if !dnsDomainRE.MatchString(body.Host) || body.Username == "" || body.Password == "" || len(body.Username)+len(body.Password) > 1000 {
		writeError(w, 400, "validation_failed", "Give the other server's name, the user name and the password")
		return
	}
	// One import per mailbox, and two per account: each holds a job slot for as long as it runs.
	var same, total int
	if err := s.Store.DB.QueryRow(`SELECT COALESCE(SUM(b.id=?),0),COUNT(*) FROM jobs j JOIN mailboxes b ON b.id=JSON_VALUE(j.payload,'$.mailboxId') JOIN mail_domains m ON m.id=b.domain_id
		WHERE j.type='mail.import' AND j.status IN ('queued','running') AND m.account_id=(SELECT m2.account_id FROM mailboxes b2 JOIN mail_domains m2 ON m2.id=b2.domain_id WHERE b2.id=?)`, id, id).Scan(&same, &total); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if same > 0 || total >= 2 {
		writeError(w, 409, "conflict", "An import is running already: wait until it has finished")
		return
	}
	raw, _ := json.Marshal(map[string]any{"mailboxId": id, "host": body.Host, "login": body.Username, "password": security.SealJobSecret(body.Password)})
	res, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.import','queued',?)`, raw)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	jobID, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.import", "mailbox", security.Itoa(id), map[string]any{"host": body.Host})
	writeJSON(w, 202, map[string]any{"jobId": jobID})
}

// accountLogDays: GET/PUT /api/account/log-retention {days}: rotated web logs older than days
// are deleted every day (worker, logs.prune); 0 follows the server's log retention.
func (s *Server) accountLogDays(w http.ResponseWriter, r *http.Request) {
	// Administrators only: an intruder in an account must not delete the record of what they did.
	if !requireAdmin(w, r) {
		return
	}
	accountID, ok := s.scopedAccount(w, r, "raw_access")
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		var days int
		if err := s.Store.DB.QueryRow("SELECT log_keep_days FROM accounts WHERE id=?", accountID).Scan(&days); err != nil {
			writeError(w, 404, "not_found", "Account not found")
			return
		}
		writeJSON(w, 200, map[string]any{"days": days})
		return
	}
	var body struct {
		Days *int `json:"days"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Days == nil || *body.Days < 0 || *body.Days > 3650 {
		writeError(w, 400, "validation_failed", "Days must be 0 (the server's setting) to 3650")
		return
	}
	if _, err := s.Store.DB.Exec("UPDATE accounts SET log_keep_days=? WHERE id=?", *body.Days, accountID); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.log_retention", "account", security.Itoa(accountID), map[string]any{"days": *body.Days})
	writeJSON(w, 200, map[string]any{"days": *body.Days})
}
