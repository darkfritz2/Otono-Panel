package api

// Mail routing of a domain (local, remote or backup MX), mailbox clean-up, and the raw
// access logs of a site.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"otonopanel/v3/internal/security"
)

// mailRouting shows (GET) or sets (PUT {"mode":"local|remote|backup"}) how a mail domain
// receives mail. The change is applied by a mail.routing job.
func (s *Server) mailRouting(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "email_routing")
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
	var domain, mode string
	if err := s.Store.DB.QueryRow("SELECT domain,routing FROM mail_domains WHERE id=?", id).Scan(&domain, &mode); err != nil {
		writeError(w, 404, "not_found", "Mail domain not found")
		return
	}
	if r.Method == http.MethodPut {
		var body struct {
			Mode string `json:"mode"`
		}
		if !decode(w, r, &body) {
			return
		}
		if body.Mode != "local" && body.Mode != "remote" && body.Mode != "backup" {
			writeError(w, 400, "validation_failed", "Mode must be local, remote or backup")
			return
		}
		if _, err := s.Store.DB.Exec("UPDATE mail_domains SET routing=? WHERE id=?", body.Mode, id); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		payload, _ := json.Marshal(map[string]any{"mailDomainId": id, "mode": body.Mode})
		res, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.routing','queued',?)`, string(payload))
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		jobID, _ := res.LastInsertId()
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.routing.update", "mail_domain", security.Itoa(id), map[string]any{"domain": domain, "from": mode, "to": body.Mode})
		writeJSON(w, 202, map[string]any{"domain": domain, "mode": body.Mode, "jobId": jobID, "mx": lookupMX(r.Context(), domain)})
		return
	}
	writeJSON(w, 200, map[string]any{"domain": domain, "mode": mode, "mx": lookupMX(r.Context(), domain)})
}

// lookupMX returns the public MX records of a domain, or none on any error.
func lookupMX(ctx context.Context, domain string) []map[string]any {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	items := []map[string]any{}
	records, err := net.DefaultResolver.LookupMX(ctx, domain)
	if err != nil {
		return items
	}
	for _, record := range records {
		items = append(items, map[string]any{"host": strings.TrimSuffix(record.Host, "."), "priority": record.Pref})
	}
	return items
}

// mailCleanup counts (GET ?days=&folder=) or deletes (POST {"days","folder"}) messages
// saved more than days ago in a mailbox. An empty folder means every folder.
func (s *Server) mailCleanup(w http.ResponseWriter, r *http.Request) {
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
	var body struct {
		Days   int    `json:"days"`
		Folder string `json:"folder"`
	}
	if r.Method == http.MethodPost {
		if !decode(w, r, &body) {
			return
		}
	} else {
		days, _ := parseInt64(r.URL.Query().Get("days"))
		body.Days, body.Folder = int(days), r.URL.Query().Get("folder")
	}
	body.Folder = strings.TrimSpace(body.Folder)
	if body.Days < 1 || body.Days > 3650 {
		writeError(w, 400, "validation_failed", "Days must be 1..3650")
		return
	}
	if len(body.Folder) > 200 || strings.ContainsAny(body.Folder, "*%\r\n") {
		writeError(w, 400, "validation_failed", "Invalid folder name")
		return
	}
	var email, endpoint string
	if err := s.Store.DB.QueryRow(`SELECT b.email,n.endpoint FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=?`, id).Scan(&email, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Mailbox not found")
		return
	}
	if r.Method != http.MethodPost {
		result, err := s.Agent.Call(endpoint, "mail.cleanup", map[string]any{"email": email, "days": body.Days, "folder": body.Folder, "dryRun": true})
		if err != nil {
			writeError(w, 400, "agent_error", err.Error())
			return
		}
		writeJSON(w, 200, result)
		return
	}
	payload, _ := json.Marshal(map[string]any{"mailboxId": id, "days": body.Days, "folder": body.Folder})
	res, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.cleanup','queued',?)`, string(payload))
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	jobID, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.cleanup", "mailbox", security.Itoa(id), map[string]any{"email": email, "days": body.Days, "folder": body.Folder})
	writeJSON(w, 202, map[string]any{"jobId": jobID})
}

// rawLogTarget loads the domain and node of an Apache site the caller may read.
func (s *Server) rawLogTarget(w http.ResponseWriter, r *http.Request) (domain, endpoint string, ok bool) {
	accountID, ok := s.scopedAccount(w, r, "raw_access")
	if !ok {
		return "", "", false
	}
	if role := currentUser(r).Role; role != "admin" && role != "reseller" {
		writeError(w, 403, "forbidden", "Access logs are for administrators")
		return "", "", false
	}
	siteID, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid site")
		return "", "", false
	}
	_, _, domain, _, endpoint, ok = s.siteAgentTarget(w, accountID, siteID)
	if !ok {
		return "", "", false
	}
	var engine string
	_ = s.Store.DB.QueryRow("SELECT engine FROM sites WHERE id=?", siteID).Scan(&engine)
	if engine != "apache" {
		writeError(w, 409, "not_available", "Raw access logs are kept by Apache; not available for sites on "+engine)
		return "", "", false
	}
	return domain, endpoint, true
}

// rawLogs lists a site's access log and its rotated copies.
func (s *Server) rawLogs(w http.ResponseWriter, r *http.Request) {
	domain, endpoint, ok := s.rawLogTarget(w, r)
	if !ok {
		return
	}
	result, err := s.Agent.Call(endpoint, "site.rawlogs", map[string]any{"domain": domain})
	if err != nil {
		writeError(w, 400, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// rawLogDownload streams one log file (?file= a name from the list) in 1 MiB chunks.
func (s *Server) rawLogDownload(w http.ResponseWriter, r *http.Request) {
	domain, endpoint, ok := s.rawLogTarget(w, r)
	if !ok {
		return
	}
	name := r.URL.Query().Get("file")
	// A bare file name only: it goes into a path on the agent and into a header here.
	if name == "" || strings.ContainsAny(name, "/\\\"\r\n") {
		writeError(w, 400, "validation_failed", "Invalid file")
		return
	}
	chunk := func(offset int) (map[string]any, []byte, error) {
		result, err := s.Agent.Call(endpoint, "site.rawlog.chunk", map[string]any{"domain": domain, "file": name, "offset": offset})
		if err != nil {
			return nil, nil, err
		}
		raw, _ := result["data"].(string)
		data, err := base64.StdEncoding.DecodeString(raw)
		return result, data, err
	}
	first, data, err := chunk(0)
	if err != nil {
		writeError(w, 404, "not_found", err.Error())
		return
	}
	size, _ := first["size"].(float64)
	inode := first["inode"]
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"\"")
	w.Header().Set("Content-Length", fmt.Sprintf("%.0f", size))
	// The server's 60 s write timeout would cut a large log; each chunk gets its own deadline.
	controller := http.NewResponseController(w)
	offset := 0
	for len(data) > 0 && float64(offset) < size {
		if float64(offset+len(data)) > size {
			data = data[:int(size)-offset]
		} // the live log grew meanwhile
		_ = controller.SetWriteDeadline(time.Now().Add(60 * time.Second))
		if _, err := w.Write(data); err != nil {
			return
		}
		offset += len(data)
		if float64(offset) >= size {
			break
		}
		var next map[string]any
		// logrotate replaced the file: stop rather than splice two files together.
		if next, data, err = chunk(offset); err != nil || next["inode"] != inode {
			return
		}
	}
}
