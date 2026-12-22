package api

// Server configuration pages (admin): skeleton directory, time, PTR check, the panel's
// own Apache and Dovecot includes, Postfix overrides and PHP-FPM global settings.

import (
	"net/http"
	"strings"
	"time"

	"otonopanel/v3/internal/worker"
)

// adminAgent forwards one admin request body to an agent op on the panel's node and
// audits writes. The agent validates every field.
func (s *Server) adminAgent(w http.ResponseWriter, r *http.Request, op string, payload map[string]any, write bool) {
	result, ok := s.serverCall(w, op, payload)
	if !ok {
		return
	}
	if write {
		meta := map[string]any{}
		for key, value := range payload {
			if key != "content" && key != "settings" {
				meta[key] = value
			} // file contents stay out of the audit log
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, op, "server", "", meta)
	}
	writeJSON(w, 200, result)
}

// serverSkeleton: GET lists the skeleton directory or reads ?path=; POST changes it
// ({"action":"write|mkdir|delete","path":"...","content":"..."}).
func (s *Server) serverSkeleton(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		payload := map[string]any{"action": "list"}
		if path := r.URL.Query().Get("path"); path != "" {
			payload = map[string]any{"action": "read", "path": path}
		}
		s.adminAgent(w, r, "server.skeleton", payload, false)
		return
	}
	var body struct{ Action, Path, Content string }
	if !decode(w, r, &body) {
		return
	}
	if body.Action != "write" && body.Action != "mkdir" && body.Action != "delete" {
		writeError(w, 400, "invalid_action", "Action must be write, mkdir or delete")
		return
	}
	s.adminAgent(w, r, "server.skeleton", map[string]any{"action": body.Action, "path": body.Path, "content": body.Content}, true)
}

// serverTime: GET shows timezone, NTP state and sources; PATCH sets
// {"timezone":"Europe/Berlin","servers":["ntp1.example.net"],"syncNow":true}. Omitted fields stay.
func (s *Server) serverTime(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		s.adminAgent(w, r, "server.time", map[string]any{}, false)
		return
	}
	var body struct {
		Timezone string    `json:"timezone"`
		Servers  *[]string `json:"servers"`
		SyncNow  bool      `json:"syncNow"`
	}
	if !decode(w, r, &body) {
		return
	}
	payload := map[string]any{"timezone": body.Timezone, "syncNow": body.SyncNow}
	if body.Servers != nil {
		payload["servers"] = *body.Servers
	}
	s.adminAgent(w, r, "server.time.set", payload, true)
}

// panelBackups lists the daily copies of the panel database and /etc/otono (GET) or makes
// one now (POST). They stay on this server: copy them off it (docs/BACKUPS.md).
func (s *Server) panelBackups(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		s.adminAgent(w, r, "panel.backups", map[string]any{}, false)
		return
	}
	s.adminAgent(w, r, "panel.backup", map[string]any{"manual": true}, true)
}

// serverDrift returns the last drift report (GET) or queues a new check (POST): accounts,
// sites, zones and mail domains the panel and the server disagree on. Report only.
func (s *Server) serverDrift(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodPost {
		if _, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'drift.check','queued','{}' FROM DUAL
			WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE type='drift.check' AND status IN ('queued','running'))`); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
	}
	report := s.Store.Setting("drift.report", map[string]any{})
	var busy int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='drift.check' AND status IN ('queued','running')").Scan(&busy)
	writeJSON(w, 200, map[string]any{"report": report, "checking": busy > 0})
}

// serverDriftRepair is POST /api/server/drift/repair {kind, name}: writes a site, DNS zone or
// mail domain the panel has (active) but the server is missing again from the database, by
// queueing its usual job. Only that direction: what the server has and the panel does not
// is left to the admin (removing it could delete a customer's data).
func (s *Server) serverDriftRepair(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct{ Kind, Name string }
	if !decode(w, r, &body) {
		return
	}
	name := strings.ToLower(strings.TrimSpace(body.Name))
	var id int64
	var job string
	var payload map[string]any
	switch body.Kind {
	case "site":
		err := s.Store.DB.QueryRow("SELECT s.id FROM sites s JOIN accounts a ON a.id=s.account_id WHERE s.domain=? AND s.status='active' AND a.status='active'", name).Scan(&id)
		if err != nil {
			writeError(w, 404, "not_found", "No active site of that name in the panel")
			return
		}
		job, payload = "site.apply", map[string]any{"siteId": id}
	case "dns zone":
		if err := s.Store.DB.QueryRow("SELECT id FROM dns_zones WHERE domain=? AND status='active'", name).Scan(&id); err != nil {
			writeError(w, 404, "not_found", "No active DNS zone of that name in the panel")
			return
		}
		job, payload = "dns.apply", map[string]any{"zoneId": id}
	case "mail domain":
		err := s.Store.DB.QueryRow("SELECT m.id FROM mail_domains m JOIN accounts a ON a.id=m.account_id WHERE m.domain=? AND m.status='active' AND a.status='active'", name).Scan(&id)
		if err != nil {
			writeError(w, 404, "not_found", "No active mail domain of that name in the panel")
			return
		}
		job, payload = "mail.domain", map[string]any{"mailDomainId": id, "domain": name}
	default:
		writeError(w, 400, "validation_failed", "Only a site, DNS zone or mail domain can be written again")
		return
	}
	if s.queueJob(job, payload) == 0 {
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "drift.repair", body.Kind, name, map[string]any{"job": job})
	writeJSON(w, 202, map[string]any{"queued": job})
}

// serverLogRetention: GET /api/server/log-retention; PUT {period, rotate, compress}. The
// defaults in /etc/logrotate.conf that the web, system and PHP-FPM logs follow.
func (s *Server) serverLogRetention(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	payload := map[string]any{"action": "status"}
	if r.Method == http.MethodPut {
		var body struct {
			Period   string `json:"period"`
			Rotate   int    `json:"rotate"`
			Compress bool   `json:"compress"`
		}
		if !decode(w, r, &body) {
			return
		}
		payload = map[string]any{"action": "save", "period": body.Period, "rotate": body.Rotate, "compress": body.Compress}
	}
	result, ok := s.serverCall(w, "logs.retention", payload)
	if !ok {
		return
	}
	if r.Method == http.MethodPut {
		s.toOtherServers(result, "logs.retention", "logs.retention", payload)
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "server.log_retention", "server", "logrotate", payload)
	}
	writeJSON(w, 200, result)
}

// serverPTR checks reverse DNS of every public IP: read-only, PTRs are set at the provider.
func (s *Server) serverPTR(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	extendWriteDeadline(w, 2*time.Minute)
	s.adminAgent(w, r, "network.ptr", map[string]any{}, false)
}

// serverWatchdog: GET lists the services the agent's watchdog restarts after a crash;
// PATCH {"service":"httpd","monitor":false} stops or resumes watching one.
func (s *Server) serverWatchdog(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		s.adminAgent(w, r, "watchdog", map[string]any{"action": "status"}, false)
		return
	}
	var body struct {
		Service string `json:"service"`
		Monitor bool   `json:"monitor"`
	}
	if !decode(w, r, &body) {
		return
	}
	s.adminAgent(w, r, "watchdog", map[string]any{"action": "set", "service": body.Service, "monitor": body.Monitor}, true)
}

// serverConfigFile reads or replaces a Otono-owned include: apache
// (conf.d/00-otono-global.conf) or dovecot (local.conf). PUT {"content":"..."}.
func (s *Server) serverConfigFile(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	target := r.PathValue("target")
	if target != "apache" && target != "dovecot" {
		writeError(w, 404, "not_found", "Unknown configuration")
		return
	}
	if r.Method == http.MethodGet {
		s.adminAgent(w, r, "config.file", map[string]any{"target": target}, false)
		return
	}
	var body struct {
		Content string `json:"content"`
	}
	if !decode(w, r, &body) {
		return
	}
	s.adminAgent(w, r, "config.file", map[string]any{"target": target, "action": "write", "content": body.Content}, true)
}

// postfixOwn: settings that name one server, its addresses or its files; they stay on the
// panel's own server.
var postfixOwn = map[string]bool{"myhostname": true, "mydomain": true, "myorigin": true, "mydestination": true, "mynetworks": true,
	"smtp_bind_address": true, "smtp_bind_address6": true, "smtp_helo_name": true, "inet_interfaces": true, "proxy_interfaces": true,
	"smtpd_tls_cert_file": true, "smtpd_tls_key_file": true, "smtpd_tls_chain_files": true}

// serverPostfix: GET lists main.cf overrides; PATCH {"settings":{"message_size_limit":"20971520"}}.
func (s *Server) serverPostfix(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		s.adminAgent(w, r, "config.postfix", map[string]any{}, false)
		return
	}
	var body struct {
		Settings map[string]string `json:"settings"`
	}
	if !decode(w, r, &body) {
		return
	}
	settings := map[string]any{}
	for key, value := range body.Settings {
		settings[key] = value
	}
	result, ok := s.serverCall(w, "config.postfix", map[string]any{"action": "write", "settings": settings})
	if !ok {
		return
	}
	for key := range settings {
		if postfixOwn[key] {
			delete(settings, key)
		}
	}
	// One record per key: a save changes only the keys it names.
	for key, value := range settings {
		worker.KeepSetting(s.Store, "config.postfix:"+key, "config.postfix", map[string]any{"action": "write", "settings": map[string]any{key: value}})
	}
	if len(settings) > 0 {
		if problems := worker.SendToOthers(s.Store, s.Agent, "config.postfix", map[string]any{"action": "write", "settings": settings}); len(problems) > 0 {
			result["otherServers"] = problems
		}
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "config.postfix", "server", "", map[string]any{"settings": body.Settings})
	writeJSON(w, 200, result)
}

// phpFPMGlobal: GET ?version=8.3 shows, PUT {"version":"8.3","settings":{"process.max":"300"}}
// replaces the [global] settings of one PHP-FPM runtime.
func (s *Server) phpFPMGlobal(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		s.adminAgent(w, r, "php.fpm.global", map[string]any{"version": r.URL.Query().Get("version")}, false)
		return
	}
	var body struct {
		Version  string            `json:"version"`
		Settings map[string]string `json:"settings"`
	}
	if !decode(w, r, &body) {
		return
	}
	settings := map[string]any{}
	for key, value := range body.Settings {
		settings[key] = value
	}
	result, ok := s.everyServer(w, "php.fpm.global:"+body.Version, "php.fpm.global", map[string]any{"version": body.Version, "action": "write", "settings": settings})
	if !ok {
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "php.fpm.global", "server", body.Version, map[string]any{"settings": body.Settings})
	writeJSON(w, 200, result)
}
