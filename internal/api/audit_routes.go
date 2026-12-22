package api

// The audit entries of routes whose handler writes none itself. A route that changes something is
// either in this table, or its handler calls Store.Audit, or the test lists it as one that changes
// nothing worth an entry (audit_routes_test.go).

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
)

// routeAudit maps a route to the action its entry gets.
var routeAudit = map[string]string{
	"PATCH /api/accounts/{id}":              "account.update",
	"DELETE /api/packages/{id}":             "package.delete",
	"POST /api/nodes":                       "node.create",
	"PATCH /api/nodes/{id}":                 "node.update",
	"DELETE /api/nodes/{id}":                "node.delete",
	"POST /api/files/upload":                "file.upload",
	"POST /api/files/write":                 "file.write",
	"POST /api/files/mkdir":                 "file.mkdir",
	"POST /api/files/delete":                "file.delete",
	"POST /api/files/rename":                "file.rename",
	"POST /api/files/copy":                  "file.copy",
	"POST /api/files/chmod":                 "file.chmod",
	"POST /api/files/archive":               "file.archive",
	"POST /api/files/images":                "file.images",
	"POST /api/files/extract":               "file.extract",
	"POST /api/files/privacy":               "file.privacy.set",
	"DELETE /api/files/privacy":             "file.privacy.delete",
	"POST /api/account/files/upload":        "file.upload",
	"POST /api/account/files/write":         "file.write",
	"POST /api/account/files/mkdir":         "file.mkdir",
	"POST /api/account/files/delete":        "file.delete",
	"POST /api/account/files/rename":        "file.rename",
	"POST /api/account/files/copy":          "file.copy",
	"POST /api/account/files/chmod":         "file.chmod",
	"POST /api/account/files/archive":       "file.archive",
	"POST /api/account/files/images":        "file.images",
	"POST /api/account/files/extract":       "file.extract",
	"POST /api/account/files/privacy":       "file.privacy.set",
	"DELETE /api/account/files/privacy":     "file.privacy.delete",
	"POST /api/git":                         "git.create",
	"DELETE /api/git/{id}":                  "git.delete",
	"POST /api/git/{id}/deploy":             "git.deploy",
	"POST /api/account/git":                 "git.create",
	"POST /api/account/git/{id}/deploy":     "git.deploy",
	"DELETE /api/account/git/{id}":          "git.delete",
	"PATCH /api/account/cache":              "cache.update",
	"PATCH /api/accounts/{id}/cache":        "cache.update",
	"POST /api/cron":                        "cron.create",
	"DELETE /api/cron/{index}":              "cron.delete",
	"POST /api/account/cron":                "cron.create",
	"DELETE /api/account/cron/{index}":      "cron.delete",
	"POST /api/ip-blocker":                  "ipblock.create",
	"DELETE /api/ip-blocker/{id}":           "ipblock.delete",
	"POST /api/account/ip-blocker":          "ipblock.create",
	"DELETE /api/account/ip-blocker/{id}":   "ipblock.delete",
	"PATCH /api/php/userini":                "php.userini.update",
	"PATCH /api/sites/{id}/htaccess/{kind}": "site.htaccess.update",
	"POST /api/ssh/keys":                    "sshkey.create",
	"DELETE /api/ssh/keys":                  "sshkey.delete",
	"POST /api/sites":                       "site.create",
	"PATCH /api/sites/{id}":                 "site.update",
	"DELETE /api/sites/{id}":                "site.delete",
	"POST /api/databases":                   "database.create",
	"DELETE /api/databases/{id}":            "database.delete",
	"POST /api/databases/{id}/password":     "database.password",
	"PATCH /api/databases/{id}/remote":      "database.remote",
	"POST /api/dns/zones/{id}/records":      "dns.record.create",
	"DELETE /api/dns/records/{id}":          "dns.record.delete",
	"PATCH /api/dns/records/{id}":           "dns.record.update",
	"DELETE /api/dns/zones/{id}/ddns":       "dns.ddns.disable",
	"POST /api/dns/zones/{id}/import":       "dns.zone.import",
	"PATCH /api/resellers/{id}":             "reseller.update",
	"POST /api/resellers/{id}/ips":          "reseller.ip.create",
	"DELETE /api/reseller-ips/{id}":         "reseller.ip.delete",
	"DELETE /api/mail/forwarders/{id}":      "mail.forwarder.delete",
	"POST /api/mail/autoresponders":         "mail.autoresponder.save",
	"POST /api/mail/filters":                "mail.filter.create",
	"DELETE /api/mail/filters/{id}":         "mail.filter.delete",
	"POST /api/mail/domains":                "mail.domain.create",
	"DELETE /api/mail/mailboxes/{id}":       "mail.mailbox.delete",
	"PATCH /api/mail/mailboxes/{id}":        "mail.mailbox.quota",
	"POST /api/server/services":             "server.service",
	"POST /api/server/processes":            "server.process",
	"POST /api/server/ips":                  "server.ip.create",
	"DELETE /api/server/ips/{id}":           "server.ip.delete",
	"PATCH /api/server/bandwidth/{id}":      "account.bandwidth",
	"POST /api/domains":                     "domain.create",
	"DELETE /api/domains/{id}":              "domain.delete",
	"POST /api/account/domains":             "domain.create",
	"DELETE /api/account/domains/{id}":      "domain.delete",
	"POST /api/apps":                        "app.create",
	"PUT /api/apps/{id}/domain":             "app.domain",
	"POST /api/apps/{id}/action":            "app.action",
	"POST /api/account/apps":                "app.create",
	"PUT /api/account/apps/{id}/domain":     "app.domain",
	"POST /api/account/apps/{id}/action":    "app.action",
	"POST /api/wordpress":                   "wordpress.install",
	"POST /api/account/wordpress":           "wordpress.install",
	"PATCH /api/accounts/{id}/waf":          "waf.update",
	"PATCH /api/account/waf":                "waf.update",
	"POST /api/ftp":                         "ftp.create",
	"DELETE /api/ftp/{id}":                  "ftp.delete",
	"PATCH /api/ftp/settings":               "ftp.settings",
	"POST /api/ssl/autossl/run":             "ssl.autossl.run",
	"POST /api/ssl/dns-prepare":             "ssl.dns.prepare",
	"POST /api/certificates/import":         "certificate.import",
	"POST /api/backup-destinations":         "backup.destination.create",
	"DELETE /api/backup-destinations/{id}":  "backup.destination.delete",
	"POST /api/backups/run":                 "backup.schedule.run",
	"POST /api/backups/retention/run":       "backup.retention.run",
	"POST /api/backups":                     "backup.create",
	"POST /api/backups/{id}/restore":        "backup.restore",
	"POST /api/backups/{id}/archive":        "backup.archive",
	"POST /api/firewall/action":             "firewall.action",
	"PATCH /api/monitoring/settings":        "monitoring.settings",
	"POST /api/geoip/overrides":             "geoip.override.create",
	"DELETE /api/geoip/overrides/{id}":      "geoip.override.delete",
	"POST /api/security/allowlist":          "security.allowlist.create",
	"PATCH /api/security/countries":         "security.country",
	"POST /api/security/countries/cidr":     "security.country.cidr.create",
	"POST /api/feature-lists":               "featurelist.create",
	"PATCH /api/feature-lists/{id}":         "featurelist.update",
	"DELETE /api/feature-lists/{id}":        "featurelist.delete",
}

// auditedFields are the request fields an entry repeats. Only names that never hold a secret: a cron
// line, a repository address, a DNS value or a file's text may, so they are not here.
var auditedFields = map[string]bool{
	"accountid": true, "action": true, "branch": true, "cidr": true, "country": true, "destination": true, "domain": true,
	"engine": true, "ip": true, "ipaddress": true, "mailboxid": true, "mode": true, "name": true, "path": true, "paths": true,
	"pid": true, "policy": true, "port": true, "quotamb": true, "signal": true, "siteid": true, "status": true, "type": true,
	"unit": true, "username": true,
}

const auditNotesKey contextKey = "auditNotes"

// auditNote adds a detail to the entry the current route gets from routeAudit.
func auditNote(r *http.Request, name string, value any) {
	if notes, ok := r.Context().Value(auditNotesKey).(map[string]any); ok {
		notes[name] = value
	}
}

// auditBody notes the plain fields of a request body (auditedFields).
func auditBody(r *http.Request, body any) {
	if r.Context().Value(auditNotesKey) == nil {
		return
	}
	raw, _ := json.Marshal(body)
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)
	for name, value := range fields {
		if !auditedFields[strings.ToLower(name)] {
			continue
		}
		switch v := value.(type) {
		case string:
			if v == "" {
				continue
			}
			value = firstRunes(v, 200)
		case float64:
		case []any:
			if len(v) == 0 {
				continue
			}
			if len(v) > 20 {
				value = append(v[:20:20], "...")
			}
		default:
			continue
		}
		auditNote(r, strings.ToLower(name[:1])+name[1:], value)
	}
}

func firstRunes(text string, n int) string {
	if runes := []rune(text); len(runes) > n {
		return string(runes[:n]) + "..."
	}
	return text
}

type statusRecorder struct {
	http.ResponseWriter
	code int
}

// Unwrap lets http.ResponseController reach the real writer (write deadlines of uploads).
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *statusRecorder) WriteHeader(code int) {
	if r.code == 0 {
		r.code = code
	}
	r.ResponseWriter.WriteHeader(code)
}

// auditRoutes writes the entry of a route in routeAudit once its handler has answered without an error.
func (s *Server) auditRoutes(mux *http.ServeMux) http.Handler {
	return auditedMux{mux: mux, serve: s.auditServe(mux)}
}

// routed is a handler that can name the route a request matches. gateAccess needs the pattern,
// and the handler it gets is this wrapper, not the mux: without the pattern it refused every
// request of an extra user or an account token.
type routed interface {
	Handler(*http.Request) (http.Handler, string)
}

type auditedMux struct {
	mux   *http.ServeMux
	serve http.Handler
}

func (a auditedMux) Handler(r *http.Request) (http.Handler, string) { return a.mux.Handler(r) }
func (a auditedMux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.serve.ServeHTTP(w, r)
}

func (s *Server) auditServe(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := mux.Handler(r)
		action := routeAudit[pattern]
		if action == "" {
			mux.ServeHTTP(w, r)
			return
		}
		notes := map[string]any{}
		r = r.WithContext(context.WithValue(r.Context(), auditNotesKey, notes))
		recorder := &statusRecorder{ResponseWriter: w}
		mux.ServeHTTP(recorder, r)
		user := currentUser(r)
		if recorder.code >= 400 || user == nil {
			return
		}
		id := r.PathValue("id")
		if index := r.PathValue("index"); index != "" {
			id = index
		}
		if accountID := r.URL.Query().Get("accountId"); accountID != "" {
			notes["accountId"] = firstRunes(accountID, 20)
		}
		if node := r.URL.Query().Get("node"); node != "" { // which server a server page acted on
			notes["node"] = firstRunes(node, 20)
		}
		target, _, _ := strings.Cut(action, ".")
		if err := s.Store.Audit(user.ID, user.Username, action, target, firstRunes(id, 40), notes); err != nil {
			log.Printf("audit %s: %v", action, err)
		}
	})
}
