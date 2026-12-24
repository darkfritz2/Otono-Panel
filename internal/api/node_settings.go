package api

// What each server did with the settings for every server, and its own values
// (docs/REMOTE_NODES.md, "Settings of every server").

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"otonopanel/v3/internal/worker"
)

// settingLabels: what the Servers page calls a setting; one kept per version or per key has the
// rest of its name added.
var settingLabels = map[string]string{
	"calendar.share":          "Calendar sharing",
	"config.file":             "Configuration file",
	"config.postfix":          "Postfix",
	"database.remote-service": "Remote MySQL",
	"ftp.settings":            "FTP server",
	"logs.retention":          "Log retention",
	"mail.country":            "Mail by country",
	"mail.relay":              "Mail relay",
	"mail.scanners":           "Spam and virus scanners",
	"mail.smtpchecks":         "SMTP checks",
	"nginx.settings":          "NGINX settings",
	"php.configure":           "PHP settings",
	"php.extension":           "PHP extension",
	"php.fpm.global":          "PHP-FPM",
	"security.compilers":      "Compiler access",
	"security.forkbomb":       "Fork bomb protection",
	"security.hostaccess":     "Host access rules",
	"security.isolation":      "Account isolation",
	"security.smtp":           "Outbound SMTP restriction",
	"server.skeleton":         "New account skeleton",
	"server.time.set":         "Clock and time servers",
	"web.pages":               "Page of an unknown name",
}

func settingLabel(name string) string {
	group, rest, _ := strings.Cut(name, ":")
	label := settingLabels[group]
	if label == "" {
		label = group
	}
	return strings.TrimSpace(label + " " + rest)
}

// nodeSettings: GET /api/nodes/settings. Names and states only: a value can hold a password.
func (s *Server) nodeSettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	list, err := worker.ServerSettings(s.Store)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	type item struct {
		worker.ServerSetting
		Label string `json:"label"`
	}
	items := []item{}
	for _, v := range list {
		items = append(items, item{v, settingLabel(v.Name)})
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// sendNodeSettings: POST /api/nodes/{id}/settings sends a server all its settings once more. It
// goes on in the background: the list shows what the server answered.
func (s *Server) sendNodeSettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var status string
	id, ok := parseID(r)
	if !ok || s.Store.DB.QueryRow("SELECT status FROM nodes WHERE id=? AND is_local=0 AND role<>'dns'", id).Scan(&status) != nil {
		writeError(w, 404, "not_found", "No such server for accounts")
		return
	}
	if status != "online" {
		writeError(w, 409, "server_offline", "This server does not answer. It gets its settings by itself when it is back.")
		return
	}
	go worker.ReplaySettings(s.Store, s.Agent, id)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "node.settings.send", "node", r.PathValue("id"), nil)
	writeJSON(w, 202, map[string]any{"ok": true})
}

// followNodeSetting: DELETE /api/nodes/{id}/settings?name= removes a server's own value.
func (s *Server) followNodeSetting(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, _ := parseID(r)
	name := r.URL.Query().Get("name")
	kept, err := worker.FollowCommon(s.Store, s.Agent, id, name)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, 404, "not_found", "This server has no value of its own of that setting")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "node.settings.common", "node", r.PathValue("id"), map[string]any{"setting": name})
	if err != nil {
		writeError(w, 502, "agent_error", "It follows the common setting now, but did not take it yet: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "commonKept": kept})
}
