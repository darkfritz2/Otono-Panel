package api

// Account PHP selector, per site: the pool-level PHP options and the per-site extensions
// (agent side: cmd/otono-agent/php_site.go).
//
// Every extension installed for the site's PHP version is listed, ticked as the server has it;
// the user may turn any of them on or off for the site. Only the differences from the server
// are stored (store.PHPExtChoices), so a later server-wide change reaches the other extensions.
// Saving checks the selection with the agent (paths in the home, dependencies, conflicts),
// stores it in site_php_settings and applies the site again; a site with choices runs in its
// own PHP process (agent: fpm_account.go).
// The worker (sitePayload) passes the stored choices to site.apply.

import (
	"encoding/json"
	"net/http"
	"path"
	"sort"
	"strings"

	"otonopanel/v3/internal/phprt"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// phpSiteKeys are the options this page sets; the .user.ini ones stay with /api/php/userini.
var phpSiteKeys = map[string]bool{
	"allow_url_fopen": true, "file_uploads": true, "include_path": true,
	"open_basedir": true, "session.save_path": true, "mail.force_extra_parameters": true,
}

// phpMailDomains lists the domains a site's mail.force_extra_parameters may use: every site
// and mail domain of the account.
func (s *Server) phpMailDomains(accountID int64) []string {
	out := []string{}
	rows, err := s.Store.DB.Query("SELECT domain FROM sites WHERE account_id=? UNION SELECT domain FROM mail_domains WHERE account_id=?", accountID, accountID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var d string
		if rows.Scan(&d) == nil {
			out = append(out, d)
		}
	}
	return out
}

// phpSiteSettings serves GET/PUT /api/php/site-settings?siteId= (account; admins add accountId).
func (s *Server) phpSiteSettings(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "php_selectors")
	if !ok {
		return
	}
	siteID, err := parseInt64(r.URL.Query().Get("siteId"))
	if err != nil {
		writeError(w, 400, "invalid_id", "siteId is required")
		return
	}
	// siteAgentTarget also checks that the site belongs to the account.
	_, home, domain, _, endpoint, ok := s.siteAgentTarget(w, accountID, siteID)
	if !ok {
		return
	}

	var version, engine, rawSettings, rawExts string
	_ = s.Store.DB.QueryRow("SELECT php_version,engine FROM sites WHERE id=?", siteID).Scan(&version, &engine)
	_ = s.Store.DB.QueryRow("SELECT settings,extensions FROM site_php_settings WHERE site_id=?", siteID).Scan(&rawSettings, &rawExts)
	handler := phprt.HandlerFor(engine, version)
	settings := map[string]string{}
	_ = json.Unmarshal([]byte(rawSettings), &settings)
	on, off := store.PHPExtChoices(rawExts)
	domains := s.phpMailDomains(accountID)

	if r.Method == http.MethodPut {
		var body struct {
			Settings map[string]string `json:"settings"`
			On       []string          `json:"on"`
			Off      []string          `json:"off"`
		}
		if !decode(w, r, &body) {
			return
		}
		if body.Settings == nil {
			body.Settings = map[string]string{}
		}
		for k, v := range body.Settings {
			if !phpSiteKeys[k] {
				writeError(w, 400, "validation_failed", k+" cannot be set here")
				return
			}
			if len(v) > 1000 {
				writeError(w, 400, "validation_failed", k+" is too long")
				return
			}
			if v == "" {
				delete(body.Settings, k) // empty = back to the server default
			}
		}
		if lacksFiles(r) && changesPHPPaths(settings, body.Settings) {
			areaDenied(w, "Your access does not include the folders that PHP uses (include_path, open_basedir, session.save_path): ask the account owner")
			return
		}
		// Session files are named after their session IDs: never where a visitor may list them.
		if p := strings.TrimSpace(body.Settings["session.save_path"]); p != "" && s.publicFolder(accountID, home, path.Clean(p)) {
			writeError(w, 400, "validation_failed", "session.save_path must be outside public_html and every other site folder: visitors could read the session IDs there")
			return
		}
		if len(body.On)+len(body.Off) > 400 {
			writeError(w, 400, "validation_failed", "Too many extensions")
			return
		}
		for _, e := range append(append([]string{}, body.On...), body.Off...) {
			if !phpINIKeyRE.MatchString(e) {
				writeError(w, 400, "validation_failed", "Invalid extension "+e)
				return
			}
		}

		// The agent validates paths, the mail address, dependencies and conflicts, and keeps
		// only the real differences from the server.
		check := map[string]any{"action": "check", "version": version, "handler": handler, "homeDir": home,
			"settings": body.Settings, "on": body.On, "off": body.Off, "domains": domains}
		res, err := s.Agent.Call(endpoint, "php.site", check)
		if err != nil {
			writeError(w, 400, "validation_failed", err.Error())
			return
		}
		on, off = anyStrings(res["on"]), anyStrings(res["off"])
		rawS, _ := json.Marshal(body.Settings)
		rawE := store.PHPExtChoicesJSON(on, off)
		if _, err := s.Store.DB.Exec(`INSERT INTO site_php_settings(site_id,settings,extensions) VALUES (?,?,?)
			ON DUPLICATE KEY UPDATE settings=VALUES(settings),extensions=VALUES(extensions)`, siteID, rawS, rawE); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "php.site_settings", "site", security.Itoa(siteID),
			map[string]any{"domain": domain, "settings": body.Settings, "on": on, "off": off})
		writeJSON(w, 202, map[string]any{"ok": true, "jobId": s.queueSiteApply(siteID)})
		return
	}

	// Every installed extension of the site's PHP version: as the server has it, and as the
	// site runs it (the stored differences applied).
	type module struct {
		Name    string `json:"name"`
		Server  bool   `json:"server"`
		Enabled bool   `json:"enabled"`
	}
	turnOn, turnOff := map[string]bool{}, map[string]bool{}
	for _, n := range on {
		turnOn[n] = true
	}
	for _, n := range off {
		turnOff[n] = true
	}
	modules := []module{}
	if res, err := s.Agent.Call(endpoint, "php.site", map[string]any{"action": "available", "version": version, "handler": handler}); err == nil {
		list, _ := res["modules"].([]any)
		for _, v := range list {
			m, _ := v.(map[string]any)
			name, _ := m["name"].(string)
			server, _ := m["enabled"].(bool)
			if name != "" {
				modules = append(modules, module{name, server, (server || turnOn[name]) && !turnOff[name]})
			}
		}
	}
	sort.Slice(modules, func(i, j int) bool { return modules[i].Name < modules[j].Name })
	writeJSON(w, 200, map[string]any{"siteId": siteID, "domain": domain, "phpVersion": version, "handler": handler,
		"settings": settings, "modules": modules, "on": on, "off": off, "domains": domains, "home": home})
}

// anyStrings reads a JSON array of strings from an agent result.
func anyStrings(v any) []string {
	out := []string{}
	list, _ := v.([]any)
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
