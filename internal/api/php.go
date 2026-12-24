package api

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"otonopanel/v3/internal/phprt"
	"otonopanel/v3/internal/worker"
)

// Every PHP version row belongs to a handler: "fpm" (Apache/NGINX sites) or "lsphp"
// (OpenLiteSpeed sites). A site may only use a version installed for its engine's handler.

// phpINIKeyRE is a php.ini directive or extension module name.
var phpINIKeyRE = regexp.MustCompile(`^[A-Za-z0-9_.]{1,64}$`)

// phpHandlerParam is the ?handler= value, PHP-FPM when it is absent.
func phpHandlerParam(r *http.Request) string {
	if h := r.URL.Query().Get("handler"); h != "" {
		return h
	}
	return phprt.FPM
}

// phpAvailable reports whether a version is installed for the handler an engine uses, on
// the server the site is on.
func (s *Server) phpAvailable(nodeID int64, version, engine string) bool {
	if has, known := s.nodeHasPHP(nodeID, version, phprt.HandlerFor(engine, version)); known {
		return has
	}
	var n int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM php_versions WHERE version=? AND handler=?", version, phprt.HandlerFor(engine, version)).Scan(&n)
	return n > 0
}

// phpUnavailableMessage tells the user which PHP runtime to install.
func phpUnavailableMessage(version, engine string) string {
	if phprt.HandlerFor(engine, version) == phprt.LSPHP {
		return fmt.Sprintf("PHP %s (lsphp) is not installed for LiteSpeed; install it under PHP stacks", version)
	}
	return fmt.Sprintf("PHP %s (PHP-FPM) is not installed; install it under PHP stacks", version)
}

// listPHPVersions lists the installed PHP versions. Accounts see versions and handlers
// only; administrators also see binaries, paths and settings.
func (s *Server) listPHPVersions(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "php_selectors")
	if !ok {
		return
	}
	if scope != 0 {
		rows, err := s.Store.DB.Query("SELECT version,handler,is_default FROM php_versions ORDER BY handler,version")
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		type runtime struct {
			version, handler string
			standard         int
		}
		var all []runtime
		for rows.Next() {
			var v runtime
			if rows.Scan(&v.version, &v.handler, &v.standard) == nil {
				all = append(all, v)
			}
		}
		rows.Close()
		node := s.accountNode(scope)
		items := []map[string]any{}
		for _, v := range all {
			v, h, d := v.version, v.handler, v.standard
			// Only what the account's own server has.
			if has, known := s.nodeHasPHP(node, v, h); has || !known {
				items = append(items, map[string]any{"version": v, "handler": h, "default": d != 0, "openlitespeed": phprt.HandlerFor("openlitespeed", v) == h})
			}
		}
		writeJSON(w, 200, map[string]any{"items": items})
		return
	}
	node := int64(0) // one server's versions, with its own settings
	if s.ownValue(r) {
		c, ok := s.chosenServer(w, r)
		if !ok {
			return
		}
		node = c.id
	}
	rows, err := s.Store.DB.Query("SELECT version,handler,fpm_binary,fpm_service,ini_path,extensions,ini,is_default,updated_at FROM php_versions ORDER BY handler,version")
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	items := []map[string]any{}
	for rows.Next() {
		var version, handler, binary, service, iniPath string
		var extensions, ini []byte
		var isDefault int
		var updated time.Time
		if rows.Scan(&version, &handler, &binary, &service, &iniPath, &extensions, &ini, &isDefault, &updated) == nil {
			var ext []string
			var iniMap map[string]any
			_ = json.Unmarshal(extensions, &ext)
			_ = json.Unmarshal(ini, &iniMap)
			items = append(items, map[string]any{"version": version, "handler": handler, "binary": binary, "service": service, "iniPath": iniPath, "extensions": ext, "ini": iniMap, "default": isDefault != 0, "openlitespeed": phprt.HandlerFor("openlitespeed", version) == handler, "updatedAt": updated})
		}
	}
	rows.Close()
	if node != 0 {
		there := []map[string]any{}
		for _, item := range items {
			version, handler := item["version"].(string), item["handler"].(string)
			if has, known := s.nodeHasPHP(node, version, handler); known && !has {
				continue
			}
			own, has, err := worker.OwnValue(s.Store, node, "php.configure:"+version+"/"+handler)
			if err != nil {
				writeError(w, 500, "internal_error", err.Error())
				return
			}
			if has {
				item["ini"], item["own"] = own["ini"], true
			}
			there = append(there, item)
		}
		items = there
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// updatePHPVersion stores php.ini settings of one runtime and queues their apply (admin): for every
// server, or as the own ones of the server in ?node=.
func (s *Server) updatePHPVersion(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	version, handler := r.PathValue("version"), phpHandlerParam(r)
	var body struct {
		INI        map[string]any `json:"ini"`
		Extensions []string       `json:"extensions"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.INI) == 0 {
		writeError(w, 400, "validation_failed", "No php.ini settings supplied")
		return
	}
	for key, value := range body.INI {
		if !phpINIKeyRE.MatchString(key) {
			writeError(w, 400, "validation_failed", "Invalid php.ini key")
			return
		}
		if strings.ContainsAny(fmt.Sprint(value), "\r\n\"{}") {
			writeError(w, 400, "validation_failed", "Invalid value for "+key)
			return
		}
	}
	var exists int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM php_versions WHERE version=? AND handler=?", version, handler).Scan(&exists)
	if exists == 0 {
		writeError(w, 404, "not_found", "PHP version not found")
		return
	}
	job := map[string]any{"version": version, "handler": handler, "ini": body.INI}
	rawINI, _ := json.Marshal(body.INI)
	rawExt, _ := json.Marshal(body.Extensions)
	if node, ok := s.ownPHP(w, r, "php.configure:"+version+"/"+handler, "php.configure", job); !ok {
		return
	} else if node != 0 {
		job["nodeId"] = node
	} else if _, err := s.Store.DB.Exec("UPDATE php_versions SET ini=?, extensions=? WHERE version=? AND handler=?", rawINI, rawExt, version, handler); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if s.queueJob("php.configure", job) == 0 {
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "php.settings.update", "php", version+"/"+handler, onNode(r, map[string]any{"keys": len(body.INI)}))
	writeJSON(w, 202, map[string]any{"status": "queued"})
}

// ownPHP is the server a PHP setting is saved for alone, 0 for all of them.
func (s *Server) ownPHP(w http.ResponseWriter, r *http.Request, name, op string, payload map[string]any) (int64, bool) {
	if !s.ownValue(r) {
		return 0, true
	}
	c, ok := s.settingServer(w, r, name, op, payload, true)
	if !ok {
		return 0, false
	}
	if has, known := s.nodeHasPHP(c.id, fmt.Sprint(payload["version"]), fmt.Sprint(payload["handler"])); known && !has {
		writeError(w, 409, "not_available", "This server does not have this PHP version")
		return 0, false
	}
	return c.id, true
}

func (s *Server) listPHPExtensions(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	version := r.URL.Query().Get("version")
	if version == "" {
		version = phprt.SystemVersion
	}
	rt, err := phprt.Get(version, phpHandlerParam(r))
	if err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	payload := map[string]any{"action": "list", "version": rt.Version, "handler": rt.Handler}
	result, ok := s.setting(w, r, "php.extension", "php.extension", payload, false)
	if !ok {
		return
	}
	result["version"], result["handler"], result["iniPath"] = version, rt.Handler, rt.INIPath()
	writeJSON(w, 200, result)
}

func (s *Server) setPHPExtension(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		Version, Handler, Extension string
		Enabled                     bool
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Handler == "" {
		body.Handler = phprt.FPM
	}
	if _, err := phprt.Get(body.Version, body.Handler); err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	if !phpINIKeyRE.MatchString(body.Extension) {
		writeError(w, 400, "validation_failed", "Invalid extension")
		return
	}
	job := map[string]any{"version": body.Version, "handler": body.Handler, "extension": body.Extension, "enable": body.Enabled}
	node, ok := s.ownPHP(w, r, "php.extension:"+body.Version+"/"+body.Handler+"/"+body.Extension, "php.extension", job)
	if !ok {
		return
	}
	if node != 0 {
		job["nodeId"] = node
	}
	if s.queueJob("php.extension", job) == 0 {
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	// A server-wide change for every site on that version: who made it must be findable.
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "php.extension", "php", body.Version+"/"+body.Handler,
		onNode(r, map[string]any{"extension": body.Extension, "enabled": body.Enabled}))
	writeJSON(w, 202, map[string]any{"status": "queued"})
}

// ---- PHP stacks: repositories, OpenLiteSpeed and runtime installs -----------------------

// syncPHPRuntimes makes php_versions match what the server reports as installed: new
// runtimes get a row (with the system PHP's settings), vanished ones lose theirs unless a
// site still points at them.
func (s *Server) syncPHPRuntimes(status map[string]any) {
	installed, ok := status["installed"].([]any)
	if !ok {
		return
	}
	panelOnly := s.Store.PanelOnly()
	if panelOnly { // no site runs here: the list is about the other servers
		installed = nil
	}
	present := map[string]bool{}
	for _, item := range installed {
		m, _ := item.(map[string]any)
		version, _ := m["version"].(string)
		handler, _ := m["handler"].(string)
		if _, err := phprt.Get(version, handler); err != nil {
			continue
		}
		present[version+"/"+handler] = true
		// A new runtime gets the panel defaults written to its php.d, so it runs what the panel shows.
		if worker.AddPHPVersion(s.Store, version, handler) {
			_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'php.configure','queued',JSON_OBJECT('version',version,'handler',handler,'ini',JSON_QUERY(ini,'$')) FROM php_versions WHERE version=? AND handler=?`, version, handler)
		}
	}
	rows, err := s.Store.DB.Query("SELECT version,handler FROM php_versions")
	if err != nil {
		return
	}
	// A server whose versions were never read may have any of them.
	var unread int
	if panelOnly && (s.Store.DB.QueryRow("SELECT COUNT(*) FROM nodes WHERE is_local=0 AND role<>'dns' AND php_runtimes=''").Scan(&unread) != nil || unread > 0) {
		rows.Close()
		return
	}
	stale := [][2]string{}
	for rows.Next() {
		var v, h string
		if rows.Scan(&v, &h) == nil && !present[v+"/"+h] && !(v == phprt.SystemVersion && h == phprt.FPM) {
			stale = append(stale, [2]string{v, h})
		}
	}
	rows.Close()
	for _, row := range stale {
		// With a panel's server for the panel only, the list is about the other servers.
		var elsewhere int
		if panelOnly {
			_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM nodes WHERE is_local=0 AND FIND_IN_SET(?,php_runtimes)", row[0]+"/"+row[1]).Scan(&elsewhere)
		}
		if elsewhere == 0 && s.phpSitesUsing(0, row[0], row[1]) == 0 {
			_, _ = s.Store.DB.Exec("DELETE FROM php_versions WHERE version=? AND handler=?", row[0], row[1])
		}
	}
}

// phpSitesUsing counts the sites of a server (0: of all) that run on a runtime.
func (s *Server) phpSitesUsing(nodeID int64, version, handler string) int {
	marks, args := "", []any{version}
	for _, engine := range []string{"apache", "nginx", "openlitespeed", "litespeed", "lsws"} {
		if phprt.HandlerFor(engine, version) == handler {
			marks, args = marks+",?", append(args, engine)
		}
	}
	if marks == "" {
		return 0
	}
	var n int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM sites WHERE php_version=? AND engine IN ("+marks[1:]+") AND (?=0 OR node_id=?)", append(args, nodeID, nodeID)...).Scan(&n)
	return n
}

// phpStack: GET /api/php/stack[?available=1]; POST {action, version, handler, confirm}.
func (s *Server) phpStack(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	extendWriteDeadline(w, 12*time.Minute)
	if r.Method == http.MethodGet {
		status, ok := s.chosenCall(w, r, "php.stack", map[string]any{"action": "status", "available": r.URL.Query().Get("available") == "1"})
		if !ok {
			return
		}
		if server, ok := s.chosenServer(w, r); !ok {
			return
		} else if server.local {
			s.syncPHPRuntimes(status)
		} else {
			worker.StoreNodePHP(s.Store, server.id, status)
		}
		writeJSON(w, 200, status)
		return
	}
	var body struct {
		Action, Version, Handler string
		Confirm                  bool
	}
	if !decode(w, r, &body) {
		return
	}
	switch body.Action {
	case "enable-remi", "enable-litespeed", "install-ols", "install", "remove":
	default:
		writeError(w, 400, "validation_failed", "Unknown action")
		return
	}
	server, ok := s.chosenServer(w, r)
	if !ok {
		return
	}
	if body.Action == "install" || body.Action == "remove" {
		if _, err := phprt.Get(body.Version, body.Handler); err != nil {
			writeError(w, 400, "validation_failed", err.Error())
			return
		}
		if body.Action == "remove" {
			if n := s.phpSitesUsing(server.id, body.Version, body.Handler); n > 0 {
				writeError(w, 409, "conflict", fmt.Sprintf("%d site(s) still use PHP %s (%s); move them first", n, body.Version, body.Handler))
				return
			}
		}
	}
	if !body.Confirm {
		writeError(w, 400, "confirm_required", "This installs or removes server packages; send confirm:true")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "php.stack."+body.Action, "php", body.Version+"/"+body.Handler, onNode(r, nil))
	result, ok := s.chosenCall(w, r, "php.stack", map[string]any{"action": body.Action, "version": body.Version, "handler": body.Handler})
	if !ok {
		return
	}
	if status, err := s.Agent.Call(server.endpoint, "php.stack", map[string]any{"action": "status"}); err == nil {
		if server.local {
			s.syncPHPRuntimes(status)
		} else {
			worker.StoreNodePHP(s.Store, server.id, status)
		}
	}
	if !server.local && body.Action == "install" { // it runs what the panel shows for this version
		if err := worker.ConfigureNodePHP(s.Store, s.Agent, server.endpoint, body.Version, body.Handler); err != nil {
			log.Printf("settings of PHP %s on the server %s: %v", body.Version, server.name, err)
		}
		go worker.ReplaySettings(s.Store, s.Agent, server.id)
	}
	writeJSON(w, 200, result)
}
