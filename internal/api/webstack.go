package api

// Server-wide web stack (see cmd/otono-agent/webstack.go). The stack decides which
// engines a site may use; switching it re-renders every site in a background job.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
)

// stackEngines lists the per-site engines of each stack; the first is the default.
var stackEngines = map[string][]string{
	"apache":        {"apache"},
	"nginx_apache":  {"apache", "nginx"},
	"openlitespeed": {"openlitespeed"},
	"lsws":          {"lsws"},
}

var stackLabels = map[string]string{"apache": "Apache", "nginx_apache": "NGINX + Apache", "openlitespeed": "OpenLiteSpeed", "lsws": "LiteSpeed Enterprise"}

// webStack is the server's stack. The worker stores it after each switch; until then
// the agent's answer (read from the server's configuration) is stored once.
func (s *Server) webStack() string {
	if v, _ := s.Store.Setting("web.stack", "").(string); stackEngines[v] != nil {
		return v
	}
	if endpoint, err := s.localEndpoint(); err == nil {
		if result, err := s.Agent.Call(endpoint, "web.stack", map[string]any{"action": "status"}); err == nil {
			if v, _ := result["stack"].(string); stackEngines[v] != nil {
				_ = s.Store.SetSetting("web.stack", v)
				return v
			}
		}
	}
	return "apache"
}

func engineIn(engines []string, engine string) bool {
	for _, e := range engines {
		if e == engine {
			return true
		}
	}
	return false
}

// siteEngine checks a requested engine against the stack; "" gives the default.
func (s *Server) siteEngine(nodeID int64, requested string) (string, bool) {
	engines := stackEngines[s.nodeStack(nodeID)]
	if requested == "" {
		return engines[0], true
	}
	return requested, engineIn(engines, requested)
}

// defaultEngine is the engine of a new account's first site: the first one of the server's stack.
// A fixed "apache" made account creation fail on the LiteSpeed stacks.
func (s *Server) defaultEngine(nodeID int64) string {
	engine, _ := s.siteEngine(nodeID, "")
	return engine
}

func (s *Server) engineRefused(w http.ResponseWriter, nodeID int64) {
	writeError(w, 400, "validation_failed", "This server runs the "+stackLabels[s.nodeStack(nodeID)]+" web stack; that engine is not available. An administrator can change the stack under Server configuration.")
}

// stackPreflight says what a switch to target changes.
func (s *Server) stackPreflight(nodeID int64, target string) map[string]any {
	count := func(query string, args ...any) int {
		n := 0
		_ = s.Store.DB.QueryRow(query, args...).Scan(&n)
		return n
	}
	local := fmt.Sprintf("JOIN nodes n ON n.id=s.node_id AND n.id=%d", nodeID)
	engines := stackEngines[target]
	moved := 0
	rows, err := s.Store.DB.Query("SELECT s.engine FROM sites s " + local + " JOIN accounts a ON a.id=s.account_id WHERE a.status='active' AND s.status NOT IN ('suspended','terminated')")
	if err == nil {
		for rows.Next() {
			var e string
			if rows.Scan(&e) == nil && !engineIn(engines, e) {
				moved++
			}
		}
		rows.Close()
	}
	result := map[string]any{
		"stack":          target,
		"label":          stackLabels[target],
		"engines":        engines,
		"sites":          count("SELECT COUNT(*) FROM sites s " + local + " JOIN accounts a ON a.id=s.account_id WHERE a.status='active' AND s.status NOT IN ('suspended','terminated')"),
		"movedToApache":  moved, // moved to the stack's first engine
		"suspendedSites": count("SELECT COUNT(*) FROM sites s " + local + " JOIN accounts a ON a.id=s.account_id WHERE a.status<>'active' OR s.status IN ('suspended','terminated')"),
		"unavailable":    []string{},
	}
	// Sites whose own PHP choices the target does not apply (they stay stored and come back
	// with a switch back). Named, because an extension a customer turned off is on again.
	choices := func() []string {
		names := []string{}
		rows, err := s.Store.DB.Query("SELECT s.domain FROM site_php_settings p JOIN sites s ON s.id=p.site_id " + local + " JOIN accounts a ON a.id=s.account_id WHERE a.status='active' AND s.status NOT IN ('suspended','terminated') AND p.extensions NOT IN ('','{}','[]','null') ORDER BY s.domain LIMIT 1000")
		if err != nil {
			return names
		}
		defer rows.Close()
		for rows.Next() {
			var d string
			if rows.Scan(&d) == nil {
				names = append(names, d)
			}
		}
		return names
	}
	if target == "lsws" {
		result["phpExtensionSites"] = choices()
	}
	if target == "apache" {
		result["cacheAccounts"] = count("SELECT COUNT(*) FROM accounts WHERE nginx_cache=1 AND node_id=?", nodeID)
		result["webdiskAccounts"] = count("SELECT COUNT(DISTINCT w.account_id) FROM webdisk_accounts w JOIN accounts a ON a.id=w.account_id WHERE a.node_id=?", nodeID)
		result["unavailable"] = []string{"NGINX page cache", "Web Disk"}
	}
	if target == "openlitespeed" {
		result["cacheAccounts"] = count("SELECT COUNT(*) FROM accounts WHERE nginx_cache=1 AND node_id=?", nodeID)
		result["webdiskAccounts"] = count("SELECT COUNT(DISTINCT w.account_id) FROM webdisk_accounts w JOIN accounts a ON a.id=w.account_id WHERE a.node_id=?", nodeID)
		result["unavailable"] = []string{"NGINX page cache", "Web Disk",
			".htaccess access rules it cannot express, such as Require host (a site with one blocks the switch)", "dedicated IP per site (every site answers on all addresses)",
			"Apache handlers and custom MIME types", "ModSecurity (WAF)", "IP blocker", "custom error pages"}
	}
	if target == "lsws" {
		result["cacheAccounts"] = count("SELECT COUNT(*) FROM accounts WHERE nginx_cache=1 AND node_id=?", nodeID)
		result["webdiskAccounts"] = count("SELECT COUNT(DISTINCT w.account_id) FROM webdisk_accounts w JOIN accounts a ON a.id=w.account_id WHERE a.node_id=?", nodeID)
		result["unavailable"] = []string{"NGINX page cache", "Web Disk",
			"per-site PHP extensions (one php.ini per lsphp version)", "entry processes per site (LiteSpeed's own lsphp limits apply)", "PHP 8.6", "Options in .htaccess",
			"SELinux confinement of web server and PHP (LiteSpeed runs unconfined, see LITESPEED.md)",
			"sites beyond the licence's domain limit (the switch is undone)"}
	}
	return result
}

// GET  /api/server/webstack  stack, packages, task state and what each switch changes
// POST /api/server/webstack  {"stack": "apache"|"nginx_apache"|"openlitespeed"|"lsws"}  queues web.stack;
//
//	"nodes": [2,3] switches these servers after it
func (s *Server) serverWebStack(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	server, ok := s.chosenServer(w, r)
	if !ok {
		return
	}
	// A server for the panel only has no sites: it is never offered another web server, only the
	// way back to the Apache it was installed with.
	panelOnly := server.local && s.Store.PanelOnly()
	if r.Method == http.MethodGet {
		result, ok := s.chosenCall(w, r, "web.stack", map[string]any{"action": "status"})
		if !ok {
			return
		}
		// While a switch runs the agent already names the target; it may still roll back.
		if task, _ := result["task"].(map[string]any); task == nil || task["busy"] != true {
			if v, _ := result["stack"].(string); stackEngines[v] != nil && server.local {
				_ = s.Store.SetSetting("web.stack", v)
			} else if stackEngines[v] != nil {
				_, _ = s.Store.DB.Exec("UPDATE nodes SET web_stack=? WHERE id=?", v, server.id)
			}
		}
		options := []map[string]any{}
		for _, name := range []string{"apache", "nginx_apache", "openlitespeed", "lsws"} {
			if panelOnly && name != "apache" && name != result["stack"] {
				continue
			}
			options = append(options, s.stackPreflight(server.id, name))
		}
		result["options"], result["panelOnly"] = options, panelOnly
		writeJSON(w, 200, result)
		return
	}
	var body struct {
		Stack string  `json:"stack"`
		Nodes []int64 `json:"nodes"`
	}
	if !decode(w, r, &body) {
		return
	}
	if stackEngines[body.Stack] == nil {
		writeError(w, 400, "validation_failed", "Stack must be apache, nginx_apache, openlitespeed or lsws")
		return
	}
	if panelOnly && body.Stack != "apache" {
		writeError(w, 409, "no_hosting", "The panel's own server has no sites: switch the servers for accounts instead")
		return
	}
	// Other servers that follow, each when the one before it is switched.
	payload, entry := map[string]any{"stack": body.Stack, "nodeId": server.id}, map[string]any{"stack": body.Stack}
	if len(body.Nodes) > 0 {
		servers, err := s.webServers()
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if body.Stack == "lsws" || slices.Contains(body.Nodes, server.id) {
			writeError(w, 400, "validation_failed", "LiteSpeed Enterprise is chosen on each server, and a server does not follow itself")
			return
		}
		next, names, ok := toSwitch(w, servers, body.Nodes, body.Stack)
		if !ok {
			return
		}
		// The choice for servers that join later, once every server has it (as in serverWebStacks).
		all := !slices.ContainsFunc(servers, func(v webServer) bool {
			return v.ID != server.id && !slices.Contains(body.Nodes, v.ID) && v.Stack != body.Stack
		})
		payload["nextNodes"], payload["forAll"], entry["servers"] = next, all, names
	}
	if s.stackBusy(w) {
		return
	}
	entry["from"] = s.nodeStack(server.id)
	raw, _ := json.Marshal(payload)
	res, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('web.stack','queued',?)`, string(raw))
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	id, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "web.stack", "server", "web", onNode(r, entry))
	writeJSON(w, 202, map[string]any{"jobId": id})
}

// GET  /api/server/litespeed            LiteSpeed Enterprise: installed, running, licence, install task
// POST /api/server/litespeed            {"action":"install"|"licence", "serial":"..."} or {"action":..., "trial":true}
//
//	{"action":"restart"|"php-restart"} (OpenLiteSpeed too)
//
// The serial goes straight to the agent: never into jobs, the audit log or a response.
func (s *Server) serverLiteSpeed(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		result, ok := s.chosenCall(w, r, "lsws", map[string]any{"action": "status", "check": r.URL.Query().Get("check") == "1"})
		if ok {
			writeJSON(w, 200, result)
		}
		return
	}
	var body struct {
		Action, Serial string
		Trial          bool
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Action == "restart" || body.Action == "php-restart" {
		if result, ok := s.chosenCall(w, r, "lsws", map[string]any{"action": body.Action}); ok {
			_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "litespeed."+body.Action, "server", "litespeed", onNode(r, nil))
			writeJSON(w, 200, result)
		}
		return
	}
	if body.Action != "install" && body.Action != "licence" {
		writeError(w, 400, "validation_failed", "Action must be install, licence, restart or php-restart")
		return
	}
	if !body.Trial && !lswsSerialRE.MatchString(body.Serial) {
		writeError(w, 400, "validation_failed", "Enter the LiteSpeed serial number, or ask for a trial key")
		return
	}
	payload := map[string]any{"action": body.Action, "trial": body.Trial}
	if !body.Trial {
		payload["serial"] = body.Serial
	}
	result, ok := s.chosenCall(w, r, "lsws", payload)
	if !ok {
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "litespeed."+body.Action, "server", "litespeed", onNode(r, map[string]any{"trial": body.Trial, "ip": clientIP(r)}))
	writeJSON(w, 200, result)
}

// lswsSerialRE matches the agent's check: letters, digits and + / = - only.
var lswsSerialRE = regexp.MustCompile(`^[A-Za-z0-9+/=-]{12,64}$`)
