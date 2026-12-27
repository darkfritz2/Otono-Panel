package api

// Containers and AI apps (docs/CONTAINERS.md). The same handlers serve the owner (/api/account) and
// an administrator (/api/admin with ?accountId=); worker.SaveContainer checks and stores, a job
// (container.deploy) and the agent do the rest.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"otonopanel/v3/internal/containers"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/worker"
)

const containersOffText = "Containers are not turned on for this account's server."

// containersOn answers 409 while the administrator has containers off on the account's server.
func (s *Server) containersOn(w http.ResponseWriter, accountID int64) bool {
	if !worker.ContainersOn(s.Store, accountID) {
		writeError(w, http.StatusConflict, "not_available", containersOffText)
		return false
	}
	return true
}

// containerTarget is one container of the account and where it runs.
type containerTarget struct {
	id, accountID                              int64
	name, domain, status, image, username      string
	home, endpoint, accountStatus, accountName string
	created                                    int64
}

func (t containerTarget) payload(action string) map[string]any {
	return map[string]any{"username": t.username, "homeDir": t.home, "name": t.name, "action": action}
}

// container finds the container of the request; another account's one is "not found".
func (s *Server) container(w http.ResponseWriter, r *http.Request, accountID int64) (t containerTarget, ok bool) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid container")
		return t, false
	}
	t.id, t.accountID = id, accountID
	if err := s.Store.DB.QueryRow(`SELECT s.name,s.domain,s.status,c.image,a.username,a.home_dir,n.endpoint,a.status,a.domain,CAST(UNIX_TIMESTAMP(s.created_at) AS SIGNED)
		FROM app_services s JOIN app_containers c ON c.app_id=s.id JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=a.node_id WHERE s.id=? AND s.account_id=?`, id, accountID).
		Scan(&t.name, &t.domain, &t.status, &t.image, &t.username, &t.home, &t.endpoint, &t.accountStatus, &t.accountName, &t.created); err != nil {
		writeError(w, 404, "not_found", "Container not found")
		return t, false
	}
	return t, true
}

// listContainers: GET .../containers, everything the page shows.
func (s *Server) listContainers(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "containers")
	if !ok {
		return
	}
	limit, used, err := worker.ContainerLimitsOf(s.Store, accountID, 0)
	if err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	rows, err := s.Store.DB.Query(`SELECT s.id,s.name,s.port,s.domain,s.url,s.status,s.last_error,c.image,c.container_port,c.run_as,c.memory_mb,c.cpu_pct,c.env,c.volumes,c.template,COALESCE(c.link_app_id,0)
		FROM app_services s JOIN app_containers c ON c.app_id=s.id WHERE s.account_id=? ORDER BY s.name`, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var f worker.ContainerForm
		var id int64
		var port int
		var url, status, lastError string
		var env, volumes []byte
		if err := rows.Scan(&id, &f.Name, &port, &f.Domain, &url, &status, &lastError, &f.Image, &f.Port, &f.RunAs, &f.MemoryMB, &f.CPUPct, &env, &volumes, &f.Template, &f.LinkAppID); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		_, _ = json.Unmarshal(env, &f.Env), json.Unmarshal(volumes, &f.Volumes)
		items = append(items, map[string]any{"id": id, "name": f.Name, "port": port, "domain": f.Domain, "url": url, "status": status, "lastError": lastError, "image": f.Image, "containerPort": f.Port,
			"runAs": f.RunAs, "memoryMb": f.MemoryMB, "cpuPct": f.CPUPct, "env": shownEnv(f.Env), "volumes": f.Volumes, "template": f.Template, "linkAppId": f.LinkAppID})
	}
	domains, _ := s.stringColumn("SELECT domain FROM sites WHERE account_id=? AND site_type NOT IN ('redirect','alias') ORDER BY domain", accountID)
	apps := []map[string]any{}
	if rows, err := s.Store.DB.Query("SELECT id,name FROM app_services WHERE account_id=? AND port>0 ORDER BY name", accountID); err == nil {
		for rows.Next() {
			var id int64
			var name string
			if rows.Scan(&id, &name) == nil {
				apps = append(apps, map[string]any{"id": id, "name": name})
			}
		}
		rows.Close()
	}
	logins, err := worker.RegistryLogins(s.Store, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"privateRegistries": worker.PrivateRegistriesOn(s.Store), "logins": logins,
		"enabled": worker.ContainersOn(s.Store, accountID), "items": items, "limits": limit, "used": used, "templates": containers.Templates,
		"registries": worker.ContainerRegistries(s.Store), "domains": domains, "apps": apps})
}

// shownEnv leaves out the values of secret variables: they are write-only.
func shownEnv(env []containers.Env) []containers.Env {
	out := []containers.Env{}
	for _, e := range env {
		if e.Secret {
			e.Value = ""
		}
		out = append(out, e)
	}
	return out
}

func (s *Server) stringColumn(query string, args ...any) ([]string, error) {
	out := []string{}
	rows, err := s.Store.DB.Query(query, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return out, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// saveContainer: POST .../containers makes one, PUT .../containers/{id} changes one. Both deploy it.
func (s *Server) saveContainer(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "containers")
	if !ok || !s.containersOn(w, accountID) {
		return
	}
	var f worker.ContainerForm
	if !decode(w, r, &f) {
		return
	}
	f.Name, f.Domain = strings.ToLower(strings.TrimSpace(f.Name)), strings.ToLower(strings.TrimSpace(f.Domain))
	var id int64
	oldDomain := ""
	if r.Method == http.MethodPut {
		t, ok := s.container(w, r, accountID)
		if !ok {
			return
		}
		id, oldDomain, f.Name = t.id, t.domain, t.name
		if err := s.Store.DB.QueryRow("SELECT template FROM app_containers WHERE app_id=?", id).Scan(&f.Template); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
	}
	var endpoint, status string
	if err := s.Store.DB.QueryRow("SELECT n.endpoint,a.status FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?", accountID).Scan(&endpoint, &status); err != nil || status != "active" {
		writeError(w, 409, "conflict", "The account is not active")
		return
	}
	if f.Domain != "" && !s.appDomainFree(w, accountID, id, f.Domain) {
		return
	}
	if t, found := containers.TemplateByKey(f.Template); found && id == 0 {
		engine, err := s.Agent.Call(endpoint, "container.engine", map[string]any{"action": "status"})
		if err != nil {
			writeError(w, 502, "agent_error", err.Error())
			return
		}
		if free, _ := engine["memoryAvailableMb"].(float64); int(free) < t.MinMemoryMB {
			writeError(w, 409, "not_enough_memory", fmt.Sprintf("%s needs at least %d MB of memory, and the server has %d MB free now", t.Name, t.MinMemoryMB, int(free)))
			return
		}
	}
	created := id == 0
	id, err := worker.SaveContainer(s.Store, accountID, id, f, false)
	if err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	if oldDomain != "" && oldDomain != f.Domain {
		s.applySitesOf(accountID, oldDomain) // back to its files
	}
	if !s.queueContainer(w, id, "") {
		return
	}
	u := currentUser(r)
	_ = s.Store.Audit(u.ID, u.Username, map[bool]string{true: "container.create", false: "container.change"}[created], "app", security.Itoa(id), map[string]any{"name": f.Name, "image": f.Image, "domain": f.Domain})
	writeJSON(w, 202, map[string]any{"id": id, "status": "queued"})
}

// importCompose: POST .../containers/compose {compose, create}. Without create it only answers what
// the file becomes; with it the file is read again, and its containers are made and started.
func (s *Server) importCompose(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "containers")
	if !ok || !s.containersOn(w, accountID) {
		return
	}
	var body struct {
		Compose string `json:"compose"`
		Create  bool   `json:"create"`
	}
	if !decode(w, r, &body) {
		return
	}
	plan, err := containers.ParseCompose(body.Compose)
	if err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	if !body.Create {
		problem := ""
		if err := worker.CheckCompose(s.Store, accountID, plan.Apps); err != nil {
			problem = err.Error()
		}
		for i := range plan.Apps {
			plan.Apps[i].Env = shownEnv(plan.Apps[i].Env)
		}
		writeJSON(w, 200, map[string]any{"apps": plan.Apps, "notes": plan.Notes, "problem": problem})
		return
	}
	var status string
	if err := s.Store.DB.QueryRow("SELECT status FROM accounts WHERE id=?", accountID).Scan(&status); err != nil || status != "active" {
		writeError(w, 409, "conflict", "The account is not active")
		return
	}
	ids, err := worker.SaveCompose(s.Store, accountID, plan.Apps)
	if err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	u, names := currentUser(r), []string{}
	for i, app := range plan.Apps {
		names = append(names, app.Name)
		_ = s.Store.Audit(u.ID, u.Username, "container.create", "app", security.Itoa(ids[i]), map[string]any{"name": app.Name, "image": app.Image, "compose": true})
	}
	for i, id := range ids {
		if !s.queueContainer(w, id, "") {
			for _, rest := range ids[i+1:] { // or they wait for ever
				_, _ = s.Store.DB.Exec("UPDATE app_services SET status='failed',last_error='the start could not be queued: start it again' WHERE id=?", rest)
			}
			return
		}
	}
	writeJSON(w, 202, map[string]any{"names": names, "status": "queued"})
}

// saveRegistryLogin: POST .../containers/registries {registry, username, password} stores a login or
// replaces the one for that registry. No answer and no log has the password.
func (s *Server) saveRegistryLogin(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "containers")
	if !ok || !s.containersOn(w, accountID) {
		return
	}
	if !worker.PrivateRegistriesOn(s.Store) {
		writeError(w, 409, "not_available", "Private registries are not turned on for this server.")
		return
	}
	var login containers.Login
	if !decode(w, r, &login) {
		return
	}
	login.Username = strings.TrimSpace(login.Username)
	id, err := worker.SaveRegistryLogin(s.Store, accountID, login)
	if err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	u := currentUser(r)
	_ = s.Store.Audit(u.ID, u.Username, "container.registry.save", "container_registry", security.Itoa(id), map[string]any{"accountId": accountID, "registry": login.Registry, "username": login.Username})
	writeJSON(w, 200, map[string]any{"id": id})
}

// deleteRegistryLogin: DELETE .../containers/registries/{id}, also while private registries are off.
func (s *Server) deleteRegistryLogin(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "containers")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid login")
		return
	}
	registry, usedBy, err := worker.DeleteRegistryLogin(s.Store, accountID, id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeError(w, 404, "not_found", "Login not found")
		return
	case err != nil:
		writeError(w, 500, "internal_error", err.Error())
		return
	case len(usedBy) > 0:
		writeError(w, 409, "in_use", "These containers need it to download their image: "+strings.Join(usedBy, ", ")+". Change or delete them first")
		return
	}
	u := currentUser(r)
	_ = s.Store.Audit(u.ID, u.Username, "container.registry.delete", "container_registry", security.Itoa(id), map[string]any{"accountId": accountID, "registry": registry})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// queueContainer queues the deploy of a container whose row says "queued". Without a job the row
// must not wait for ever.
func (s *Server) queueContainer(w http.ResponseWriter, id int64, action string) bool {
	if s.queueJob("container.deploy", map[string]any{"appId": id, "action": action}) == 0 {
		_, _ = s.Store.DB.Exec("UPDATE app_services SET status='failed',last_error='the start could not be queued: start it again' WHERE id=?", id)
		writeError(w, 500, "internal_error", "The start could not be queued; try again")
		return false
	}
	return true
}

// containerAction: POST .../containers/{id}/action {action}: start, stop, restart or update. A start
// and an update may pull an image, so they are jobs.
func (s *Server) containerAction(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "containers")
	if !ok {
		return
	}
	t, ok := s.container(w, r, accountID)
	if !ok {
		return
	}
	var body struct{ Action string }
	if !decode(w, r, &body) {
		return
	}
	if body.Action != "stop" && !s.containersOn(w, accountID) {
		return
	}
	if t.accountStatus != "active" && body.Action != "stop" { // stopping is always allowed
		writeError(w, 409, "conflict", "The account is not active")
		return
	}
	if t.status == "queued" {
		writeError(w, 409, "busy", "The container is being started; try again when it is done")
		return
	}
	switch body.Action {
	case "start", "update":
		res, err := s.Store.DB.Exec("UPDATE app_services SET status='queued',last_error='' WHERE id=? AND status<>'queued'", t.id)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if n, _ := res.RowsAffected(); n == 0 {
			writeError(w, 409, "busy", "The container is being started; try again when it is done")
			return
		}
		if !s.queueContainer(w, t.id, body.Action) {
			return
		}
	case "stop", "restart":
		if body.Action == "restart" && t.status != "active" { // a stopped one is off at boot too
			writeError(w, 409, "conflict", "The container is not running: start it")
			return
		}
		if _, err := s.Agent.Call(t.endpoint, "container.control", t.payload(body.Action)); err != nil {
			writeError(w, 502, "agent_error", err.Error())
			return
		}
		_, _ = s.Store.DB.Exec("UPDATE app_services SET status=?,last_error='' WHERE id=? AND status<>'queued'", map[string]string{"stop": "stopped", "restart": "active"}[body.Action], t.id)
	default:
		writeError(w, 400, "validation_failed", "Action: start, stop, restart or update")
		return
	}
	u := currentUser(r)
	_ = s.Store.Audit(u.ID, u.Username, "container."+body.Action, "app", security.Itoa(t.id), map[string]any{"name": t.name})
	writeJSON(w, 202, map[string]any{"ok": true})
}

// deleteContainer: DELETE .../containers/{id}?data=delete. Without it the data folder stays.
func (s *Server) deleteContainer(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "containers")
	if !ok {
		return
	}
	t, ok := s.container(w, r, accountID)
	if !ok {
		return
	}
	if t.status == "queued" {
		writeError(w, 409, "busy", "The container is being started; try again when it is done")
		return
	}
	// Its port is free again afterwards, and a later app there would answer the one connected to it.
	linked, err := s.stringColumn("SELECT s.name FROM app_containers c JOIN app_services s ON s.id=c.app_id WHERE c.link_app_id=?", t.id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if len(linked) > 0 {
		writeError(w, 409, "in_use", "Connected to it: "+strings.Join(linked, ", ")+". Change or delete that first")
		return
	}
	payload := t.payload("delete")
	payload["image"], payload["deleteData"] = t.image, r.URL.Query().Get("data") == "delete"
	result, err := s.Agent.Call(t.endpoint, "container.control", payload)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	if _, err := s.Store.DB.Exec("DELETE FROM app_services WHERE id=?", t.id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if t.domain != "" {
		s.applySitesOf(accountID, t.domain)
	}
	u := currentUser(r)
	_ = s.Store.Audit(u.ID, u.Username, "container.delete", "app", security.Itoa(t.id), map[string]any{"name": t.name, "data": payload["deleteData"]})
	writeJSON(w, 200, map[string]any{"ok": true, "warning": result["warning"]})
}

// containerLogs: GET .../containers/{id}/logs, the last 300 lines since it was made.
func (s *Server) containerLogs(w http.ResponseWriter, r *http.Request) {
	s.containerView(w, r, "logs")
}

// containerUsage: GET .../containers/{id}/usage, its state, memory and CPU now.
func (s *Server) containerUsage(w http.ResponseWriter, r *http.Request) {
	s.containerView(w, r, "usage")
}

func (s *Server) containerView(w http.ResponseWriter, r *http.Request, action string) {
	accountID, ok := s.scopedAccount(w, r, "containers")
	if !ok {
		return
	}
	t, ok := s.container(w, r, accountID)
	if !ok {
		return
	}
	payload := t.payload(action)
	payload["since"] = t.created
	result, err := s.Agent.Call(t.endpoint, "container.control", payload)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// adminContainers: /api/server/containers. GET shows the engine, the registries and the limits of
// every package; PUT saves registries and limits, the same for all servers; POST {action: on|off}
// turns containers on (installing Podman in a job) or off on the server of ?node=.
func (s *Server) adminContainers(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var node chosenServer
	if r.Method != http.MethodPut { // what PUT saves is about no single server
		var ok bool
		if node, ok = s.chosenServer(w, r); !ok {
			return
		}
	}
	u := currentUser(r)
	switch r.Method {
	case http.MethodPost:
		var body struct{ Action string }
		if !decode(w, r, &body) {
			return
		}
		var open int
		_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='container.install' AND status IN ('queued','running') AND JSON_VALUE(payload,'$.nodeId')=?", node.id).Scan(&open)
		if open > 0 { // it turns them on at its end
			writeError(w, 409, "busy", "Podman is being installed already")
			return
		}
		switch body.Action {
		case "on":
			var role string
			if err := s.Store.DB.QueryRow("SELECT role FROM nodes WHERE id=?", node.id).Scan(&role); err != nil || role == "dns" || role == "panel" {
				writeError(w, 409, "no_accounts", "This server has no accounts: choose another one")
				return
			}
			if s.queueJob("container.install", map[string]any{"nodeId": node.id}) == 0 {
				writeError(w, 500, "internal_error", "The installation could not be queued")
				return
			}
		case "off":
			var n int
			if err := s.Store.DB.QueryRow(`SELECT COUNT(*) FROM app_containers c JOIN app_services s ON s.id=c.app_id JOIN accounts a ON a.id=s.account_id WHERE a.node_id=?
				OR EXISTS (SELECT 1 FROM account_transfers t WHERE t.account_id=a.id AND ? IN (t.from_node,t.to_node) AND t.status IN ('running','undoing'))`, node.id, node.id).Scan(&n); err != nil {
				writeError(w, 500, "internal_error", err.Error())
				return
			}
			if n > 0 {
				writeError(w, 409, "in_use", fmt.Sprintf("%d containers exist on this server: delete them first", n))
				return
			}
			if _, err := s.Store.DB.Exec("UPDATE nodes SET containers=0 WHERE id=?", node.id); err != nil {
				writeError(w, 500, "internal_error", err.Error())
				return
			}
		default:
			writeError(w, 400, "validation_failed", "Action: on or off")
			return
		}
		_ = s.Store.Audit(u.ID, u.Username, "containers."+body.Action, "node", security.Itoa(node.id), onNode(r, nil))
		writeJSON(w, 202, map[string]any{"ok": true})
		return
	case http.MethodPut:
		var body struct {
			Registries        *string `json:"registries"`
			PrivateRegistries *bool   `json:"privateRegistries"`
			Packages          []struct {
				ID int64 `json:"id"`
				worker.ContainerLimits
			} `json:"packages"`
		}
		if !decode(w, r, &body) {
			return
		}
		for _, p := range body.Packages {
			if p.Apps < 0 || p.Apps > 100 || p.MemoryMB < 0 || p.MemoryMB > 1<<20 || p.CPUPct < 0 || p.CPUPct > 6400 {
				writeError(w, 400, "validation_failed", "Limits: 0 to 100 containers, 0 to 1048576 MB, 0 to 6400 % CPU (0 means none)")
				return
			}
		}
		if body.Registries != nil {
			list, err := containers.Registries(*body.Registries)
			if err != nil {
				writeError(w, 400, "validation_failed", err.Error())
				return
			}
			if err := s.Store.SetSetting("containers.registries", strings.Join(list, " ")); err != nil {
				writeError(w, 500, "internal_error", err.Error())
				return
			}
		}
		if body.PrivateRegistries != nil {
			if err := s.Store.SetSetting("containers.private_registries", *body.PrivateRegistries); err != nil {
				writeError(w, 500, "internal_error", err.Error())
				return
			}
		}
		for _, p := range body.Packages {
			if _, err := s.Store.DB.Exec(`INSERT INTO container_limits(package_id,max_apps,memory_mb,cpu_pct) VALUES (?,?,?,?) ON DUPLICATE KEY UPDATE max_apps=VALUES(max_apps),memory_mb=VALUES(memory_mb),cpu_pct=VALUES(cpu_pct)`,
				p.ID, p.Apps, p.MemoryMB, p.CPUPct); err != nil {
				writeError(w, 400, "validation_failed", "The limits of one package could not be saved: is it still there?")
				return
			}
		}
		_ = s.Store.Audit(u.ID, u.Username, "containers.settings", "settings", "containers", map[string]any{"registries": body.Registries, "privateRegistries": body.PrivateRegistries, "packages": body.Packages})
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	d := worker.DefaultContainerLimits
	rows, err := s.Store.DB.Query(`SELECT p.id,p.name,COALESCE(l.max_apps,?),COALESCE(l.memory_mb,?),COALESCE(l.cpu_pct,?),COALESCE(f.enabled,0)
		FROM packages p LEFT JOIN container_limits l ON l.package_id=p.id LEFT JOIN feature_items f ON f.list_id=p.feature_list_id AND f.feature_key='containers' ORDER BY p.name`, d.Apps, d.MemoryMB, d.CPUPct)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	packages := []map[string]any{}
	for rows.Next() {
		var id int64
		var name string
		var l worker.ContainerLimits
		var feature bool
		if err := rows.Scan(&id, &name, &l.Apps, &l.MemoryMB, &l.CPUPct, &feature); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		packages = append(packages, map[string]any{"id": id, "name": name, "maxApps": l.Apps, "memoryMb": l.MemoryMB, "cpuPct": l.CPUPct, "feature": feature})
	}
	var enabled bool
	if err := s.Store.DB.QueryRow("SELECT containers FROM nodes WHERE id=?", node.id).Scan(&enabled); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	result := map[string]any{"enabled": enabled, "registries": strings.Join(worker.ContainerRegistries(s.Store), " "),
		"privateRegistries": worker.PrivateRegistriesOn(s.Store), "packages": packages}
	var status, jobError string
	if s.Store.DB.QueryRow("SELECT status,COALESCE(error,'') FROM jobs WHERE type='container.install' AND JSON_VALUE(payload,'$.nodeId')=? ORDER BY id DESC LIMIT 1", node.id).Scan(&status, &jobError) == nil {
		result["install"] = map[string]any{"status": status, "error": jobError}
	}
	if engine, err := s.Agent.Call(node.endpoint, "container.engine", map[string]any{"action": "status"}); err == nil {
		result["engine"] = engine
	}
	writeJSON(w, 200, result)
}
