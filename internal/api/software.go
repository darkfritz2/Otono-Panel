package api

// Account software: the application catalog, WordPress status/updates/staging, and Perl
// modules and PEAR packages. Long work runs as jobs; status and lists are synchronous.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

var (
	perlModuleRE  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(::[A-Za-z0-9_]+)*$`)
	pearPackageRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
)

func (s *Server) queueJob(jobType string, payload map[string]any) int64 {
	raw, _ := json.Marshal(payload)
	res, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES (?,'queued',?)`, jobType, string(raw))
	if err != nil {
		return 0
	}
	id, _ := res.LastInsertId()
	return id
}

// softwareJobBusy reports a queued or running software job of the account: one at a time
// per account, so a customer cannot fill the job queue.
func (s *Server) softwareJobBusy(w http.ResponseWriter, accountID int64) bool {
	var n int
	_ = s.Store.DB.QueryRow(`SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running') AND type IN (`+softwareJobTypes+`) AND CAST(JSON_VALUE(payload,'$.accountId') AS UNSIGNED)=?`, accountID).Scan(&n)
	if n > 0 {
		writeError(w, 409, "busy", "Another software task of this account is queued or running; try again when it is done")
	}
	return n > 0
}

const softwareJobTypes = `'wordpress.install','wordpress.update','wordpress.staging','catalog.install','software.module'`

// queueSoftwareJob queues a software job of payload["accountId"]. softwareJobBusy is
// checked first, but parallel requests can pass it together: after the insert, only the
// oldest open job of the account stays and later ones are taken back as busy.
func (s *Server) queueSoftwareJob(w http.ResponseWriter, jobType string, payload map[string]any) (int64, bool) {
	jobID := s.queueJob(jobType, payload)
	if jobID == 0 {
		writeError(w, 500, "internal_error", "The task could not be queued")
		return 0, false
	}
	var first int64
	_ = s.Store.DB.QueryRow(`SELECT COALESCE(MIN(id),0) FROM jobs WHERE status IN ('queued','running') AND type IN (`+softwareJobTypes+`) AND CAST(JSON_VALUE(payload,'$.accountId') AS UNSIGNED)=?`, payload["accountId"]).Scan(&first)
	if first != 0 && first != jobID {
		_, _ = s.Store.DB.Exec("DELETE FROM jobs WHERE id=? AND status='queued'", jobID)
		writeError(w, 409, "busy", "Another software task of this account is queued or running; try again when it is done")
		return 0, false
	}
	return jobID, true
}

// queueAppJob queues a job for a new app row; without a job the row is removed again.
func (s *Server) queueAppJob(w http.ResponseWriter, appID int64, jobType string, payload map[string]any) (int64, bool) {
	jobID, ok := s.queueSoftwareJob(w, jobType, payload)
	if !ok {
		_, _ = s.Store.DB.Exec("DELETE FROM app_services WHERE id=?", appID)
	}
	return jobID, ok
}

// appPath checks a folder for an app: under public_html, no "..".
func appPath(path string) (string, bool) {
	path = strings.Trim(strings.TrimSpace(path), "/")
	return path, (path == "public_html" || strings.HasPrefix(path, "public_html/")) && appRootRE.MatchString(path) && !strings.Contains(path, "..")
}

func appSlugName(prefix, path string) string {
	name := prefix + "-" + strings.Trim(appNameCleanRE.ReplaceAllString(strings.ToLower(strings.TrimPrefix(path, "public_html")), "-"), "-")
	name = strings.TrimSuffix(name, "-")
	if len(name) > 40 {
		name = strings.TrimRight(name[:40], "-")
	}
	return name
}

// appCatalog lists the installable apps (GET), or replaces the catalog (PUT, admin only).
func (s *Server) appCatalog(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		writeError(w, 401, "unauthorized", "Sign in required")
		return
	}
	if r.Method == http.MethodPut {
		if !requireAdmin(w, r) {
			return
		}
		var apps []store.CatalogApp
		if !decode(w, r, &apps) {
			return
		}
		seen := map[string]bool{}
		for _, app := range apps {
			if problem := store.ValidCatalogApp(app); problem != "" {
				writeError(w, 400, "validation_failed", app.Key+": "+problem)
				return
			}
			if seen[app.Key] {
				writeError(w, 400, "validation_failed", "Duplicate key: "+app.Key)
				return
			}
			seen[app.Key] = true
		}
		if err := s.Store.SetSetting("apps.catalog", apps); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		_ = s.Store.Audit(user.ID, user.Username, "apps.catalog.update", "settings", "apps.catalog", map[string]any{"apps": len(apps)})
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	if user.Role == "account" {
		if _, ok := s.requireAccountFeature(w, r, "app_catalog"); !ok {
			return
		}
	}
	writeJSON(w, 200, map[string]any{"items": s.Store.AppCatalog()})
}

// installCatalogApp registers the app and queues its install.
func (s *Server) installCatalogApp(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "app_catalog")
	if !ok {
		return
	}
	app, found := s.Store.CatalogEntry(r.PathValue("key"))
	if !found {
		writeError(w, 404, "not_found", "No such app in the catalog")
		return
	}
	if s.softwareJobBusy(w, accountID) {
		return
	}
	if app.Database && !s.underLimitFor(w, accountID, "max_databases", databaseCountQuery) {
		return
	}
	var body struct {
		Path string `json:"path"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Path == "" {
		body.Path = "public_html/" + app.Key
	}
	path, ok := appPath(body.Path)
	if !ok {
		writeError(w, 400, "validation_failed", "The folder must be inside public_html")
		return
	}
	var domain string
	if err := s.Store.DB.QueryRow("SELECT domain FROM accounts WHERE id=? AND status='active'", accountID).Scan(&domain); err != nil {
		writeError(w, 404, "not_found", "Active account not found")
		return
	}
	var taken int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM app_services WHERE account_id=? AND app_root=?", accountID, path).Scan(&taken)
	if taken > 0 {
		writeError(w, 409, "conflict", "Another app uses this folder")
		return
	}
	appURL := "http://" + domain + "/" + strings.TrimPrefix(strings.TrimPrefix(path, "public_html"), "/")
	appURL = strings.TrimSuffix(appURL, "/") + "/" + app.SetupPath
	res, err := s.Store.DB.Exec(`INSERT INTO app_services(account_id,name,runtime,app_root,domain,url,status) VALUES (?,?,?,?,?,?,'queued')`, accountID, appSlugName(app.Key, path), app.Key, path, domain, appURL)
	if err != nil {
		writeError(w, 409, "conflict", "An app with this name exists")
		return
	}
	id, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "apps.catalog.install", "app", security.Itoa(id), map[string]any{"accountId": accountID, "app": app.Key, "version": app.Version, "path": path})
	jobID, ok := s.queueAppJob(w, id, "catalog.install", map[string]any{"appId": id, "accountId": accountID})
	if !ok {
		return
	}
	writeJSON(w, 202, map[string]any{"id": id, "jobId": jobID, "url": appURL})
}

// wordpressApp loads a WordPress app of the account.
func (s *Server) wordpressApp(w http.ResponseWriter, r *http.Request) (accountID, appID int64, agentPayload map[string]any, endpoint, root string, ok bool) {
	accountID, ok = s.scopedAccount(w, r, "wordpress_installer")
	if !ok {
		return
	}
	appID, ok = parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid app")
		return
	}
	var username, home, domain string
	if err := s.Store.DB.QueryRow(`SELECT s.app_root,s.domain,a.username,a.home_dir,n.endpoint FROM app_services s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=a.node_id
		WHERE s.id=? AND s.account_id=? AND s.runtime='wordpress' AND s.status='active' AND a.status='active'`, appID, accountID).Scan(&root, &domain, &username, &home, &endpoint); err != nil {
		writeError(w, 404, "not_found", "WordPress site not found")
		ok = false
		return
	}
	return accountID, appID, map[string]any{"username": username, "homeDir": home, "path": root, "domain": domain}, endpoint, root, true
}

func (s *Server) wordpressStatus(w http.ResponseWriter, r *http.Request) {
	_, _, payload, endpoint, _, ok := s.wordpressApp(w, r)
	if !ok {
		return
	}
	payload["action"] = "status"
	result, err := s.Agent.Call(endpoint, "wordpress.manage", payload)
	if err != nil {
		writeError(w, 400, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

func (s *Server) wordpressUpdate(w http.ResponseWriter, r *http.Request) {
	accountID, appID, _, _, _, ok := s.wordpressApp(w, r)
	if !ok {
		return
	}
	var body struct{ Core, Plugins, Themes bool }
	if !decode(w, r, &body) {
		return
	}
	if !body.Core && !body.Plugins && !body.Themes {
		writeError(w, 400, "validation_failed", "Choose core, plugins or themes")
		return
	}
	if s.softwareJobBusy(w, accountID) {
		return
	}
	jobID, ok := s.queueSoftwareJob(w, "wordpress.update", map[string]any{"appId": appID, "accountId": accountID, "core": body.Core, "plugins": body.Plugins, "themes": body.Themes})
	if !ok {
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "wordpress.update", "app", security.Itoa(appID), map[string]any{"accountId": accountID, "core": body.Core, "plugins": body.Plugins, "themes": body.Themes})
	writeJSON(w, 202, map[string]any{"jobId": jobID})
}

// wordpressStaging registers a staging copy as a new WordPress app and queues the copy.
func (s *Server) wordpressStaging(w http.ResponseWriter, r *http.Request) {
	accountID, appID, payload, _, root, ok := s.wordpressApp(w, r)
	if !ok {
		return
	}
	var dbName string
	_ = s.Store.DB.QueryRow("SELECT db_name FROM app_services WHERE id=?", appID).Scan(&dbName)
	if dbName == "" {
		writeError(w, 409, "not_available", "The panel does not know this site's database")
		return
	}
	var body struct {
		Path string `json:"path"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Path == "" {
		if root == "public_html" {
			body.Path = "public_html/staging"
		} else {
			body.Path = root + "-staging"
		}
	}
	path, ok := appPath(body.Path)
	if !ok || path == "public_html" {
		writeError(w, 400, "validation_failed", "The staging folder must be inside public_html")
		return
	}
	if path == root || strings.HasPrefix(root, path+"/") {
		writeError(w, 400, "validation_failed", "The staging folder cannot contain the site")
		return
	}
	if s.softwareJobBusy(w, accountID) {
		return
	}
	if !s.underLimitFor(w, accountID, "max_databases", databaseCountQuery) {
		return
	}
	var taken int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM app_services WHERE account_id=? AND app_root=?", accountID, path).Scan(&taken)
	if taken > 0 {
		writeError(w, 409, "conflict", "Another app uses this folder")
		return
	}
	domain, _ := payload["domain"].(string)
	appURL := "http://" + domain + "/" + strings.TrimPrefix(path, "public_html/")
	res, err := s.Store.DB.Exec(`INSERT INTO app_services(account_id,name,runtime,app_root,domain,url,status) VALUES (?,?,'wordpress',?,?,?,'queued')`, accountID, appSlugName("wordpress", path), path, domain, appURL)
	if err != nil {
		writeError(w, 409, "conflict", "An app with this name exists")
		return
	}
	id, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "wordpress.staging", "app", security.Itoa(appID), map[string]any{"accountId": accountID, "staging": path})
	jobID, ok := s.queueAppJob(w, id, "wordpress.staging", map[string]any{"appId": id, "sourceAppId": appID, "accountId": accountID})
	if !ok {
		return
	}
	writeJSON(w, 202, map[string]any{"id": id, "jobId": jobID, "url": appURL})
}

// softwareModules lists (GET) or installs/removes (POST) Perl modules or PEAR packages.
func (s *Server) softwareModules(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	feature := map[string]string{"perl": "perl_modules", "pear": "pear_packages"}[kind]
	if feature == "" {
		writeError(w, 404, "not_found", "Use perl or pear")
		return
	}
	accountID, ok := s.scopedAccount(w, r, feature)
	if !ok {
		return
	}
	var username, home, endpoint string
	if err := s.Store.DB.QueryRow(`SELECT a.username,a.home_dir,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status='active'`, accountID).Scan(&username, &home, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Active account not found")
		return
	}
	if r.Method == http.MethodGet {
		result, err := s.Agent.Call(endpoint, "software.modules", map[string]any{"username": username, "homeDir": home, "kind": kind, "action": "list"})
		if err != nil {
			writeError(w, 400, "agent_error", err.Error())
			return
		}
		writeJSON(w, 200, result)
		return
	}
	var body struct{ Name, Action string }
	if !decode(w, r, &body) {
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Action != "install" && body.Action != "uninstall" {
		writeError(w, 400, "validation_failed", "Action must be install or uninstall")
		return
	}
	if len(body.Name) > 128 || (kind == "perl" && !perlModuleRE.MatchString(body.Name)) || (kind == "pear" && !pearPackageRE.MatchString(body.Name)) {
		writeError(w, 400, "validation_failed", fmt.Sprintf("Invalid %s name", map[string]string{"perl": "module", "pear": "package"}[kind]))
		return
	}
	if s.softwareJobBusy(w, accountID) {
		return
	}
	jobID, ok := s.queueSoftwareJob(w, "software.module", map[string]any{"accountId": accountID, "kind": kind, "name": body.Name, "action": body.Action})
	if !ok {
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "software."+kind+"."+body.Action, "account", security.Itoa(accountID), map[string]any{"name": body.Name})
	writeJSON(w, 202, map[string]any{"jobId": jobID})
}
