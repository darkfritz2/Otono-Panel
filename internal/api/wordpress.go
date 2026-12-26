package api

// WordPress manager (docs/APPS.md): the sites of an account, with everything the customer and the
// administrator do to one. Account users act on their own account, administrators name it with
// ?accountId=. Short work calls the agent at once; downloads, updates and copies are jobs.

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

var (
	wpSlugRE          = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$`) // as the agent
	wpDirectorySlugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,99}$`)
	wpFolderRE        = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$`)
)

// wordpressAccount is what the agent needs to know about the account.
func (s *Server) wordpressAccount(w http.ResponseWriter, accountID int64) (payload map[string]any, endpoint string, folders []store.WebFolder, ok bool) {
	var username, home string
	if err := s.Store.DB.QueryRow(`SELECT a.username,a.home_dir,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status='active'`, accountID).Scan(&username, &home, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Active account not found")
		return nil, "", nil, false
	}
	folders, err := s.Store.WebFolders(accountID)
	if err != nil {
		writeError(w, 500, "internal_error", "The domains could not be read")
		return nil, "", nil, false
	}
	return map[string]any{"username": username, "homeDir": home}, endpoint, folders, true
}

// wordpressTarget loads one WordPress site of the account and the PHP its domain runs on.
func (s *Server) wordpressTarget(w http.ResponseWriter, r *http.Request) (accountID, appID int64, payload map[string]any, endpoint string, folders []store.WebFolder, ok bool) {
	accountID, appID, payload, endpoint, root, ok := s.wordpressApp(w, r)
	if !ok {
		return
	}
	folders, err := s.Store.WebFolders(accountID)
	if err != nil {
		writeError(w, 500, "internal_error", "The domains could not be read")
		return 0, 0, nil, "", nil, false
	}
	if f, found := store.FolderOf(folders, root); found {
		payload["phpVersion"], payload["engine"] = f.PHPVersion, f.Engine
	}
	return accountID, appID, payload, endpoint, folders, true
}

// wordpressSites: GET lists the account's WordPress sites as the panel knows them (the page asks
// for each one's state by itself); POST {path} adds one the scan found.
func (s *Server) wordpressSites(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "wordpress_installer")
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		s.adoptWordPress(w, r, accountID)
		return
	}
	folders, err := s.Store.WebFolders(accountID)
	if err != nil {
		writeError(w, 500, "internal_error", "The domains could not be read")
		return
	}
	rows, err := s.Store.DB.Query(`SELECT id,app_root,domain,url,db_name,status,last_error,COALESCE(staging_of,0) FROM app_services WHERE account_id=? AND runtime='wordpress' ORDER BY app_root`, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", "The WordPress sites could not be read")
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, stagingOf int64
		var root, domain, address, dbName, status, lastError string
		if rows.Scan(&id, &root, &domain, &address, &dbName, &status, &lastError, &stagingOf) == nil {
			items = append(items, map[string]any{"id": id, "path": root, "domain": domain, "url": address, "installed": dbName != "", "status": status, "lastError": lastError, "copy": wordpressIsCopy(stagingOf, dbName), "stagingOf": stagingOf})
		}
	}
	domains := []map[string]string{}
	for _, f := range folders {
		domains = append(domains, map[string]string{"domain": f.Domain, "folder": f.Root})
	}
	writeJSON(w, 200, map[string]any{"items": items, "domains": domains})
}

// scanWordPress looks for WordPress sites in the folders of the account's domains and lists those
// the panel does not know.
func (s *Server) scanWordPress(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "wordpress_installer")
	if !ok {
		return
	}
	payload, endpoint, folders, ok := s.wordpressAccount(w, accountID)
	if !ok {
		return
	}
	roots, seen := []string{}, map[string]bool{}
	for _, f := range folders {
		if appRootRE.MatchString(f.Root) && !strings.Contains(f.Root, "..") && !seen[f.Root] {
			seen[f.Root] = true
			roots = append(roots, f.Root)
		}
	}
	payload["roots"] = roots
	result, err := s.Agent.Call(endpoint, "wordpress.scan", payload)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "wordpress.scan", "account", security.Itoa(accountID), map[string]any{"ok": err == nil})
	if err != nil {
		writeError(w, 400, "agent_error", err.Error())
		return
	}
	known := map[string]bool{}
	rows, err := s.Store.DB.Query("SELECT app_root FROM app_services WHERE account_id=?", accountID)
	if err != nil {
		writeError(w, 500, "internal_error", "The WordPress sites could not be read")
		return
	}
	defer rows.Close()
	for rows.Next() {
		var root string
		if rows.Scan(&root) == nil {
			known[strings.Trim(root, "/")] = true
		}
	}
	found := []map[string]any{}
	list, _ := result["sites"].([]any)
	for _, item := range list {
		site, _ := item.(map[string]any)
		path, _ := site["path"].(string)
		if f, ok := store.FolderOf(folders, path); ok && !known[path] {
			found = append(found, map[string]any{"path": path, "version": site["version"], "domain": f.Domain})
		}
	}
	writeJSON(w, 200, map[string]any{"items": found, "skipped": result["skipped"]})
}

// adoptWordPress adds a site the panel did not install. The row keeps no database: deleting the
// app, terminating the account and phpMyAdmin's sign-on act as root on the database a row names,
// and the name in a customer's wp-config.php could be somebody else's.
func (s *Server) adoptWordPress(w http.ResponseWriter, r *http.Request, accountID int64) {
	var body struct{ Path string }
	if !decode(w, r, &body) {
		return
	}
	path := strings.Trim(strings.TrimSpace(body.Path), "/")
	payload, endpoint, folders, ok := s.wordpressAccount(w, accountID)
	if !ok {
		return
	}
	folder, found := store.FolderOf(folders, path)
	if !found || !appRootRE.MatchString(path) || strings.Contains(path, "..") {
		writeError(w, 400, "validation_failed", "The folder is not inside the folder of one of the account's domains")
		return
	}
	payload["roots"] = []string{path}
	result, err := s.Agent.Call(endpoint, "wordpress.scan", payload)
	if err != nil {
		writeError(w, 400, "agent_error", err.Error())
		return
	}
	there := false
	list, _ := result["sites"].([]any)
	for _, item := range list {
		site, _ := item.(map[string]any)
		there = there || site["path"] == path
	}
	if !there {
		writeError(w, 404, "not_found", "No WordPress site in this folder")
		return
	}
	address := "http://" + folder.Domain + strings.TrimPrefix(path, folder.Root) + "/"
	name := appSlugName("wordpress", path)
	// Two long folders can give the same short name: the second one gets a number.
	for n := 1; n <= 9; n++ {
		unique := name
		if n > 1 {
			unique = fmt.Sprintf("%s-%d", strings.TrimRight(name[:min(len(name), 38)], "-"), n)
		}
		res, err := s.Store.DB.Exec(`INSERT INTO app_services(account_id,name,runtime,app_root,domain,url,status)
			SELECT ?,?,'wordpress',?,?,?,'active' FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM app_services WHERE account_id=? AND app_root=?)`, accountID, unique, path, folder.Domain, address, accountID, path)
		if err != nil && isUnique(err) {
			continue
		}
		if err != nil {
			writeError(w, 500, "internal_error", "The site could not be added")
			return
		}
		if rows, _ := res.RowsAffected(); rows == 0 {
			writeError(w, 409, "conflict", "This folder is on the list already")
			return
		}
		id, _ := res.LastInsertId()
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "wordpress.add", "app", security.Itoa(id), map[string]any{"accountId": accountID, "path": path})
		writeJSON(w, 201, map[string]any{"id": id})
		return
	}
	writeError(w, 409, "conflict", "An app with this name exists")
}

// wordpressSite: GET reads one site's state (?refresh=1 asks wordpress.org for updates now),
// DELETE takes a site the panel did not install off the list.
func (s *Server) wordpressSite(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		s.forgetWordPress(w, r)
		return
	}
	_, _, payload, endpoint, _, ok := s.wordpressTarget(w, r)
	if !ok {
		return
	}
	payload["action"], payload["refresh"] = "info", r.URL.Query().Get("refresh") == "1"
	result, err := s.Agent.Call(endpoint, "wordpress.site", payload)
	if err != nil {
		writeError(w, 400, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// forgetWordPress does not ask wordpressApp: a site whose folder or copy failed goes off the list too.
func (s *Server) forgetWordPress(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "wordpress_installer")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid site")
		return
	}
	res, err := s.Store.DB.Exec("DELETE FROM app_services WHERE id=? AND account_id=? AND runtime='wordpress' AND db_name='' AND status<>'queued'", id, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", "The site could not be removed from the list")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var mine int
		_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM app_services WHERE id=? AND account_id=? AND runtime='wordpress'", id, accountID).Scan(&mine)
		if mine == 0 {
			writeError(w, 404, "not_found", "WordPress site not found")
			return
		}
		writeError(w, 409, "not_available", "The panel installed this site with its own database: delete it on the Applications page")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "wordpress.remove", "app", security.Itoa(id), map[string]any{"accountId": accountID})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// wpActions are the changes done while the page waits, with the fields each passes on.
var wpActions = map[string][]string{
	"plugin-on": {"name"}, "plugin-off": {"name"}, "plugin-delete": {"name"},
	"theme-on": {"name"}, "theme-delete": {"name"},
	"auto":  {"core", "plugins", "themes"},
	"debug": {"enable"}, "maintenance": {"enable"}, "file-editor": {"enable"}, "config-mode": {},
	"password": {"userId"}, // and the password, which is never audited
}

// wordpressAction runs one of wpActions on a site.
func (s *Server) wordpressAction(w http.ResponseWriter, r *http.Request) {
	accountID, appID, payload, endpoint, _, ok := s.wordpressTarget(w, r)
	if !ok {
		return
	}
	var body struct {
		Action, Name, Core, Plugins, Themes, Password string
		Enable                                        bool
		UserID                                        int64
	}
	if !decode(w, r, &body) {
		return
	}
	fields, known := wpActions[body.Action]
	if !known {
		writeError(w, 400, "validation_failed", "Unknown action")
		return
	}
	values := map[string]any{"name": body.Name, "core": body.Core, "plugins": body.Plugins, "themes": body.Themes, "enable": body.Enable, "userId": body.UserID}
	noted := map[string]any{"accountId": accountID}
	for _, field := range fields {
		payload[field], noted[field] = values[field], values[field]
	}
	if len(fields) > 0 && fields[0] == "name" && !wpSlugRE.MatchString(body.Name) {
		writeError(w, 400, "validation_failed", "Invalid plugin or theme name")
		return
	}
	if body.Action == "password" {
		if n := utf8.RuneCountInString(body.Password); n < 12 || n > 200 || body.UserID < 1 {
			writeError(w, 400, "validation_failed", "The password must have at least 12 characters")
			return
		}
		payload["password"] = body.Password
	}
	// A failed change may still have changed part of it, so the attempt is what is noted.
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "wordpress."+body.Action, "app", security.Itoa(appID), noted)
	payload["action"] = body.Action
	if _, err := s.Agent.Call(endpoint, "wordpress.site", payload); err != nil {
		writeError(w, 400, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// wordpressLogin makes a one-time sign-in to wp-admin: the address of the file on the site and
// the secret the browser sends there in a form. Neither is logged or kept.
func (s *Server) wordpressLogin(w http.ResponseWriter, r *http.Request) {
	accountID, appID, payload, endpoint, _, ok := s.wordpressTarget(w, r)
	if !ok {
		return
	}
	var body struct{ UserID int64 }
	if !decode(w, r, &body) {
		return
	}
	if body.UserID < 1 {
		writeError(w, 400, "validation_failed", "Choose an administrator")
		return
	}
	// Aliases count: the site's own address may be one.
	hosts := []string{}
	rows, err := s.Store.DB.Query("SELECT domain FROM sites WHERE account_id=? AND site_type<>'redirect' AND status NOT IN ('suspended','terminated')", accountID)
	if err != nil {
		writeError(w, 500, "internal_error", "The domains could not be read")
		return
	}
	defer rows.Close()
	for rows.Next() {
		var domain string
		if rows.Scan(&domain) == nil {
			hosts = append(hosts, domain)
		}
	}
	// No entry, no link: the sign-in must be on record before it can be used.
	if err := s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "wordpress.login", "app", security.Itoa(appID), map[string]any{"accountId": accountID, "wordpressUserId": body.UserID, "ip": clientIP(r)}); err != nil {
		writeError(w, 500, "internal_error", "The sign-in could not be recorded")
		return
	}
	payload["action"], payload["userId"], payload["hosts"] = "login", body.UserID, hosts
	result, err := s.Agent.Call(endpoint, "wordpress.site", payload)
	if err != nil {
		writeError(w, 400, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// wordpressExtension queues the install of a plugin or theme from the wordpress.org directory, or
// the update of one that is there.
func (s *Server) wordpressExtension(w http.ResponseWriter, r *http.Request) {
	accountID, appID, _, _, _, ok := s.wordpressTarget(w, r)
	if !ok {
		return
	}
	var body struct {
		Kind, Action, Name string
		Enable             bool
	}
	if !decode(w, r, &body) {
		return
	}
	valid := wpSlugRE
	if body.Action == "install" {
		valid = wpDirectorySlugRE
	}
	if (body.Kind != "plugin" && body.Kind != "theme") || (body.Action != "install" && body.Action != "update") || !valid.MatchString(body.Name) {
		writeError(w, 400, "validation_failed", "Invalid plugin or theme")
		return
	}
	if s.softwareJobBusy(w, accountID) {
		return
	}
	jobID, ok := s.queueSoftwareJob(w, "wordpress.extension", map[string]any{"appId": appID, "accountId": accountID, "kind": body.Kind, "action": body.Action, "name": body.Name, "enable": body.Enable})
	if !ok {
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "wordpress."+body.Kind+"-"+body.Action, "app", security.Itoa(appID), map[string]any{"accountId": accountID, "name": body.Name, "enable": body.Enable})
	writeJSON(w, 202, map[string]any{"jobId": jobID})
}

// wordpressClone copies a site to a folder of one of the account's domains: {domain, folder}.
func (s *Server) wordpressClone(w http.ResponseWriter, r *http.Request) {
	accountID, appID, _, _, folders, ok := s.wordpressTarget(w, r)
	if !ok {
		return
	}
	var body struct{ Domain, Folder string }
	if !decode(w, r, &body) {
		return
	}
	body.Folder = strings.Trim(strings.TrimSpace(body.Folder), "/")
	if body.Folder != "" && !wpFolderRE.MatchString(body.Folder) {
		writeError(w, 400, "validation_failed", "Use letters, digits, dots, dashes and underscores in the folder")
		return
	}
	for _, f := range folders {
		if f.Domain == body.Domain {
			s.copyWordPress(w, r, accountID, appID, f, strings.TrimSuffix(f.Root+"/"+body.Folder, "/"), true)
			return
		}
	}
	writeError(w, 400, "validation_failed", "Choose a domain of this account")
}

// copyWordPress registers the copy of a site as a new WordPress app and queues the copy. The
// copy goes to path, below the folder of one of the account's domains.
func (s *Server) copyWordPress(w http.ResponseWriter, r *http.Request, accountID, sourceID int64, folder store.WebFolder, path string, clone bool) {
	if !appRootRE.MatchString(path) || strings.Contains(path, "..") {
		writeError(w, 400, "validation_failed", "Invalid folder")
		return
	}
	var root string
	if err := s.Store.DB.QueryRow("SELECT app_root FROM app_services WHERE id=? AND account_id=?", sourceID, accountID).Scan(&root); err != nil {
		writeError(w, 404, "not_found", "WordPress site not found")
		return
	}
	if path == root || strings.HasPrefix(root, path+"/") {
		writeError(w, 400, "validation_failed", "The folder of the copy cannot contain the site")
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
	address := "http://" + folder.Domain + strings.TrimPrefix(path, folder.Root)
	res, err := s.Store.DB.Exec(`INSERT INTO app_services(account_id,name,runtime,app_root,domain,url,status,staging_of) VALUES (?,?,'wordpress',?,?,?,'queued',?)`, accountID, appSlugName("wordpress", path), path, folder.Domain, address, sourceID)
	if err != nil {
		writeError(w, 409, "conflict", "An app with this name exists")
		return
	}
	id, _ := res.LastInsertId()
	action, mode := "wordpress.staging", ""
	if clone {
		action, mode = "wordpress.clone", "clone"
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, action, "app", security.Itoa(sourceID), map[string]any{"accountId": accountID, "domain": folder.Domain, "folder": path})
	jobID, ok := s.queueAppJob(w, id, "wordpress.staging", map[string]any{"appId": id, "sourceAppId": sourceID, "accountId": accountID, "mode": mode})
	if !ok {
		return
	}
	writeJSON(w, 202, map[string]any{"id": id, "jobId": jobID, "url": address})
}

// wordpressIsCopy: a row from before staging_of (migration 128) is known by the name of the database
// the agent made for it.
func wordpressIsCopy(stagingOf int64, dbName string) bool {
	return stagingOf > 0 || strings.HasPrefix(dbName, "wpstg_")
}

// wordpressPush queues the push of the copy {id} over a live site of the same account:
// {"liveId", "what": files, database or both}. {"what": "undo"} takes the last push over the site
// {id} back.
func (s *Server) wordpressPush(w http.ResponseWriter, r *http.Request) {
	accountID, appID, _, _, _, ok := s.wordpressTarget(w, r)
	if !ok {
		return
	}
	var body struct {
		What   string
		LiveID int64
	}
	if !decode(w, r, &body) {
		return
	}
	payload := map[string]any{"appId": appID, "accountId": accountID, "mode": body.What}
	switch body.What {
	case "undo":
	case "files", "database", "both":
		var stagingOf int64
		var dbName string
		if err := s.Store.DB.QueryRow("SELECT COALESCE(staging_of,0),db_name FROM app_services WHERE id=?", appID).Scan(&stagingOf, &dbName); err != nil {
			writeError(w, 500, "internal_error", "The site could not be read")
			return
		}
		if !wordpressIsCopy(stagingOf, dbName) {
			writeError(w, 409, "not_available", "This site is not a copy made by the panel")
			return
		}
		var live, original int
		if err := s.Store.DB.QueryRow(`SELECT COALESCE(SUM(id=? AND status='active'),0),COALESCE(SUM(id=?),0) FROM app_services WHERE account_id=? AND runtime='wordpress'`, body.LiveID, stagingOf, accountID).Scan(&live, &original); err != nil {
			writeError(w, 500, "internal_error", "The sites could not be read")
			return
		}
		if live == 0 || body.LiveID == appID {
			writeError(w, 400, "validation_failed", "Choose another active WordPress site of this account")
			return
		}
		if original > 0 && body.LiveID != stagingOf {
			writeError(w, 400, "validation_failed", "This copy was made from another site")
			return
		}
		payload["appId"], payload["sourceAppId"] = body.LiveID, appID
	default:
		writeError(w, 400, "validation_failed", "Choose files, database or both")
		return
	}
	if s.softwareJobBusy(w, accountID) {
		return
	}
	jobID, ok := s.queueSoftwareJob(w, "wordpress.push", payload)
	if !ok {
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "wordpress.push", "app", security.Itoa(appID), map[string]any{"accountId": accountID, "what": body.What, "liveId": payload["appId"]})
	writeJSON(w, 202, map[string]any{"jobId": jobID})
}

// wordpressTools shows whether WP-CLI is on the servers (GET) or installs the pinned release
// (POST ?nodeId=), for administrators.
func (s *Server) wordpressTools(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, err := parseInt64(r.URL.Query().Get("accountId"))
	if err != nil {
		writeError(w, 400, "invalid_account", "accountId is required")
		return
	}
	var endpoint, node string
	if err := s.Store.DB.QueryRow("SELECT n.endpoint,n.name FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?", accountID).Scan(&endpoint, &node); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	action := "status"
	if r.Method == http.MethodPost {
		action = "install"
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "wordpress.tools", "node", node, map[string]any{})
	}
	result, err := s.Agent.Call(endpoint, "wordpress.cli", map[string]any{"action": action})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// ---- The wordpress.org directory -----------------------------------------------------------

type wpListing struct {
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description"`
	Rating      int    `json:"rating"` // 0 to 100
	Ratings     int    `json:"ratings"`
	Installs    int    `json:"installs"`
	RequiresPHP string `json:"requiresPhp"`
	LastUpdated string `json:"lastUpdated"`
}

// wpSearchCache keeps answers for 10 minutes, so typing in the search box asks wordpress.org once.
var wpSearchCache = struct {
	sync.Mutex
	m map[string]wpSearchResult
}{m: map[string]wpSearchResult{}}

type wpSearchResult struct {
	items []wpListing
	at    time.Time
}

// wpSearchSlots: a customer cannot make the panel hold many connections to wordpress.org.
var wpSearchSlots = make(chan struct{}, 4)

var wpDirectoryClient = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
	return errors.New("redirect refused")
}}

// searchWordPressDirectory: GET ?kind=plugin|theme&q=words. The panel asks wordpress.org, not
// the browser and not the site.
func (s *Server) searchWordPressDirectory(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.accountScope(w, r, "wordpress_installer"); !ok {
		return
	}
	kind, words := r.URL.Query().Get("kind"), strings.TrimSpace(r.URL.Query().Get("q"))
	if (kind != "plugin" && kind != "theme") || utf8.RuneCountInString(words) < 2 || utf8.RuneCountInString(words) > 60 {
		writeError(w, 400, "validation_failed", "Type 2 to 60 characters")
		return
	}
	key := kind + "|" + strings.ToLower(words)
	wpSearchCache.Lock()
	kept, ok := wpSearchCache.m[key]
	wpSearchCache.Unlock()
	if ok && time.Since(kept.at) < 10*time.Minute {
		writeJSON(w, 200, map[string]any{"items": kept.items})
		return
	}
	select {
	case wpSearchSlots <- struct{}{}:
		defer func() { <-wpSearchSlots }()
	default:
		writeError(w, 429, "busy", "Too many searches at the moment; try again in a few seconds")
		return
	}
	items, err := wpDirectorySearch(kind, words)
	if err != nil {
		writeError(w, 502, "directory_error", "wordpress.org did not answer; try again later")
		return
	}
	wpSearchCache.Lock()
	if len(wpSearchCache.m) > 500 {
		wpSearchCache.m = map[string]wpSearchResult{}
	}
	wpSearchCache.m[key] = wpSearchResult{items, time.Now()}
	wpSearchCache.Unlock()
	writeJSON(w, 200, map[string]any{"items": items})
}

func wpDirectorySearch(kind, words string) ([]wpListing, error) {
	query := url.Values{"action": {"query_" + kind + "s"}, "request[search]": {words}, "request[per_page]": {"20"}}
	for _, field := range []string{"short_description", "active_installs", "rating", "num_ratings", "requires_php", "last_updated"} {
		query.Set("request[fields]["+field+"]", "1")
	}
	for _, field := range []string{"description", "sections", "icons", "banners", "tags", "versions"} {
		query.Set("request[fields]["+field+"]", "0")
	}
	if kind == "theme" {
		query.Set("request[fields][description]", "1") // themes have no short one
	}
	req, err := http.NewRequest(http.MethodGet, "https://api.wordpress.org/"+kind+"s/info/1.2/?"+query.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "OtonoPanel")
	resp, err := wpDirectoryClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	return wpParseListing(raw, kind)
}

var wpTagRE = regexp.MustCompile(`<[^>]*>`)

// wpParseListing reads the directory's answer. Fields change type there (false instead of a
// text), so each is read on its own.
func wpParseListing(raw []byte, kind string) ([]wpListing, error) {
	var answer map[string]json.RawMessage
	var list []map[string]any
	if err := json.Unmarshal(raw, &answer); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(answer[kind+"s"], &list); err != nil {
		return nil, err
	}
	items := []wpListing{}
	for _, entry := range list {
		text := func(key string, n int) string {
			value, _ := entry[key].(string)
			runes := []rune(strings.TrimSpace(html.UnescapeString(wpTagRE.ReplaceAllString(value, ""))))
			if len(runes) > n {
				return string(runes[:n]) + "…"
			}
			return string(runes)
		}
		number := func(key string) int { value, _ := entry[key].(float64); return int(value) }
		item := wpListing{Slug: text("slug", 100), Name: text("name", 120), Version: text("version", 40), Description: text("short_description", 200),
			Rating: number("rating"), Ratings: number("num_ratings"), Installs: number("active_installs"), RequiresPHP: text("requires_php", 20), LastUpdated: text("last_updated", 40)}
		if item.Description == "" {
			item.Description = text("description", 200)
		}
		if wpDirectorySlugRE.MatchString(item.Slug) && len(items) < 20 {
			items = append(items, item)
		}
	}
	return items, nil
}
