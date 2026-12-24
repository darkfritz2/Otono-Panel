package api

// LiteSpeed Cache (docs/LITESPEED.md): the page cache of each site on a LiteSpeed web stack, and
// the LiteSpeed Cache plugin of their WordPress sites. Administrators work on every site of this
// server, account users on their own. The switch is a column of the site, so every site.apply and
// every stack switch renders it again.

import (
	"net/http"
	"strings"

	"otonopanel/v3/internal/store"
)

const lscacheMaxIDs = 1000 // sites or WordPress sites in one request

type lscacheSite struct {
	ID        int64            `json:"id"`
	Domain    string           `json:"domain"`
	AccountID int64            `json:"accountId"`
	Account   string           `json:"account"`
	Enabled   bool             `json:"enabled"`
	App       bool             `json:"app"`  // an app answers on the domain: its pages are never stored
	Size      *int64           `json:"size"` // nil: not known
	WordPress []map[string]any `json:"wordpress"`
	root      string
	cacheSite string // the folder's name: sites on one document root share it
}

// lscacheInstead says what a stack without LiteSpeed Cache offers instead.
func lscacheInstead(stack string) string {
	if stack == "nginx_apache" {
		return "This server runs NGINX + Apache, which has the NGINX page cache instead: on the Accounts page, under an account's actions."
	}
	return "This server runs Apache, which has no page cache. The web server is changed under Server configuration."
}

// lscacheSites lists the sites that can have a cache: those of one account, or with 0 every
// active account's on the server nodeID. Aliases follow the site they show.
func (s *Server) lscacheSites(accountID, nodeID int64) ([]*lscacheSite, error) {
	rows, err := s.Store.DB.Query(`SELECT s.id,s.domain,s.account_id,a.username,s.document_root,`+store.LSCacheOnSQL+`,`+store.LSCacheSiteSQL+`,
		EXISTS(SELECT 1 FROM app_services p WHERE p.account_id=s.account_id AND p.domain=s.domain AND p.runtime IN ('node','python','ruby','container') AND p.port>0)
		FROM sites s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=s.node_id AND (?<>0 OR n.id=?)
		WHERE a.status='active' AND s.status NOT IN ('suspended','terminated') AND s.site_type NOT IN ('redirect','alias') AND (?=0 OR s.account_id=?)
		ORDER BY s.domain`, accountID, nodeID, accountID, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sites := []*lscacheSite{}
	for rows.Next() {
		site := &lscacheSite{WordPress: []map[string]any{}}
		if err := rows.Scan(&site.ID, &site.Domain, &site.AccountID, &site.Account, &site.root, &site.Enabled, &site.cacheSite, &site.App); err != nil {
			return nil, err
		}
		sites = append(sites, site)
	}
	return sites, rows.Err()
}

// lscacheWordPress adds the WordPress sites the panel knows to the sites of their domains. The
// page asks for each one's plugin by itself: every answer starts that WordPress.
func (s *Server) lscacheWordPress(sites []*lscacheSite, accountID int64) error {
	rows, err := s.Store.DB.Query(`SELECT id,account_id,domain,app_root,url,last_error FROM app_services
		WHERE runtime='wordpress' AND status='active' AND (?=0 OR account_id=?) ORDER BY app_root`, accountID, accountID)
	if err != nil {
		return err
	}
	defer rows.Close()
	type key struct {
		account int64
		domain  string
	}
	byDomain := map[key]*lscacheSite{}
	for _, site := range sites {
		byDomain[key{site.AccountID, site.Domain}] = site
	}
	for rows.Next() {
		var id, account int64
		var domain, path, address, lastError string
		if err := rows.Scan(&id, &account, &domain, &path, &address, &lastError); err != nil {
			return err
		}
		if site := byDomain[key{account, domain}]; site != nil {
			site.WordPress = append(site.WordPress, map[string]any{"id": id, "path": path, "url": address, "lastError": lastError})
		}
	}
	return rows.Err()
}

// lscacheList answers GET. withWordPress: the caller may also manage WordPress.
func (s *Server) lscacheList(w http.ResponseWriter, accountID, nodeID int64, withWordPress bool) {
	node := nodeID
	if accountID != 0 {
		node = s.accountNode(accountID)
	}
	stack := s.nodeStack(node)
	result := map[string]any{"stack": stack, "stackLabel": stackLabels[stack], "available": true, "wordpress": withWordPress}
	if reason := stackModulesOff(stack)["lscache"]; reason != "" { // administrators only: see accountLSCache
		result["available"], result["reason"], result["instead"] = false, reason, lscacheInstead(stack)
		writeJSON(w, 200, result)
		return
	}
	sites, err := s.lscacheSites(accountID, nodeID)
	if err == nil && withWordPress {
		err = s.lscacheWordPress(sites, accountID)
	}
	if err != nil {
		writeError(w, 500, "internal_error", "The sites could not be read")
		return
	}
	names, seen := []string{}, map[string]bool{}
	for _, site := range sites {
		if !seen[site.cacheSite] {
			seen[site.cacheSite] = true
			names = append(names, site.cacheSite)
		}
	}
	var endpoint string
	if accountID != 0 {
		err = s.Store.AccountEndpoint(accountID, &endpoint)
	} else {
		err = s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=?", nodeID).Scan(&endpoint)
	}
	var status map[string]any
	if err == nil {
		status, err = s.Agent.Call(endpoint, "lscache", map[string]any{"action": "status", "domains": names})
	}
	if err != nil { // the switches still work without the sizes
		result["statusError"] = "The state of the cache could not be read; try again in a minute"
	}
	if sizes, ok := status["sizes"].(map[string]any); ok {
		total := int64(0)
		for _, name := range names {
			n, _ := sizes[name].(float64)
			total += int64(n)
		}
		for _, site := range sites {
			n, _ := sizes[site.cacheSite].(float64)
			size := int64(n)
			site.Size = &size
		}
		result["size"] = total
	}
	if accountID == 0 {
		result["root"], result["modulePresent"], result["moduleOn"] = status["root"], status["modulePresent"], status["moduleOn"]
	}
	result["sites"] = sites
	writeJSON(w, 200, result)
}

// lscachePick returns the named sites; any other id ends the request.
func (s *Server) lscachePick(w http.ResponseWriter, accountID, nodeID int64, ids []int64) ([]*lscacheSite, bool) {
	if len(ids) == 0 || len(ids) > lscacheMaxIDs {
		writeError(w, 400, "validation_failed", "Choose between 1 and 1000 sites")
		return nil, false
	}
	sites, err := s.lscacheSites(accountID, nodeID)
	if err != nil {
		writeError(w, 500, "internal_error", "The sites could not be read")
		return nil, false
	}
	byID := map[int64]*lscacheSite{}
	for _, site := range sites {
		byID[site.ID] = site
	}
	picked := []*lscacheSite{}
	for _, id := range ids {
		site := byID[id]
		if site == nil {
			writeError(w, 404, "not_found", "Site not found")
			return nil, false
		}
		picked = append(picked, site)
	}
	return picked, true
}

// lscacheSave turns the cache of sites on or off: {"sites":[ids],"enabled":true}. A site on the
// same document root (an alias) shares the cache, so it changes too.
func (s *Server) lscacheSave(w http.ResponseWriter, r *http.Request, accountID, nodeID int64) {
	var body struct {
		Sites   []int64 `json:"sites"`
		Enabled bool    `json:"enabled"`
	}
	if !decode(w, r, &body) {
		return
	}
	sites, ok := s.lscachePick(w, accountID, nodeID, body.Sites)
	if !ok {
		return
	}
	// As with the NGINX cache: a stored page may be sent before an address or password rule in
	// .htaccess is read, so only somebody who can read those files turns the cache on.
	if body.Enabled && lacksFiles(r) {
		areaDenied(w, "Your access does not include turning the page cache on: ask the account owner")
		return
	}
	for _, site := range sites {
		if body.Enabled && site.App {
			writeError(w, 409, "not_available", site.Domain+" is served by an app, and the pages of an app are not cached")
			return
		}
	}
	names := []string{}
	for _, site := range sites {
		if site.Enabled == body.Enabled {
			continue
		}
		ids, err := s.lscacheSet(site, body.Enabled)
		if err != nil {
			writeError(w, 500, "internal_error", "The cache setting of "+site.Domain+" could not be saved")
			return
		}
		for _, id := range ids {
			s.queueSiteApplyOnce(id)
		}
		names = append(names, site.Domain)
	}
	if len(names) > 0 {
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "lscache.set", "site", lscacheTarget(names), map[string]any{"enabled": body.Enabled, "sites": names})
	}
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": body.Enabled, "changed": len(names)})
}

// lscacheSet stores the switch on every site that shares the document root and returns those ids.
func (s *Server) lscacheSet(site *lscacheSite, enabled bool) ([]int64, error) {
	const group = " WHERE account_id=? AND document_root=? AND site_type<>'redirect' AND status<>'terminated'"
	if _, err := s.Store.DB.Exec("UPDATE sites SET lscache=?"+group, enabled, site.AccountID, site.root); err != nil {
		return nil, err
	}
	rows, err := s.Store.DB.Query("SELECT id FROM sites"+group, site.AccountID, site.root)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// lscacheTarget names the sites of an audit entry: the only one, or how many.
func lscacheTarget(names []string) string {
	if len(names) == 1 {
		return names[0]
	}
	return "several sites"
}

// lscachePurge empties caches in a job: {"sites":[ids]} or {"all":true}.
func (s *Server) lscachePurge(w http.ResponseWriter, r *http.Request, accountID, nodeID int64) {
	var body struct {
		Sites []int64 `json:"sites"`
		All   bool    `json:"all"`
	}
	if !decode(w, r, &body) {
		return
	}
	payload, target := map[string]any{}, "all"
	if accountID == 0 && body.All {
		payload["all"], payload["nodeId"] = true, nodeID
	} else {
		var sites []*lscacheSite
		if body.All {
			var err error
			if sites, err = s.lscacheSites(accountID, nodeID); err != nil {
				writeError(w, 500, "internal_error", "The sites could not be read")
				return
			}
		} else {
			var ok bool
			if sites, ok = s.lscachePick(w, accountID, nodeID, body.Sites); !ok {
				return
			}
		}
		ids, names, seen := []int64{}, []string{}, map[string]bool{}
		for _, site := range sites {
			if !seen[site.cacheSite] {
				seen[site.cacheSite] = true
				ids, names = append(ids, site.ID), append(names, site.Domain)
			}
		}
		payload["siteIds"], target = ids, lscacheTarget(names)
	}
	if accountID != 0 {
		payload["accountId"] = accountID
		// One at a time per account, so a customer cannot fill the queue.
		var n int
		if err := s.Store.DB.QueryRow(`SELECT COUNT(*) FROM jobs WHERE type='lscache.purge' AND status IN ('queued','running') AND CAST(JSON_VALUE(payload,'$.accountId') AS UNSIGNED)=?`, accountID).Scan(&n); err != nil || n > 0 {
			writeError(w, 409, "busy", "The cache is already being emptied; try again in a moment")
			return
		}
	}
	jobID := s.queueJob("lscache.purge", payload)
	if jobID == 0 {
		writeError(w, 500, "internal_error", "The task could not be queued")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "lscache.purge", "site", target, payload)
	writeJSON(w, 202, map[string]any{"ok": true, "jobId": jobID})
}

// lscachePlugin installs and activates the LiteSpeed Cache plugin, or switches it off, on
// WordPress sites: {"apps":[ids],"enable":true}. One job per account works through its sites.
func (s *Server) lscachePlugin(w http.ResponseWriter, r *http.Request, accountID, nodeID int64) {
	var body struct {
		Apps   []int64 `json:"apps"`
		Enable bool    `json:"enable"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.Apps) == 0 || len(body.Apps) > lscacheMaxIDs {
		writeError(w, 400, "validation_failed", "Choose between 1 and 1000 WordPress sites")
		return
	}
	marks, args := strings.TrimSuffix(strings.Repeat("?,", len(body.Apps)), ","), []any{accountID, nodeID, accountID, accountID}
	wanted := map[int64]bool{}
	for _, id := range body.Apps {
		wanted[id] = true
		args = append(args, id)
	}
	rows, err := s.Store.DB.Query(`SELECT p.id,p.account_id,a.username FROM app_services p JOIN accounts a ON a.id=p.account_id JOIN nodes n ON n.id=a.node_id AND (?<>0 OR n.id=?)
		WHERE p.runtime='wordpress' AND p.status='active' AND a.status='active' AND (?=0 OR p.account_id=?) AND p.id IN (`+marks+`) ORDER BY p.account_id,p.app_root`, args...)
	if err != nil {
		writeError(w, 500, "internal_error", "The WordPress sites could not be read")
		return
	}
	defer rows.Close()
	apps, usernames, order, found := map[int64][]int64{}, map[int64]string{}, []int64{}, 0
	for rows.Next() {
		var id, account int64
		var username string
		if err := rows.Scan(&id, &account, &username); err != nil {
			writeError(w, 500, "internal_error", "The WordPress sites could not be read")
			return
		}
		if apps[account] == nil {
			order = append(order, account)
		}
		apps[account], usernames[account] = append(apps[account], id), username
		found++
	}
	if rows.Err() != nil || found != len(wanted) {
		writeError(w, 404, "not_found", "WordPress site not found: load the page again")
		return
	}
	queued, busy := 0, []string{}
	for _, account := range order {
		payload := map[string]any{"accountId": account, "appIds": apps[account], "enable": body.Enable}
		if jobID, _ := s.trySoftwareJob("wordpress.lscache", payload); jobID == 0 {
			busy = append(busy, usernames[account])
			continue
		}
		queued += len(apps[account])
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "lscache.plugin", "account", usernames[account], payload)
	}
	if queued == 0 {
		writeError(w, 409, "busy", "Another software task is queued or running; try again when it is done")
		return
	}
	writeJSON(w, 202, map[string]any{"ok": true, "queued": queued, "busy": busy})
}

// lscacheNode is the server an administrator's request is about (?node=).
func (s *Server) lscacheNode(w http.ResponseWriter, r *http.Request) (int64, bool) {
	c, ok := s.chosenServer(w, r)
	return c.id, ok
}

// serverLSCache: GET and PATCH /api/server/lscache, every site of the chosen server.
func (s *Server) serverLSCache(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	node, ok := s.lscacheNode(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		s.lscacheList(w, 0, node, true)
		return
	}
	if !s.nodeModuleOff(w, node, "lscache") {
		s.lscacheSave(w, r, 0, node)
	}
}

// serverLSCachePurge: POST /api/server/lscache/purge.
func (s *Server) serverLSCachePurge(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if node, ok := s.lscacheNode(w, r); ok && !s.nodeModuleOff(w, node, "lscache") {
		s.lscachePurge(w, r, 0, node)
	}
}

// serverLSCachePlugin: POST /api/server/lscache/plugin.
func (s *Server) serverLSCachePlugin(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if node, ok := s.lscacheNode(w, r); ok && !s.nodeModuleOff(w, node, "lscache") {
		s.lscachePlugin(w, r, 0, node)
	}
}

// accountLSCache: GET and PATCH /api/account/lscache, the caller's own sites.
func (s *Server) accountLSCache(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "lscache")
	if !ok || s.moduleOff(w, accountID, "lscache") {
		return
	}
	if r.Method != http.MethodGet {
		s.lscacheSave(w, r, accountID, 0)
		return
	}
	features, err := s.effectiveFeatures(accountID)
	if err != nil {
		writeError(w, 500, "internal_error", "The features of the account could not be read")
		return
	}
	g := grantOf(r)
	s.lscacheList(w, accountID, 0, features["wordpress_installer"] && (g == nil || g.has("apps")))
}

// accountLSCachePurge: POST /api/account/lscache/purge.
func (s *Server) accountLSCachePurge(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "lscache")
	if !ok || s.moduleOff(w, accountID, "lscache") {
		return
	}
	s.lscachePurge(w, r, accountID, 0)
}

// accountLSCachePlugin: POST /api/account/lscache/plugin. It changes WordPress, so it also needs
// that feature, and for an extra user the area "apps" (access_routes.go).
func (s *Server) accountLSCachePlugin(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "wordpress_installer")
	if !ok {
		return
	}
	if _, ok := s.requireAccountFeature(w, r, "lscache"); !ok || s.moduleOff(w, accountID, "lscache") {
		return
	}
	s.lscachePlugin(w, r, accountID, 0)
}
