// Jobs on one site or one application of an account, and its Web Disk logins.

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"strings"

	"otonopanel/v3/internal/phprt"
	"otonopanel/v3/internal/store"
)

// jobGitDeploy pulls a Git repository into the account's folder.
func (w *Worker) jobGitDeploy(j *job) {
	var repo, branch, path, username, home, endpoint string
	if err := w.Store.DB.QueryRow(`SELECT g.repo_url,g.branch,g.path,a.username,a.home_dir,n.endpoint FROM git_deployments g JOIN accounts a ON a.id=g.account_id JOIN nodes n ON n.id=a.node_id WHERE g.id=?`, j.payload.DeploymentID).Scan(&repo, &branch, &path, &username, &home, &endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	_, _ = w.Store.DB.Exec("UPDATE git_deployments SET status='deploying' WHERE id=?", j.payload.DeploymentID)
	result, err := w.Agent.Call(endpoint, "git.deploy", map[string]any{"username": username, "homeDir": home, "repoUrl": repo, "branch": branch, "path": path})
	if err != nil {
		_, _ = w.Store.DB.Exec("UPDATE git_deployments SET status='failed',last_error=? WHERE id=?", err.Error(), j.payload.DeploymentID)
		j.fail(err.Error())
		return
	}
	commit, _ := result["commit"].(string)
	_, _ = w.Store.DB.Exec("UPDATE git_deployments SET status='active',last_commit=?,last_error='',last_deployed_at=UTC_TIMESTAMP(3) WHERE id=?", commit, j.payload.DeploymentID)
	j.done()
}

// siteBatchMax is how many sites share one reload (olsBatchMax in the agent's ols_batch.go).
const siteBatchMax = 10

// jobSiteApply writes the web server and PHP configuration of one site. On OpenLiteSpeed the site.apply
// jobs right behind it in the queue run with it: every change there reloads the web server, and a PHP
// version change of many sites is one job per site.
func (w *Worker) jobSiteApply(j *job) {
	jobs := append([]*job{j}, w.claimSiteApplies(j)...)
	ended := map[*job]bool{}
	end := func(j *job, endpoint string, err error) { ended[j] = true; w.endSiteApply(j, endpoint, err) }
	defer func() {
		if r := recover(); r != nil {
			for _, other := range jobs[1:] { // processOne fails only j
				if !ended[other] {
					other.fail("internal error")
				}
			}
			panic(r)
		}
	}()
	type site struct {
		job      *job
		endpoint string
		call     map[string]any
	}
	sites, calls := []site{}, []any{}
	for _, j := range jobs {
		endpoint, call, skip, err := w.sitePayload(j.payload.SiteID)
		switch {
		case errors.Is(err, sql.ErrNoRows), err == nil && skip:
			ended[j] = true
			j.done() // site or account deleted meanwhile, or suspended: applied again on unsuspend
		case err != nil:
			ended[j] = true
			j.fail(err.Error())
		default:
			sites, calls = append(sites, site{j, endpoint, call}), append(calls, call)
		}
	}
	if len(sites) > 1 {
		result, err := w.Agent.Call(sites[0].endpoint, "site.apply.many", map[string]any{"sites": calls})
		answers, _ := result["sites"].([]any)
		switch {
		case err == nil && len(answers) == len(sites):
			for i, s := range sites {
				answer, _ := answers[i].(map[string]any)
				var failed error
				if text, _ := answer["error"].(string); text != "" {
					failed = errors.New(text)
				}
				end(s.job, s.endpoint, failed)
			}
			return
		case err == nil:
			err = errors.New("the agent did not answer for every site")
			fallthrough
		default:
			// A server whose agent is older does not know the operation: one by one there.
			if !strings.Contains(err.Error(), "is not allowed") {
				for _, s := range sites {
					end(s.job, s.endpoint, err)
				}
				return
			}
		}
	}
	for _, s := range sites {
		_, err := w.Agent.Call(s.endpoint, "site.apply", s.call)
		end(s.job, s.endpoint, err)
	}
}

// claimSiteApplies takes the site.apply jobs that may run together with j: on the same OpenLiteSpeed
// server, each site once, and with no other kind of job queued before them, so that no order changes.
func (w *Worker) claimSiteApplies(j *job) []*job {
	var node int64
	var local bool
	var stack string
	if w.Store.DB.QueryRow("SELECT n.id,n.is_local,n.web_stack FROM sites s JOIN nodes n ON n.id=s.node_id WHERE s.id=?", j.payload.SiteID).Scan(&node, &local, &stack) != nil {
		return nil
	}
	if local {
		stack, _ = w.Store.Setting("web.stack", "").(string)
	}
	if stack != "openlitespeed" {
		return nil
	}
	rows, err := w.Store.DB.Query(`SELECT q.id,q.payload,s.id FROM jobs q JOIN sites s ON s.id=JSON_VALUE(q.payload,'$.siteId')
		WHERE q.status='queued' AND q.type='site.apply' AND s.node_id=? AND s.id<>?
		AND NOT EXISTS (SELECT 1 FROM jobs o WHERE o.status='queued' AND o.id<q.id AND o.type<>'site.apply')
		AND NOT EXISTS (SELECT 1 FROM jobs r WHERE r.status='running' AND r.id<>? AND r.type NOT IN ('account.move','mail.import') AND `+JobAccountSQL("r.payload")+`=s.account_id)
		ORDER BY q.id LIMIT 50`, node, j.payload.SiteID, j.id)
	if err != nil {
		return nil // j runs alone
	}
	found, seen := []*job{}, map[int64]bool{}
	for rows.Next() {
		other := &job{worker: w, kind: "site.apply"}
		var site int64
		if rows.Scan(&other.id, &other.raw, &site) == nil && !seen[site] && len(found) < siteBatchMax-1 {
			seen[site] = true
			found = append(found, other)
		}
	}
	rows.Close()
	claimed := []*job{}
	for _, other := range found {
		res, err := w.Store.DB.Exec(`UPDATE jobs SET status='running', started_at=UTC_TIMESTAMP(3), attempts=attempts+1 WHERE id=? AND status='queued'`, other.id)
		if err != nil {
			continue
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		w.noteServer(other.id)
		_ = json.Unmarshal(other.raw, &other.payload)
		other.log = w.jobLogger(other.id)
		other.log.step("started together with job %d", j.id)
		jobActive(other.id, 0)
		claimed = append(claimed, other)
	}
	return claimed
}

// endSiteApply records what became of a site's configuration and ends its job.
func (w *Worker) endSiteApply(j *job, endpoint string, err error) {
	if err != nil {
		_, _ = w.Store.DB.Exec("UPDATE sites SET status='failed' WHERE id=? AND status NOT IN ('suspended','terminated')", j.payload.SiteID)
		j.fail(err.Error())
		return
	}
	_, _ = w.Store.DB.Exec("UPDATE sites SET status='active' WHERE id=? AND status NOT IN ('suspended','terminated')", j.payload.SiteID)
	w.selfSignedFallback(endpoint, j.payload.SiteID)
	var siteAccount int64
	var domain string
	if w.Store.DB.QueryRow("SELECT account_id,domain FROM sites WHERE id=?", j.payload.SiteID).Scan(&siteAccount, &domain) == nil {
		w.ensureMailDomains(siteAccount)
		w.queueWWWOwner(domain)
	}
	j.done()
}

// wwwIsSite reports whether www.<domain> is a site of its own. The site of domain then does not
// answer for it (agent site_www.go).
func (w *Worker) wwwIsSite(domain string) (bool, error) {
	var there bool
	err := w.Store.DB.QueryRow("SELECT EXISTS(SELECT 1 FROM sites WHERE domain=? AND status<>'terminated')", "www."+domain).Scan(&there)
	return there, err
}

// queueWWWOwner applies the site of <domain> again after www.<domain> came or went as a site of its
// own: it gives the name up, or answers for it again.
func (w *Worker) queueWWWOwner(domain string) {
	base, ok := strings.CutPrefix(domain, "www.")
	if !ok {
		return
	}
	if _, err := w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',JSON_OBJECT('siteId',id) FROM sites
		WHERE domain=? AND status NOT IN ('suspended','terminated')`, base); err != nil {
		log.Printf("site %s after a change of %s: %v", base, domain, err)
	}
}

// jobSiteDelete removes one site from the web server, then its row.
func (w *Worker) jobSiteDelete(j *job) {
	var domain, endpoint, username string
	if err := w.Store.DB.QueryRow(`SELECT s.domain,n.endpoint,a.username FROM sites s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=a.node_id WHERE s.id=?`, j.payload.SiteID).Scan(&domain, &endpoint, &username); err != nil {
		j.fail(err.Error())
		return
	}
	// On an error the row stays, so the site can be deleted again: without it the web server
	// would keep serving a site the panel does not know.
	if _, err := w.Agent.Call(endpoint, "site.remove", map[string]any{"domain": domain, "account": username}); err != nil {
		j.fail(err.Error())
		return
	}
	var accountID int64
	_ = w.Store.DB.QueryRow("SELECT account_id FROM sites WHERE id=?", j.payload.SiteID).Scan(&accountID)
	_, _ = w.Store.DB.Exec("DELETE FROM sites WHERE id=?", j.payload.SiteID)
	// The agent removed the keys of its certificate requests with the site.
	_, _ = w.Store.DB.Exec("DELETE FROM certificate_requests WHERE account_id=? AND domain=?", accountID, domain)
	w.queueWWWOwner(domain)
	// Its domain may be a mail.force_extra_parameters address of a sibling site.
	if accountID > 0 {
		w.Store.QueuePHPSiteApply(accountID)
	}
	j.done()
}

// jobAppDeploy starts a Node.js, Python or Ruby application as a service.
func (w *Worker) jobAppDeploy(j *job) {
	var name, runtime, command, root, domain, username, home, endpoint string
	var port int
	if err := w.Store.DB.QueryRow(`SELECT s.name,s.runtime,s.command,s.port,s.app_root,s.domain,a.username,a.home_dir,n.endpoint
			FROM app_services s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=a.node_id WHERE s.id=?`, j.payload.AppID).Scan(
		&name, &runtime, &command, &port, &root, &domain, &username, &home, &endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	if _, err := w.Agent.Call(endpoint, "app.deploy", map[string]any{"username": username, "homeDir": home, "name": name, "runtime": runtime, "command": command, "port": port, "appRoot": root, "domain": domain}); err != nil {
		_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error=? WHERE id=?", err.Error(), j.payload.AppID)
		j.fail(err.Error())
		return
	}
	_, _ = w.Store.DB.Exec("UPDATE app_services SET status='active',last_error='' WHERE id=?", j.payload.AppID)
	// The agent only points a site at an app whose unit is there, so the site comes after it.
	w.queueAppSites(j.payload.AppID)
	j.done()
}

// queueAppSites queues the config of the domain an app serves, aliases included.
func (w *Worker) queueAppSites(appID int64) {
	_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',JSON_OBJECT('siteId',s.id) FROM sites s JOIN app_services a ON a.account_id=s.account_id LEFT JOIN sites p ON p.id=s.parent_id
		WHERE a.id=? AND a.domain<>'' AND (s.domain=a.domain OR (s.site_type='alias' AND p.domain=a.domain)) AND s.status NOT IN ('suspended','terminated')`, appID)
}

// jobWordPressManage updates a WordPress site, or copies it to a staging site.
func (w *Worker) jobWordPressManage(j *job) {
	sourceID := j.payload.AppID
	if j.kind == "wordpress.staging" {
		sourceID = j.payload.SourceAppID
	}
	agentPayload, endpoint, folders, err := w.wordpressSource(sourceID)
	if err != nil {
		if j.kind == "wordpress.staging" {
			_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error='source site not found' WHERE id=?", j.payload.AppID)
		}
		j.fail("WordPress site not found")
		return
	}
	if j.kind == "wordpress.staging" {
		if !w.wordpressCopyTarget(agentPayload, folders, j.payload.AppID, j.payload.Mode == "clone") {
			_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error='the domain of the copy is gone' WHERE id=?", j.payload.AppID)
			j.fail("the domain of the copy is gone")
			return
		}
	} else {
		agentPayload["action"], agentPayload["core"], agentPayload["plugins"], agentPayload["themes"] = "update", j.payload.Core, j.payload.Plugins, j.payload.Themes
	}
	appID := j.payload.AppID
	w.background(j.finish, func() {
		result, err := w.Agent.Call(endpoint, "wordpress.manage", agentPayload)
		if j.kind == "wordpress.staging" {
			if err != nil {
				_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error=? WHERE id=?", err.Error(), appID)
				j.fail(err.Error())
				return
			}
			stagingDB, _ := result["dbName"].(string)
			stagingUser, _ := result["dbUser"].(string)
			stagingURL, _ := result["url"].(string)
			_, _ = w.Store.DB.Exec("UPDATE app_services SET status='active',last_error='',db_name=?,db_user=?,url=? WHERE id=?", stagingDB, stagingUser, stagingURL, appID)
		} else if err != nil {
			w.noteWordPress(appID, "update: "+err.Error())
			j.fail(err.Error())
			return
		} else {
			w.noteWordPress(appID, "")
		}
		j.done()
	})
}

// jobCatalogInstall installs an application from the catalog.
func (w *Worker) jobCatalogInstall(j *job) {
	var key, root, domain, name, username, home, endpoint string
	if err := w.Store.DB.QueryRow(`SELECT s.runtime,s.app_root,s.domain,s.name,a.username,a.home_dir,n.endpoint FROM app_services s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=a.node_id
			WHERE s.id=? AND a.status='active'`, j.payload.AppID).Scan(&key, &root, &domain, &name, &username, &home, &endpoint); err != nil {
		_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error='the account is not active' WHERE id=?", j.payload.AppID)
		j.fail(err.Error())
		return
	}
	app, found := w.Store.CatalogEntry(key)
	if !found {
		_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error='not in the catalog any more' WHERE id=?", j.payload.AppID)
		j.fail(key + " is not in the catalog")
		return
	}
	appID := j.payload.AppID
	w.background(j.finish, func() {
		result, err := w.Agent.Call(endpoint, "catalog.install", map[string]any{"username": username, "homeDir": home, "domain": domain, "path": root, "url": app.URL, "sha256": app.SHA256, "strip": app.Strip, "database": app.Database, "appName": name})
		if err != nil {
			_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error=? WHERE id=?", err.Error(), appID)
			j.fail(err.Error())
			return
		}
		dbName, _ := result["dbName"].(string)
		dbUser, _ := result["dbUser"].(string)
		_, _ = w.Store.DB.Exec("UPDATE app_services SET status='active',last_error='',db_name=?,db_user=? WHERE id=?", dbName, dbUser, appID)
		j.done()
	})
}

// jobSoftwareModule installs or removes a Perl or PEAR module for one account.
func (w *Worker) jobSoftwareModule(j *job) {
	var username, home, endpoint string
	if err := w.Store.DB.QueryRow(`SELECT a.username,a.home_dir,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status='active'`, j.payload.AccountID).Scan(&username, &home, &endpoint); err != nil {
		j.fail("active account not found")
		return
	}
	agentPayload := map[string]any{"username": username, "homeDir": home, "kind": j.payload.Kind, "action": j.payload.Action, "name": j.payload.Name}
	w.background(j.finish, func() {
		if _, err := w.Agent.Call(endpoint, "software.modules", agentPayload); err != nil {
			j.fail(err.Error())
			return
		}
		j.done()
	})
}

// jobWordPressInstall installs WordPress with its own database.
func (w *Worker) jobWordPressInstall(j *job) {
	var root, domain, username, home, endpoint string
	if err := w.Store.DB.QueryRow(`SELECT s.app_root,s.domain,a.username,a.home_dir,n.endpoint
			FROM app_services s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=a.node_id WHERE s.id=?`, j.payload.AppID).Scan(
		&root, &domain, &username, &home, &endpoint); err != nil {
		_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error='account not found' WHERE id=?", j.payload.AppID)
		_, _ = w.Store.DB.Exec("UPDATE jobs SET payload=JSON_REMOVE(payload,'$.adminPassword') WHERE id=?", j.id)
		j.fail(err.Error())
		return
	}
	agentPayload := map[string]any{"username": username, "homeDir": home, "domain": domain, "path": root, "title": j.payload.Title, "adminUser": j.payload.AdminUser, "adminPassword": j.payload.AdminPassword, "adminEmail": j.payload.AdminEmail}
	appID := j.payload.AppID
	w.background(j.finish, func() {
		result, err := w.Agent.Call(endpoint, "wordpress.install", agentPayload)
		// The admin password is only needed for the call: it does not stay in the jobs table.
		_, _ = w.Store.DB.Exec("UPDATE jobs SET payload=JSON_REMOVE(payload,'$.adminPassword') WHERE id=?", j.id)
		if err != nil {
			_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error=? WHERE id=?", err.Error(), appID)
			j.fail(err.Error())
			return
		}
		dbName, _ := result["dbName"].(string)
		dbUser, _ := result["dbUser"].(string)
		appURL, _ := result["url"].(string)
		_, _ = w.Store.DB.Exec("UPDATE app_services SET status='active',last_error='',db_name=?,db_user=?,url=? WHERE id=?", dbName, dbUser, appURL, appID)
		j.done()
	})
}

// jobWebDiskSync gives the agent the account's current Web Disk logins.
func (w *Worker) jobWebDiskSync(j *job) {
	var username, home, status, endpoint string
	var port int
	if err := w.Store.DB.QueryRow(`SELECT a.username,a.home_dir,a.status,n.endpoint,COALESCE(a.webdisk_port,0) FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, j.payload.AccountID).Scan(&username, &home, &status, &endpoint, &port); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			j.done()
			return
		} // account deleted
		j.fail(err.Error())
		return
	}
	if status == "terminated" {
		j.done()
		return
	}
	logins := []map[string]any{}
	rows, err := w.Store.DB.Query("SELECT login,password_hash,directory,read_only FROM webdisk_accounts WHERE account_id=? ORDER BY id", j.payload.AccountID)
	if err != nil {
		j.fail(err.Error())
		return
	}
	for rows.Next() {
		var login, hash, dir string
		var readOnly bool
		if rows.Scan(&login, &hash, &dir, &readOnly) == nil {
			logins = append(logins, map[string]any{"login": login, "hash": hash, "dir": dir, "readOnly": readOnly})
		}
	}
	rows.Close()
	result, err := w.Agent.Call(endpoint, "webdisk.sync", map[string]any{"username": username, "homeDir": home, "port": port, "logins": logins})
	if err != nil {
		j.fail(err.Error())
		return
	}
	// A socket that just came up: the sites get their /.webdisk/ location. (The agent
	// takes the location off by itself before it stops a socket.)
	if started, _ := result["newlyStarted"].(bool); !started {
		j.done()
		return
	}
	_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',CONCAT('{"siteId":',id,'}') FROM sites WHERE account_id=? AND status NOT IN ('suspended','terminated')`, j.payload.AccountID)
	j.done()
}

// QueueWAFSites applies the sites of the accounts whose firewall follows their server again, after
// the OWASP rules were turned on or off there; nodeID 0 is every server.
func QueueWAFSites(st *store.Store, nodeID int64) error {
	_, err := st.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',CONCAT('{"siteId":',s.id,'}') FROM sites s JOIN accounts a ON a.id=s.account_id
		WHERE a.waf_enabled IS NULL AND (?=0 OR s.node_id=?) AND s.status NOT IN ('suspended','terminated') AND a.status='active'
		AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.type='site.apply' AND j.status='queued' AND j.payload=CONCAT('{"siteId":',s.id,'}'))`, nodeID, nodeID)
	return err
}

// sitePayload builds the site.apply call for a site. skip is true while the site or its
// account is suspended or terminated: it is applied again on unsuspend, and applying
// now would restore it.
func (w *Worker) sitePayload(siteID int64) (endpoint string, call map[string]any, skip bool, err error) {
	var domain, root, phpVersion, engine, username, ipAddress string
	var cacheEnabled, cacheTTL int
	var wafEnabled sql.NullBool // NULL: on while the server has the OWASP rules on (wafAuto)
	var wafMode, siteType, redirectTo string
	var entryProcesses int
	var mimeTypes, handlers, compression, compressionTypes string
	var accountStatus, siteStatus, lscacheSite string
	var lscache int
	if err := w.Store.DB.QueryRow(`SELECT s.domain,s.document_root,s.php_version,s.engine,a.username,n.endpoint,a.ip_address,a.nginx_cache,a.nginx_cache_ttl,a.waf_enabled,a.waf_mode,s.site_type,s.redirect_to,COALESCE(a.lim_entry_processes,d.lim_entry_processes,p.entry_processes,10),
		COALESCE(s.mime_types,'[]'),COALESCE(s.handlers,'[]'),s.compression,COALESCE(s.compression_types,'[]'),a.status,s.status,`+store.LSCacheOnSQL+`,`+store.LSCacheSiteSQL+`
		FROM sites s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=s.node_id LEFT JOIN packages p ON p.id=a.package_id LEFT JOIN account_limit_defaults d ON d.id=1 WHERE s.id=?`, siteID).Scan(
		&domain, &root, &phpVersion, &engine, &username, &endpoint, &ipAddress, &cacheEnabled, &cacheTTL, &wafEnabled, &wafMode, &siteType, &redirectTo, &entryProcesses,
		&mimeTypes, &handlers, &compression, &compressionTypes, &accountStatus, &siteStatus, &lscache, &lscacheSite); err != nil {
		return "", nil, false, err
	}
	if accountStatus == "suspended" || accountStatus == "terminated" || siteStatus == "suspended" || siteStatus == "terminated" {
		return endpoint, nil, true, nil
	}
	phpSettings, phpExtOn, phpExtOff, phpDomains := w.phpSelectorPayload(siteID)
	var mimeList, handlerList, compressionList any
	_ = json.Unmarshal([]byte(mimeTypes), &mimeList)
	_ = json.Unmarshal([]byte(handlers), &handlerList)
	_ = json.Unmarshal([]byte(compressionTypes), &compressionList)
	// An app of the account on this domain, or on the site this one is an alias of (agent app_site.go).
	var appPort int
	if siteType != "redirect" {
		if err := w.Store.DB.QueryRow(`SELECT COALESCE(MAX(a.port),0) FROM sites s LEFT JOIN sites p ON p.id=s.parent_id AND s.site_type='alias'
			JOIN app_services a ON a.account_id=s.account_id AND a.domain IN (s.domain,p.domain) WHERE s.id=? AND a.runtime IN ('node','python','ruby','container')`, siteID).Scan(&appPort); err != nil {
			return "", nil, false, err
		}
	}
	noWWW, err := w.wwwIsSite(domain)
	if err != nil {
		return "", nil, false, err
	}
	return endpoint, map[string]any{"appPort": appPort, "domain": domain, "noWww": noWWW, "documentRoot": root, "phpVersion": phpVersion, "engine": engine, "account": username, "ipAddress": ipAddress, "cacheEnabled": cacheEnabled != 0, "cacheTTL": cacheTTL, "wafAuto": !wafEnabled.Valid, "wafEnabled": wafEnabled.Bool, "wafMode": wafMode, "siteType": siteType, "redirectTo": redirectTo, "entryProcesses": entryProcesses,
		"mimeTypes": mimeList, "handlers": handlerList, "compression": compression, "compressionTypes": compressionList,
		"phpSettings": phpSettings, "phpExtOn": phpExtOn, "phpExtOff": phpExtOff, "phpDomains": phpDomains,
		"lscache": lscache != 0, "lscacheSite": lscacheSite}, false, nil
}

// addLSPHPVersions lists the lsphp versions an OpenLiteSpeed switch installed, as the PHP
// page would on its next visit (api syncPHPRuntimes), so sites can pick them right away.
func (w *Worker) addLSPHPVersions(sites []map[string]any) {
	var defaultINI []byte
	if w.Store.DB.QueryRow("SELECT ini FROM php_versions WHERE version=? AND handler='fpm'", phprt.SystemVersion).Scan(&defaultINI) != nil {
		defaultINI = []byte("{}")
	}
	for _, site := range sites {
		version, _ := site["phpVersion"].(string)
		rt, err := phprt.Get(version, phprt.LSPHP)
		if version == "" || err != nil || phprt.NoLSPHP(version) {
			continue
		}
		res, err := w.Store.DB.Exec(`INSERT IGNORE INTO php_versions(version,handler,fpm_binary,fpm_service,ini_path,extensions,ini,is_default) VALUES (?,?,?,?,?,'[]',?,0)`,
			version, phprt.LSPHP, rt.Binary, rt.Service, rt.INIPath(), defaultINI)
		if err != nil {
			continue
		}
		if added, _ := res.RowsAffected(); added == 1 {
			var ini map[string]any
			_ = json.Unmarshal(defaultINI, &ini)
			raw, _ := json.Marshal(map[string]any{"version": version, "handler": phprt.LSPHP, "ini": ini})
			_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('php.configure','queued',?)`, raw)
		}
	}
}

// phpSelectorPayload returns what site.apply needs from the account PHP selector
// (api/php_site.go): the stored pool options, the extensions the site turns on and off
// against the server's setting (the agent drops those no longer installed), and the
// account's domains (for mail.force_extra_parameters).
// With the php_selectors feature off for the account, the choices stay stored but are not applied.
func (w *Worker) phpSelectorPayload(siteID int64) (settings map[string]any, on, off, domains []string) {
	on, off, domains = []string{}, []string{}, []string{}
	var accountID int64
	var rawSettings, rawExts string
	_ = w.Store.DB.QueryRow("SELECT account_id FROM sites WHERE id=?", siteID).Scan(&accountID)
	if features, err := w.Store.EffectiveFeatures(accountID); err != nil || !features["php_selectors"] {
		return nil, on, off, domains
	}
	_ = w.Store.DB.QueryRow("SELECT settings,extensions FROM site_php_settings WHERE site_id=?", siteID).Scan(&rawSettings, &rawExts)
	_ = json.Unmarshal([]byte(rawSettings), &settings)
	on, off = store.PHPExtChoices(rawExts)

	rows, err := w.Store.DB.Query("SELECT domain FROM sites WHERE account_id=? UNION SELECT domain FROM mail_domains WHERE account_id=?", accountID, accountID)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var d string
			if rows.Scan(&d) == nil {
				domains = append(domains, d)
			}
		}
	}
	return settings, on, off, domains
}
