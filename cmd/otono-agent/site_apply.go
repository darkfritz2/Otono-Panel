// One site's web server and PHP configuration.

package main

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"otonopanel/v3/internal/layout"
	"otonopanel/v3/internal/phprt"
)

// siteApply writes and activates one site. In order: checks, the document root, the PHP
// pool or OpenLiteSpeed vhost, the Apache and NGINX configs, then the reloads. Each
// config is tested before a reload, and a failed test puts the previous file back.
func siteApply(payload map[string]any) (map[string]any, error) { return siteApplyIn(nil, payload) }

// siteApplyIn is siteApply as part of a batch, or alone (nil).
func siteApplyIn(batch *olsBatch, payload map[string]any) (result map[string]any, err error) {
	// Steps that already took effect (a new PHP pool, an OpenLiteSpeed vhost) register an
	// undo; any later failure runs them in reverse so the site keeps its previous setup.
	var undos []func()
	defer func() {
		if err != nil {
			for i := len(undos) - 1; i >= 0; i-- {
				undos[i]()
			}
		} else {
			dropSuspendedPage(str(payload, "domain")) // the site is served again (standard_pages.go)
		}
	}()
	domain := str(payload, "domain")
	root := str(payload, "documentRoot")
	username := str(payload, "account")
	phpVersion := str(payload, "phpVersion")
	engine := strings.ToLower(str(payload, "engine"))
	if engine == "" {
		engine = "apache"
	}
	if err := checkSiteEngine(engine); err != nil {
		return nil, err
	}
	ols := engine == "openlitespeed" || engine == "litespeed"
	ipAddress := str(payload, "ipAddress")
	// The site IP is checked and used for the LiteSpeed probe, DNS and the layout; the configs
	// listen on every address (apacheBoundRE in webstack.go).
	listenHost := ""
	if ipAddress != "" {
		addr, err := netip.ParseAddr(ipAddress)
		if err != nil {
			return nil, errors.New("invalid site IP address")
		}
		listenHost = addr.String()
		if addr.Is6() {
			listenHost = "[" + listenHost + "]"
		}
	}
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	// Redirect-only sites need no account, document root or PHP.
	if redirectTo := str(payload, "redirectTo"); redirectTo != "" {
		return applyRedirectSite(batch, domain, siteWWW(payload, domain), redirectTo, listenHost)
	}
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	root, err = siteDocRoot(username, root)
	if err != nil {
		return nil, err
	}
	// Resolve the PHP runtime for this engine before anything is written.
	var runtime *phprt.Runtime
	if phpVersion != "" {
		rt, err := phpRuntimeInstalled(phpVersion, phprt.HandlerFor(engine, phpVersion))
		if err != nil {
			return nil, err
		}
		if engine == "lsws" && !lswsVersionOK(phpVersion) {
			return nil, fmt.Errorf("LiteSpeed cannot run PHP %s as the account user (up to 8.5)", phpVersion)
		}
		runtime = &rt
	}
	// LiteSpeed Enterprise serves Apache's vhost for the site: from here the site is an
	// Apache site whose PHP lines are LiteSpeed's (lswsVhostPHP); siteEngine is recorded.
	siteEngine := engine
	lsws := engine == "lsws"
	if lsws {
		engine = "apache"
	}
	if ols && !olsInstalled() {
		return nil, errors.New("OpenLiteSpeed is not installed; install it under PHP stacks first")
	}
	// On OpenLiteSpeed the .htaccess password and deny rules become vhost config
	// (olsVhostConf, ols_access.go); a folder with a rule it cannot express is denied to
	// everyone, and the stack switch refuses such a rule up front (olsStackReady).
	home, tmpDir, err := prepareSiteFolders(username, root)
	if err != nil {
		return nil, err
	}
	appPort := siteAppPort(payload, username)
	if appPort > 0 {
		if lsws {
			return nil, errors.New("LiteSpeed Enterprise cannot serve an app on a domain here; take the app off the domain first")
		}
		payload["cacheEnabled"] = false // an app's pages may belong to one visitor
	}
	// The LiteSpeed page cache (lscache.go). Sites that share a document root share the cache
	// folder, as LiteSpeed asks: lscacheSite names the one it is called after.
	cacheSite := str(payload, "lscacheSite")
	if cacheSite == "" {
		cacheSite = domain
	}
	if !domainRE.MatchString(cacheSite) {
		return nil, errors.New("invalid cache site")
	}
	cacheLines, lscacheOn := "", false
	if stack := currentStack(); lscacheStack(stack) {
		cacheDir := ""
		if lscacheOn = boolValue(payload, "lscache") && appPort == 0; lscacheOn {
			if cacheDir, err = lscachePrepare(stack, cacheSite); err != nil {
				return nil, fmt.Errorf("cache folder: %w", err)
			}
		}
		cacheLines = lscacheLines(stack, cacheDir)
	}
	safe := strings.ReplaceAll(domain, ".", "_")
	www := siteWWW(payload, domain) // site_www.go
	// poolKey names the site's PHP-FPM pool and socket: one pool per site, run as the account user.
	poolKey := username + "-" + safe
	poolSocket := ""
	keepPool := "" // the pool this site runs on after the change; others are removed
	phpBlock := ""
	// Entry processes from the package: PHP workers per site.
	children := intValue(payload, "entryProcesses", 10)
	if children < 1 || children > 200 {
		children = 10
	}
	// ModSecurity is a per-site option, with the rules an administrator switched off for this site
	// (waf_rules.go).
	rulesOff, err := wafOffRead()
	if err != nil {
		return nil, err
	}
	wafDirective := wafEngine(payload, crsRulesOn()) + wafOffLines(rulesOff, domain)
	olsWAF := ""
	if ols && currentStack() == "openlitespeed" {
		olsWAF = olsWAFSite(wafDirective)
	}
	if ols {
		// Per-site extensions: the vhost's own lsphp starts with the site's php.d
		// (olsVhostConf adds PHP_INI_SCAN_DIR when the folder exists).
		scanExisted := fileExists(olsScanDir(safe))
		phpOpts := phpSiteOpts{}
		if runtime != nil && runtime.Handler == phprt.FPM {
			// No lsphp of this version: the site's PHP-FPM pool, as on Apache and NGINX.
			pool, err := applySiteFPMPool(payload, *runtime, poolKey, siteFolders{username, domain, home, root, tmpDir}, children)
			if err != nil {
				return nil, err
			}
			undos = append(undos, pool.undo)
			poolSocket, keepPool = pool.socket, pool.path
		} else if runtime != nil {
			opts, on, off, err := phpSitePool(payload, *runtime, username, domain, home, root, tmpDir, olsScanDir(safe))
			if err != nil {
				return nil, err
			}
			phpOpts = opts
			if err := olsWriteScanDir(safe, *runtime, on, off); err != nil {
				return nil, err
			}
		} else {
			_ = os.RemoveAll(olsScanRoot(safe))
		}
		if appPort > 0 {
			if err := ensureAppGate(); err != nil {
				return nil, err
			}
		}
		undo, err := olsApplySite(olsSite{Domain: domain, User: username, Root: root, Safe: safe, WWW: www, Children: children, AppPort: appPort, Cache: cacheLines, WAF: olsWAF, FPMSocket: poolSocket, PHP: phpOpts, batch: batch}, runtime)
		if err != nil {
			if !scanExisted {
				_ = os.RemoveAll(olsScanRoot(safe))
			}
			return nil, err
		}
		undos = append(undos, undo)
	} else if lsws {
		// No PHP-FPM pool: lsphp per vhost. Per-site extensions are not loaded (one php.ini
		// per lsphp version); the options become php_admin_value lines.
		opts := phpSiteOpts{}
		if runtime != nil {
			opts, _, _, _ = phpSitePool(payload, *runtime, username, domain, home, root, tmpDir, "")
			opts = phptraceLSOpts(poolKey, opts) // a running PHP trace (phptrace.go)
			lswsOwnHandlers(username, home, root, runtime.Version)
		}
		phpBlock = lswsVhostPHP(username, runtime, opts, tmpDir)
	} else if runtime != nil {
		pool, err := applySiteFPMPool(payload, *runtime, poolKey, siteFolders{username, domain, home, root, tmpDir}, children)
		if err != nil {
			return nil, err
		}
		undos = append(undos, pool.undo)
		poolSocket, keepPool = pool.socket, pool.path
		phpBlock = fmt.Sprintf("    location ~ \\.php$ {\n        include fastcgi_params;\n        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n        fastcgi_pass unix:%s;\n    }\n", poolSocket)
	}
	configPath := "/etc/nginx/conf.d/otono-" + safe + ".conf"
	wild := "" // NGINX: "listen 80" is IPv4 only, so an IPv6 site IP listens on [::]
	if strings.HasPrefix(listenHost, "[") {
		wild = "[::]:"
	}
	listen := wild + "80"
	// Web server config for the engine.
	apachePath := "/etc/httpd/conf.d/otono-" + safe + ".conf"
	var config string
	cachePrelude, cacheDirectives := nginxCache(payload, engine, safe)
	ws, err := siteWebSettings(payload, engine, root)
	if err != nil {
		return nil, err
	}
	// Previous web configs are put back if the new ones fail, so a working site stays up.
	previousNginx, nginxErr := os.ReadFile(configPath)
	previousApache, apacheErr := os.ReadFile(apachePath)
	restoreApache := func() {
		if apacheErr == nil { // ensureApache below may unbind it (apacheBoundRE): never back to an address
			_ = os.WriteFile(apachePath, []byte(unbindApacheConf(string(previousApache))), 0644)
		} else {
			_ = os.Remove(apachePath)
		}
	}
	if engine == "apache" {
		if !webStackSwitching.Load() {
			if err := ensureApache(); err != nil {
				return nil, err
			}
		} // a switch ran it already
		phpHandler := ""
		if poolSocket != "" {
			phpHandler = "    <FilesMatch \\.php$>\n        SetHandler \"proxy:unix:" + poolSocket + "|fcgi://localhost\"\n    </FilesMatch>\n"
		}
		phpHandler += phpSourceApache("    ", poolSocket != "")
		if lsws {
			phpHandler = phpBlock + cacheLines
		}
		if appPort > 0 {
			if err := ensureAppGate(); err != nil {
				return nil, err
			}
			phpHandler = appApache(appPort)
		}
		apacheVhost, err := apacheSiteVhost(apacheNames(domain, www), root, safe, poolSocket, phpHandler, wafDirective, ws.apache, lsws)
		if err != nil {
			return nil, err
		}
		if err := writeFileSynced(apachePath, []byte(apacheVhost), 0644); err != nil {
			return nil, err
		}
		if out, err := exec.Command("httpd", "-t").CombinedOutput(); err != nil {
			restoreApache()
			return nil, fmt.Errorf("httpd test: %s", strings.TrimSpace(string(out)))
		}
		config = cachePrelude + nginxApacheSite(listen, nginxNames(domain, www), cacheDirectives)
	} else if engine == "openlitespeed" || engine == "litespeed" {
		// The site's OpenLiteSpeed vhost refuses requests without this secret (see olsProxySecret).
		proxySecret, err := olsProxySecret(domain)
		if err != nil {
			return nil, err
		}
		config = cachePrelude + fmt.Sprintf("server {\n    listen %s;\n    server_name %s;\n    location / {\n%s        proxy_pass http://127.0.0.1:8088;\n        proxy_set_header Host $host;\n        proxy_set_header X-Otono-Proxy %s;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $remote_addr;\n        proxy_set_header X-Forwarded-Proto $scheme;\n    }\n    location ~ /\\.(?!well-known) { deny all; }\n}\n", listen, nginxNames(domain, www), cacheDirectives, proxySecret)
	} else {
		phpBlock += "    location ~ \"" + phpSourceFiles(runtime != nil) + "\" { deny all; }\n" + nginxPHPNames(username, home, root)
		if appPort > 0 { // only "/" goes to the app: no PHP or MIME rule may come before it
			phpBlock, ws.nginxLocations = "", ""
		}
		config = nginxOwnSite(listen, nginxNames(domain, www), root, phpBlock)
	}
	if appPort > 0 && engine == "apache" {
		config = appNginxApache(config, appPort)
	} else if appPort > 0 {
		config = appNginx(config, appPort)
	}
	if nginxFront() { // with the Apache stack the Apache config above is the whole site
		certPath := filepath.Join("/etc/otono/ssl", domain+".crt")
		keyPath := filepath.Join("/etc/otono/ssl", domain+".key")
		if _, certErr := os.Stat(certPath); certErr == nil {
			if _, keyErr := os.Stat(keyPath); keyErr == nil {
				config = strings.Replace(config, "    listen "+listen+";", fmt.Sprintf("    listen %s;\n    listen %s443 ssl;\n    ssl_certificate %s;\n    ssl_certificate_key %s;", listen, wild, certPath, keyPath), 1)
			}
		}
		config = withWebdisk(ws.apply(config), username)
		// May hold the OpenLiteSpeed proxy secret; only the root master reads it. Narrow an
		// existing file before the secret is written into it.
		_ = os.Chmod(configPath, 0600)
		if err := writeFileSynced(configPath, []byte(config), 0600); err != nil {
			return nil, err
		}
		if out, err := exec.Command("nginx", "-t").CombinedOutput(); err != nil {
			restoreFile(configPath, previousNginx, nginxErr, 0600)
			if engine == "apache" {
				restoreApache()
			}
			return nil, fmt.Errorf("nginx test: %s", strings.TrimSpace(string(out)))
		}
		if err := reloadNginx(); err != nil {
			// The undos remove the new PHP pool, so the file that names it must go too.
			restoreFile(configPath, previousNginx, nginxErr, 0600)
			if engine == "apache" {
				restoreApache()
			}
			_ = reloadNginx()
			return nil, fmt.Errorf("nginx reload: %w", err)
		}
	}
	if engine != "apache" && apacheErr == nil {
		_ = os.Remove(apachePath)
	} // left over from a previous engine
	logMark := lswsLogSize()
	if engine == "apache" || apacheErr == nil {
		if err := reloadHTTPD(); err != nil {
			return nil, fmt.Errorf("httpd reload: %w", err)
		}
	}
	if lsws && !webStackSwitching.Load() && serviceActive(olsUnit) {
		// LiteSpeed sends PHP source when a handler is missing, and a licence error page
		// for a domain over the limit: check before keeping the vhost.
		err := lswsProbe(domain, listenHost)
		if limit := lswsLimitHit(logMark); err == nil && limit != "" {
			err = fmt.Errorf("LiteSpeed's licence does not cover another domain (%s)", limit)
		}
		if err != nil {
			restoreApache()
			_ = reloadHTTPD()
			return nil, err
		}
	}
	undos = nil // the web servers now point at the new setup; it is no longer undone
	// The site now runs on its new stack: drop pools on other PHP versions and any
	// OpenLiteSpeed vhost from a previous engine.
	removeSitePools(poolKey, keepPool)
	if ols && poolSocket != "" {
		_ = os.RemoveAll(olsScanRoot(safe)) // the extensions are the pool's now
	}
	if !ols {
		olsRemoveSites(func(site olsSite) bool { return site.Domain == domain })
	}
	// The pages stored before may come from another document root, PHP version or stack. The folder
	// stays: another site on this document root may use it, and only root could make it again.
	if _, err := lscacheEmpty(cacheSite); err != nil {
		log.Printf("LiteSpeed cache of %s: %v", cacheSite, err)
	}
	if cachePrelude != "" { // a page stored under the old rules may be one the site refuses now
		_, _ = nginxCachePurge(map[string]any{"domains": []any{domain}})
	}
	if err := layout.Default().WriteDomain(username, domain, root, phpVersion, siteEngine); err != nil {
		return nil, fmt.Errorf("write site layout: %w", err)
	}
	if account, err := user.Lookup(username); err == nil {
		closeSecretFiles(username, filepath.Clean(account.HomeDir), root)
	}
	return map[string]any{"domain": domain, "documentRoot": root, "phpVersion": phpVersion, "engine": siteEngine, "config": configPath, "active": true}, nil
}

// siteRootRE: a document root goes into config files unquoted, so only plain path characters.
var siteRootRE = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

// siteDocRoot ties a document root to the account: it must lie inside the user's home
// once symlinks in its existing part are resolved, and use only plain path characters.
func siteDocRoot(username, root string) (string, error) {
	account, err := user.Lookup(username)
	if err != nil {
		return "", errors.New("invalid account")
	}
	home := filepath.Clean(account.HomeDir)
	root = filepath.Clean(root)
	if !siteRootRE.MatchString(root) || !strings.HasPrefix(root, home+"/") {
		return "", errors.New("document root is outside the account home")
	}
	realHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		return "", fmt.Errorf("account home: %w", err)
	}
	existing := root
	for !fileExists(existing) && existing != home {
		existing = filepath.Dir(existing)
	}
	real, err := filepath.EvalSymlinks(existing)
	if err != nil || (real != realHome && !strings.HasPrefix(real, realHome+"/")) {
		return "", errors.New("document root leaves the account home through a symlink")
	}
	return root, nil
}

// safeRedirect accepts an absolute http(s) URL with nothing NGINX could read as syntax.
func safeRedirect(raw string) bool {
	if len(raw) > 2000 || strings.ContainsAny(raw, " \t\r\n;{}'\"$\\`") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// checkSiteEngine refuses an engine that this server's web stack does not run.
func checkSiteEngine(engine string) error {
	if engine != "apache" && engine != "nginx" && engine != "openlitespeed" && engine != "litespeed" && engine != "lsws" {
		return errors.New("unsupported web engine")
	}
	switch currentStack() {
	case "apache":
		if engine != "apache" {
			return errors.New("this server runs the Apache web stack: every site is served by Apache")
		}
	case "openlitespeed":
		if engine != "openlitespeed" {
			return errors.New("this server runs the OpenLiteSpeed web stack: every site is served by OpenLiteSpeed")
		}
	case "lsws":
		if engine != "lsws" {
			return errors.New("this server runs the LiteSpeed Enterprise web stack: every site is served by LiteSpeed")
		}
	}
	if engine == "lsws" && currentStack() != "lsws" {
		return errors.New("LiteSpeed Enterprise sites need the LiteSpeed Enterprise web stack")
	}
	return nil
}

// applyRedirectSite writes a site that only redirects, one variant per front server.
func applyRedirectSite(batch *olsBatch, domain, www, redirectTo, listenHost string) (map[string]any, error) {
	if !safeRedirect(redirectTo) {
		return nil, errors.New("invalid redirect target")
	}
	if u, err := url.Parse(redirectTo); err == nil && strings.EqualFold(u.Hostname(), www) {
		www = "" // it would redirect www.<domain> to itself without end
	}
	if currentStack() == "openlitespeed" {
		// A RewriteRule substitution reads %N as a back-reference (%20 would break).
		if strings.Contains(redirectTo, "%") {
			return nil, errors.New("on the OpenLiteSpeed web stack a redirect target cannot contain %")
		}
		safe := strings.ReplaceAll(domain, ".", "_")
		if _, err := olsApplySite(olsSite{Domain: domain, User: "nobody", Root: "/var/www/html", Safe: safe, WWW: www, Redirect: redirectTo, WAF: olsWAFSite("SecRuleEngine Off"), batch: batch}, nil); err != nil {
			return nil, err
		}
		apachePath := "/etc/httpd/conf.d/otono-" + safe + ".conf"
		if fileExists(apachePath) && os.Remove(apachePath) == nil {
			_ = reloadHTTPD()
		} // left over from another stack
		return map[string]any{"domain": domain, "redirectTo": redirectTo, "config": filepath.Join(olsVhosts, "otono-"+safe, "vhconf.conf"), "active": true}, nil
	}
	if !nginxFront() {
		if !webStackSwitching.Load() {
			if err := ensureApache(); err != nil {
				return nil, err
			}
		} // a switch ran it already
		apachePath := "/etc/httpd/conf.d/otono-" + strings.ReplaceAll(domain, ".", "_") + ".conf"
		previous, _ := os.ReadFile(apachePath)
		first := fmt.Sprintf("<VirtualHost *:80>\n    ServerName %s\n    RedirectMatch 301 ^ %s\n</VirtualHost>\n", apacheNames(domain, www), redirectTo)
		if err := writeApacheSite(apachePath, previous, withApacheTLS(first, domain)); err != nil {
			return nil, err
		}
		return map[string]any{"domain": domain, "redirectTo": redirectTo, "config": apachePath, "active": true}, nil
	}
	wild := "" // NGINX: "listen 80" is IPv4 only
	if strings.HasPrefix(listenHost, "[") {
		wild = "[::]:"
	}
	listen := fmt.Sprintf("listen %s80;", wild)
	// With a certificate the redirect answers on 443 too; without, https would show the
	// catch-all with the hostname's certificate.
	if crt, key := filepath.Join("/etc/otono/ssl", domain+".crt"), filepath.Join("/etc/otono/ssl", domain+".key"); fileExists(crt) && fileExists(key) {
		listen += fmt.Sprintf("\n    listen %s443 ssl;\n    ssl_certificate %s;\n    ssl_certificate_key %s;", wild, crt, key)
	}
	config := fmt.Sprintf("server {\n    %s\n    server_name %s;\n    return 301 %s;\n}\n", listen, nginxNames(domain, www), redirectTo)
	configPath := filepath.Join("/etc/nginx/conf.d", "otono-"+strings.ReplaceAll(domain, ".", "_")+".conf")
	previous, readErr := os.ReadFile(configPath)
	if err := writeFileSynced(configPath, []byte(config), 0644); err != nil {
		return nil, err
	}
	if out, err := exec.Command("nginx", "-t").CombinedOutput(); err != nil {
		restoreFile(configPath, previous, readErr, 0644)
		return nil, fmt.Errorf("nginx test: %s", strings.TrimSpace(string(out)))
	}
	if err := reloadNginx(); err != nil {
		restoreFile(configPath, previous, readErr, 0644)
		_ = reloadNginx()
		return nil, fmt.Errorf("nginx reload: %w", err)
	}
	return map[string]any{"domain": domain, "redirectTo": redirectTo, "config": configPath, "active": true}, nil
}

// prepareSiteFolders makes the document root and the account's ~/tmp, with the owner, mode
// and SELinux label PHP needs.
func prepareSiteFolders(username, root string) (home, tmpDir string, err error) {
	// The user creates the folder, and root then works only through a directory fd opened
	// without following symlinks: the user can swap path components at any time.
	account, err := user.Lookup(username)
	if err != nil {
		return "", "", errors.New("invalid account")
	}
	home = filepath.Clean(account.HomeDir)
	if out, err := userRun(username, home, 30*time.Second, "", nil, "/usr/bin/mkdir", "-p", "--", root); err != nil {
		return "", "", fmt.Errorf("document root: %s", lastLines(out, 2))
	}
	rootDir, err := openDirNoFollow(home, root)
	if err != nil {
		return "", "", fmt.Errorf("document root: %w", err)
	}
	defer rootDir.Close()
	// -P: never follow symlinks inside the tree. Owner only: the group stays, as app
	// folders of older versions are readable through the web server's group. The rw label lets PHP write
	// (uploads, plugin updates, app installers), like a usual shared host.
	for _, args := range [][]string{{"chown", "-R", "-P", username, "/dev/fd/3/."}, {"chmod", "0755", "/dev/fd/3/."}, {"chcon", "-R", "-t", "httpd_sys_rw_content_t", "/dev/fd/3/."}} {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.ExtraFiles = []*os.File{rootDir}
		if out, err := cmd.CombinedOutput(); err != nil && args[0] != "chcon" {
			return "", "", fmt.Errorf("document root %s: %s", args[0], strings.TrimSpace(string(out)))
		}
	}
	// PHP temp files and sessions go to the account's own ~/tmp, not the shared /tmp:
	// a script another account drops in /tmp must be outside every pool's open_basedir.
	tmpDir = filepath.Join(home, "tmp")
	if out, err := userRun(username, home, 30*time.Second, "", nil, "/usr/bin/mkdir", "-p", "-m", "0750", "--", tmpDir); err != nil {
		return "", "", fmt.Errorf("tmp folder: %s", lastLines(out, 2))
	}
	tmpFd, err := openDirNoFollow(home, tmpDir)
	if err != nil {
		return "", "", fmt.Errorf("tmp folder: %w", err)
	}
	labelTmp := exec.Command("chcon", "-t", "httpd_sys_rw_content_t", "/dev/fd/3/.")
	labelTmp.ExtraFiles = []*os.File{tmpFd}
	_ = labelTmp.Run()
	tmpFd.Close()
	return home, tmpDir, nil
}

// siteFolders are the owner, name and folders of the site a pool is made for.
type siteFolders struct{ user, domain, home, root, tmp string }

// sitePool is a PHP-FPM pool that applySiteFPMPool started; undo puts the old one back.
type sitePool struct {
	path, socket string
	undo         func()
}

// applySiteFPMPool writes the site's PHP-FPM pool, tests it and loads it. On an error the
// previous pool is back in place.
func applySiteFPMPool(payload map[string]any, rt phprt.Runtime, poolKey string, site siteFolders, children int) (sitePool, error) {
	// Per-site PHP options and extensions from the account PHP selector (php_site.go).
	own := siteFPM(poolKey, rt)
	opts, on, off, err := phpSitePool(payload, rt, site.user, site.domain, site.home, site.root, site.tmp, own.scanDir())
	if err != nil {
		return sitePool{}, err
	}
	// The pool runs in the account's own PHP-FPM master, or in the site's own master
	// when its extensions differ from the server's (fpm_account.go).
	master, sockKey := accountFPM{user: site.user, rt: rt}, poolKey
	if len(on)+len(off) > 0 {
		// Its own socket name, so both masters can serve the site while the vhost moves
		// from one to the other (a master unlinks the socket of a pool it drops). Upper
		// case never occurs in a pool key (domains are lower case).
		master, sockKey = own, poolKey+"-OWN"
	}
	poolSocket := rt.Socket(sockKey)
	poolPath := master.poolPath(poolKey)
	// Locked before the pool text is built: it reads the trace state, which phptrace.*
	// changes under the same lock.
	unlockFPM := fpmUserLock(site.user)
	pool := fmt.Sprintf(`[otono-%s]
user = %s
group = %s
listen = %s
listen.owner = nginx
listen.group = nginx
listen.mode = 0660
pm = ondemand
pm.max_children = %d
pm.process_idle_timeout = 10s
php_admin_value[open_basedir] = %s
php_admin_value[upload_tmp_dir] = %s
php_admin_value[sys_temp_dir] = %s
php_admin_value[session.save_path] = %s
php_value[log_errors] = On
php_value[error_log] = %s
env[TMPDIR] = %s
%s`, poolKey, site.user, site.user, poolSocket, children, phptraceBasedir(poolKey, opts.Basedir), site.tmp, site.tmp, opts.SessionPath, opts.ErrorLog, site.tmp, opts.fpmLines()+phptraceLines(poolKey, site.home))
	previous, readErr := os.ReadFile(poolPath)
	prevChoices, choicesErr := os.ReadFile(own.choicesPath())
	if master.site != "" {
		if err := os.MkdirAll(master.dir(), 0750); err != nil {
			unlockFPM()
			return sitePool{}, err
		}
		if err := writeExtChoices(master.choicesPath(), on, off); err != nil {
			if readErr != nil {
				master.drop()
			}
			unlockFPM()
			return sitePool{}, err
		}
	}
	scanChanged, err := master.setup()
	if err != nil {
		if readErr != nil {
			_ = os.Remove(poolPath)
			_ = master.apply(false) // a new site master without its pool: drop what setup wrote
		}
		unlockFPM()
		return sitePool{}, err
	}
	// restore puts the pool (and a site master's choices) back as they were; a master
	// left without a pool stops.
	restore := func() {
		if master.site != "" && choicesErr == nil {
			_ = os.WriteFile(master.choicesPath(), prevChoices, 0640)
			_, _ = master.setup()
		}
		if readErr == nil {
			_ = os.WriteFile(poolPath, previous, 0640)
			_ = master.apply(master.site != "")
			return
		}
		_ = os.Remove(poolPath)
		_ = master.apply(false)
	}
	if err := writeFileAtomic(poolPath, []byte(pool), 0640); err != nil {
		restore()
		unlockFPM()
		return sitePool{}, err
	}
	if err := master.test(); err != nil {
		restore()
		unlockFPM()
		return sitePool{}, err
	}
	// This site's pool on the same version's shared master (set up before the account
	// masters) goes first when the account master takes the same socket name.
	undoShared, handed := func() {}, false
	if sockKey == poolKey {
		if undoShared, handed, err = dropSharedPools([]string{poolKey}, rt); err != nil {
			restore()
			unlockFPM()
			return sitePool{}, err
		}
	}
	// handBack returns the site to the shared master it was on: the account master
	// must have let go of the socket before the shared one serves the name again.
	handBack := func() {
		if handed {
			waitSocketsGone([]string{poolSocket})
			undoShared()
		}
	}
	// A site master restarts for a new php.d: a reload keeps the loaded extensions.
	if err := master.apply(scanChanged); err != nil {
		restore()
		handBack()
		unlockFPM()
		return sitePool{}, err
	}
	unlockFPM()
	undo := func() {
		defer fpmUserLock(site.user)()
		restore()
		handBack()
	}
	return sitePool{path: poolPath, socket: poolSocket, undo: undo}, nil
}

// nginxCache returns the page cache lines of a site that NGINX proxies: prelude goes before
// the server block, directives into its location. Both are empty when the cache is off.
func nginxCache(payload map[string]any, engine, safe string) (prelude, directives string) {
	cacheEnabled, _ := payload["cacheEnabled"].(bool)
	cacheTTL := intValue(payload, "cacheTTL", 600)
	if cacheTTL < 30 {
		cacheTTL = 600
	}
	if cacheTTL > 86400 {
		cacheTTL = 86400
	}
	cacheZone := "otono_" + safe
	if !cacheEnabled || !nginxFront() || (engine != "apache" && engine != "openlitespeed" && engine != "litespeed") {
		return "", ""
	}
	cachePath := "/var/cache/nginx/otono/" + safe
	_ = os.MkdirAll(cachePath, 0750)
	_ = exec.Command("chown", "root:nginx", "/var/cache/nginx").Run()
	_ = os.Chmod("/var/cache/nginx", 0750)
	_ = exec.Command("chown", "-R", "nginx:nginx", "/var/cache/nginx/otono").Run()
	prelude = fmt.Sprintf("proxy_cache_path %s levels=1:2 keys_zone=%s:20m inactive=60m max_size=1g;\n", cachePath, cacheZone)
	return prelude, nginxCacheLines(cacheZone, cacheTTL)
}

// nginxCacheLines: the cache lines inside a location. $http_authorization: a page behind a folder
// password is never stored, or the next visitor would get it without the password.
func nginxCacheLines(cacheZone string, cacheTTL int) string {
	return fmt.Sprintf("        proxy_cache %s;\n        proxy_cache_key \"$scheme$request_method$host$request_uri\";\n        proxy_cache_valid 200 301 302 %ds;\n        proxy_cache_bypass $http_cache_control $http_authorization;\n        proxy_no_cache $http_authorization;\n        add_header X-Otono-Cache $upstream_cache_status;\n", cacheZone, cacheTTL)
}

// nginxApacheSite is the NGINX server in front of a site on Apache (127.0.0.1:8008, plain HTTP).
//
// Apache writes "http://" in the redirects it makes itself (a folder without its last slash,
// RewriteRule [R]), so a visitor on HTTPS would be sent to HTTP. proxy_redirect puts the visitor's
// scheme back for the site's own name. A redirect to the address just asked for is left alone: an
// application that turns HTTPS into HTTP would loop. The map finds it, as proxy_redirect only
// compares the start; every site file defines the same map, which NGINX allows.
func nginxApacheSite(listen, names, cacheLines string) string {
	return fmt.Sprintf(`map "$request_uri $upstream_http_location" $otono_redirect_from {
    default "http://";
    "~^(\S+) http://[^/]+\1$" "-";
}
server {
    listen %s;
    server_name %s;
    location / {
%s        proxy_pass http://127.0.0.1:8008;
        proxy_redirect $otono_redirect_from$host/ $scheme://$host/;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    location ~ /\.(?!well-known) { deny all; }
}
`, listen, names, cacheLines)
}

// nginxOwnSite is the server of a site NGINX serves itself. NGINX reads no .htaccess, so an address
// that is no file goes to the index.php of the domain or, inside the folder of a WordPress site
// (wp-load.php), to that site's index.php: the nearest one. try_files cannot do the second part: it
// would send the source of an index.php it finds.
// shortcut: WordPress up to 3 folders below the document root; add a level in the loops for more.
func nginxOwnSite(listen, names, root, phpBlock string) string {
	front := "    location @front {\n"
	folder := ""
	for depth := 1; depth <= 3; depth++ {
		folder += "/[^/]+"
		// "/-/-/-/-" is what a shallower address tests: never the document root, which comes last.
		// A named capture: "set" would escape $1, and "my folder" would not be found.
		front += fmt.Sprintf("        set $otono_wp%[1]d /-/-/-/-;\n        if ($uri ~ ^(?<otono_dir%[1]d>%[2]s)/) { set $otono_wp%[1]d $otono_dir%[1]d; }\n", depth, folder)
	}
	for depth := 3; depth >= 1; depth-- {
		front += fmt.Sprintf("        if (-f $document_root$otono_wp%d/wp-load.php) { rewrite ^ $otono_wp%d/index.php last; }\n", depth, depth)
	}
	front += "        rewrite ^ /index.php last;\n    }\n"
	return fmt.Sprintf(`server {
    listen %s;
    server_name %s;
    root %s;
    disable_symlinks if_not_owner from=%s;
    index index.php index.html index.htm;
    location / { try_files $uri $uri/ @front; }
%s%s    location ~ /\.(?!well-known) { deny all; }
    location ~ (^|/)error_log$ { deny all; }
}
`, listen, names, root, symlinkBase(root), front, phpBlock)
}

// phpSourceFiles matches the PHP files no handler runs. A web server would send them as text, with the
// passwords in them, so every site refuses them: .phtml, .php8 and .PHP, and .php as well on a site
// without a PHP version. A script that includes such a file still can.
func phpSourceFiles(phpRuns bool) string {
	if phpRuns {
		return `\.(?!php$)(?i:php[0-9]?|phtml|pht|phar)$`
	}
	return `\.(?i:php[0-9]?|phtml|pht|phar)$`
}

// apachePHPNames refuses what an .htaccess gives to PHP by cPanel's handler names, such as "AddHandler
// application/x-httpd-ea-php82 .html". Apache has no such handler here and would send the file with its
// source. A .php file has the site's own handler (PHP-FPM) and is not touched.
// shortcut: the names of cPanel, CloudLinux and Plesk up to PHP 8.9; add a name when another turns up.
func apachePHPNames() string {
	versions := []string{"", "5", "7", "8"}
	for _, major := range []string{"5", "7", "8"} {
		for minor := range 10 {
			versions = append(versions, major+strconv.Itoa(minor))
		}
	}
	b := strings.Builder{}
	b.WriteString("<IfModule actions_module>\n")
	for _, vendor := range []string{"", "ea-", "alt-"} {
		for _, version := range versions {
			for _, end := range []string{"", "___lsphp"} {
				fmt.Fprintf(&b, "    Action application/x-httpd-%sphp%s%s /otono-php-source virtual\n", vendor, version, end)
			}
		}
	}
	b.WriteString("</IfModule>\n<Location /otono-php-source>\n    Require all denied\n</Location>\n")
	return b.String()
}

// phpSourceApache is that refusal for Apache and LiteSpeed Enterprise.
func phpSourceApache(indent string, phpRuns bool) string {
	return indent + "<FilesMatch \"" + phpSourceFiles(phpRuns) + "\">\n" + indent + "    Require all denied\n" + indent + "</FilesMatch>\n"
}

// apacheSiteVhost renders the Apache vhost of a site; LiteSpeed Enterprise reads it too.
// names is apacheNames; extra holds the lines of the site's web settings (siteWebSettings).
func apacheSiteVhost(names, root, safe, poolSocket, phpHandler, wafDirective, extra string, lsws bool) (string, error) {
	// .htaccess keeps rewrites, auth, headers and types, but Options= leaves out ExecCGI
	// and Includes: CGI and SSI exec would run as apache, which reads every app folder.
	// FileInfo is replaced by AllowOverrideList without ProxyFCGISetEnvIf (an .htaccess
	// <If> would merge after any vhost section): only the vhost sets FastCGI params, and
	// its unset drops PHP_ADMIN_VALUE / PHP_VALUE however SetEnv or RewriteRule [E=] set
	// them. Those would lift open_basedir in any pool a RewriteRule [H=] points at.
	// FastCGI is tied to this site's own pool: a request whose handler is another socket
	// (SetHandler, [H=]) or a RewriteRule [P] (handler proxy-server, script path taken from
	// the rule, symlinks unchecked) gets a script name no pool can open.
	// RewriteEngine On in <Directory> is inherited by every .htaccess below it, as on
	// cPanel and OpenLiteSpeed (rewrite enable 1): imported .htaccess rules without their
	// own RewriteEngine line still run. An .htaccess can still say RewriteEngine Off.
	ownHandler := "none"
	if poolSocket != "" {
		ownHandler = "proxy:unix:" + poolSocket + "|fcgi://localhost"
	}
	options, follow := htaccessOptions(), ""
	if !lsws { // LiteSpeed has no such module
		follow = followSymLinks(options)
	}
	allow := fmt.Sprintf("        AllowOverride AuthConfig Indexes Limit Options=%s\n        AllowOverrideList %s\n%s", options, htaccessDirectives, follow)
	// Apache reads the .htaccess of public_html for a site in a folder below it too. Without this
	// section the distribution's userdir.conf judges that file: it refuses Options, which gives a
	// 500 on every page, and allows ProxyFCGISetEnvIf.
	parent := ""
	if home, rel, ok := homeSplit(root); ok && strings.HasPrefix(rel, "public_html/") {
		parent = "    <Directory " + home + "/public_html>\n" + allow + "    </Directory>\n"
	}
	vhost := fmt.Sprintf(`<VirtualHost 127.0.0.1:8008>
    ServerName %s
    DocumentRoot %s
    DirectoryIndex index.php index.html index.htm
%s    <Directory %s>
        Options -Indexes +SymLinksIfOwnerMatch
%s        RewriteEngine On
        Require all granted
    </Directory>
    ProxyFCGISetEnvIf "true" !PHP_ADMIN_VALUE
    ProxyFCGISetEnvIf "true" !PHP_VALUE
    ProxyFCGISetEnvIf "true" !OTONO_APP_PORT
    ProxyFCGISetEnvIf "!(reqenv('SCRIPT_FILENAME') -strmatch 'proxy:fcgi://localhost%%{DOCUMENT_ROOT}/*' || reqenv('SCRIPT_FILENAME') -strmatch '%%{DOCUMENT_ROOT}/*') || reqenv('SCRIPT_FILENAME') =~ m#/[.][.]?(/|$)#" SCRIPT_FILENAME "/otono-refused"
    ProxyFCGISetEnvIf "%%{HANDLER} != '%s'" SCRIPT_FILENAME "/otono-refused"
    <FilesMatch "\.(cgi|pl)$">
        Require all denied
    </FilesMatch>
    <Files "error_log">
        Require all denied
    </Files>
%s    <IfModule security2_module>
        %s
    </IfModule>
%s    ErrorLog /var/log/httpd/otono-%s-error.log
    CustomLog /var/log/httpd/otono-%s-access.log combined
</VirtualHost>
`, names, root, parent, root, allow, ownHandler, phpHandler, wafDirective, extra, safe, safe)
	if lsws {
		// LiteSpeed ignores AllowOverrideList and the Options= list of AllowOverride (an
		// .htaccess could turn on CGI and SSI exec), and FastCGI params do not apply to
		// lsphp, whose limits are php_admin_value. FileInfo without Options instead.
		vhost = lswsVhostDirectory(vhost)
		if err := lswsVhostSafe(vhost); err != nil {
			return "", err
		}
	}
	// otonocombined (00-otono-stack.conf) logs the client address, also behind NGINX.
	vhost = strings.Replace(vhost, "-access.log combined\n", "-access.log otonocombined\n", 1)
	if !nginxFront() {
		domain, _, _ := strings.Cut(names, "\n")
		vhost = apacheDirect(vhost, domain)
	}
	return vhost, nil
}

// wafEngine is the ModSecurity switch of a site. wafAuto: the account made no choice, so the firewall
// blocks while the OWASP rules are on.
func wafEngine(payload map[string]any, rulesOn bool) string {
	auto, _ := payload["wafAuto"].(bool)
	on, _ := payload["wafEnabled"].(bool)
	switch {
	case auto && rulesOn, !auto && on && str(payload, "wafMode") != "detection":
		return "SecRuleEngine On"
	case !auto && on:
		return "SecRuleEngine DetectionOnly"
	}
	return "SecRuleEngine Off"
}
