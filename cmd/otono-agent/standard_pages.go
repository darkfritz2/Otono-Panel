package main

// The standard pages (web.pages): what a visitor of a suspended account's site sees, and of a
// name that points here but has no site. Both are static files, so a changed page never
// touches a web server config. Until somebody sets a page nothing here runs, and the server
// answers as it always did.
//
// Catch-all: /var/www/html is the document root of the catch-all host on every web stack
// (00-otono-stack.conf, OpenLiteSpeed's otonotools host), so its index.html is the page.
//
// Suspended: the account's home is closed (mode 0), so its own site config can only answer with
// the web server's plain 403. While the account is suspended its sites therefore get a config of their
// own that answers 403 with the page; the site.apply after the unsuspend writes the usual one.

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"otonopanel/v3/internal/webpages"
)

const (
	catchAllPage = "/var/www/html/index.html"
	// Under /var/www: root's, and web-labelled by the stock SELinux policy. One folder a site.
	suspendedPages = "/var/www/otono-pages/suspended"
	// Not index.html: visitors and search engines know that address, and it must answer 403 too.
	suspendedFile = "otono-suspended.html"
)

// pagePayload reads and checks one page of a payload.
func pagePayload(v any) (webpages.Page, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return webpages.Page{}, errors.New("page missing")
	}
	content, _ := m["content"].(string)
	contact, _ := m["contact"].(string)
	p := webpages.Page{Content: content, Contact: contact}
	return p, webpages.Validate(p)
}

// newSitePage is the first page of a new account, or "" when none (or a broken one) came along.
func newSitePage(v any, domain string) string {
	if v == nil {
		return ""
	}
	p, err := pagePayload(v)
	if err != nil {
		log.Printf("page of a new site: %v", err)
		return ""
	}
	return webpages.Render(webpages.NewSite, p, domain)
}

// webPages is the "web.pages" operation. catchall: a page, or null to take it away. sites: the
// sites of suspended accounts ({domain, account, page}) with pages (name to page), and mode:
//
//	all       every one gets the page and the config that shows it
//	existing  only those that have it: file and config again (after a web stack switch)
//	files     only those that have it: the file (the page changed)
func webPages(payload map[string]any) (map[string]any, error) {
	result := map[string]any{}
	if v, set := payload["catchall"]; set {
		text := ""
		if v != nil {
			p, err := pagePayload(v)
			if err != nil {
				return nil, err
			}
			text = webpages.Render(webpages.CatchAll, p, "")
		}
		if err := setCatchAllPage(text); err != nil {
			return nil, err
		}
		result["catchall"] = v != nil
	}
	if sites := anySlice(payload["sites"]); len(sites) > 0 {
		shown, err := setSuspendedPages(str(payload, "mode"), payload["pages"], sites)
		if err != nil {
			return nil, err
		}
		result["sites"] = shown
	}
	return result, nil
}

// catchAllPageSet reports whether the catch-all page is one the panel wrote.
func catchAllPageSet() bool { return webpages.IsCatchAll(mustRead(catchAllPage)) }

// setCatchAllPage writes the catch-all page, or removes it when text is empty.
func setCatchAllPage(text string) error {
	old, readErr := os.ReadFile(catchAllPage)
	if readErr == nil && !webpages.IsCatchAll(old) {
		if text == "" {
			return nil // not ours
		}
		return errors.New(catchAllPage + " exists and was not made by the panel: move it away first")
	}
	if readErr != nil && !os.IsNotExist(readErr) {
		return readErr
	}
	var err error
	if text != "" {
		err = writeFileAtomic(catchAllPage, []byte(text), 0644)
	} else if readErr == nil {
		err = os.Remove(catchAllPage)
	}
	if err != nil || currentStack() != "openlitespeed" || (readErr == nil) == (text != "") {
		return err
	}
	// Only here the first page and its removal change the server-wide host (olsToolsRoot).
	olsMu.Lock()
	defer olsMu.Unlock()
	return olsCommit("", "", func() { restoreFile(catchAllPage, old, readErr, 0644) })
}

// panelRootURL is where "/" of this server's own name goes: the sign-in page of the panel, "" on a
// server without one. The port for accounts when the server has any: customers use that name too.
func panelRootURL() string {
	host, _ := os.Hostname()
	if !fileExists(panelEnvFile) || !domainRE.MatchString(host) {
		return ""
	}
	port := strconv.Itoa(panelPortEnv())
	if env := panelEnv(); env["OTONO_PANEL_ONLY"] != "1" {
		if _, p, err := net.SplitHostPort(env["OTONO_USER_ADDR"]); err == nil && p != "" {
			port = p
		}
	}
	return panelSchemeEnv() + "://" + host + ":" + port + "/"
}

// panelRootRules sends "/" of that name there, for Apache, LiteSpeed and OpenLiteSpeed. Any other name
// without a site (a domain that points here too early) keeps the server's page.
func panelRootRules(indent, panel string) string {
	u, err := url.Parse(panel)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return indent + "RewriteCond %{HTTP_HOST} ^" + regexp.QuoteMeta(u.Hostname()) + "(:(80|443))?$ [NC]\n" + indent + "RewriteRule ^/?$ " + panel + " [R=302,L]\n"
}

// olsToolsRoot is the part of OpenLiteSpeed's server-wide host that answers "/": the panel under its own
// name, else webmail, or the catch-all page when there is one. The webmail port goes to webmail.
func olsToolsRoot(page bool, panel string) string {
	rules := panelRootRules("", panel)
	if page || rules != "" {
		rules = "RewriteCond %{SERVER_PORT} ^" + webmailPort + "$\nRewriteRule ^/?$ /webmail/ [R=302,L]\n" + rules
		rules = "rewrite  {\n  enable                  1\n  autoLoadHtaccess        0\n  rules                   <<<END_rules\n" + rules + "END_rules\n}\n"
	}
	if page {
		return "index  {\n  useServer               0\n  indexFiles              index.html\n}\n\n" + rules
	}
	return rules + "context exp:^/$ {\n  type                    redirect\n  externalRedirect        1\n  location                /webmail/\n  statusCode              302\n}\n"
}

// dropSuspendedPage removes a site's suspended page once its usual config is back, or the site is gone.
func dropSuspendedPage(domain string) {
	if domainRE.MatchString(domain) {
		_ = os.RemoveAll(filepath.Join(suspendedPages, domain))
	}
}

// setSuspendedPages does the sites part of webPages and returns how many sites it wrote.
func setSuspendedPages(mode string, pages any, sites []any) (int, error) {
	if mode != "all" && mode != "existing" && mode != "files" {
		return 0, errors.New("invalid mode")
	}
	rendered := map[string]webpages.Page{}
	byName, _ := pages.(map[string]any)
	for name, v := range byName {
		p, err := pagePayload(v)
		if err != nil {
			return 0, err
		}
		rendered[name] = p
	}
	stack := currentStack()
	configs := []suspendedSite{}
	added := []string{} // sites that showed no page before
	written := 0
	for _, v := range sites {
		item, _ := v.(map[string]any)
		domain, username := str(item, "domain"), str(item, "account")
		page, ok := rendered[str(item, "page")]
		if !ok || !domainRE.MatchString(domain) || !usernameRE.MatchString(username) {
			return written, errors.New("invalid site list")
		}
		dir := filepath.Join(suspendedPages, domain)
		// The account may be active again since the list was made: its site must not be replaced.
		if !accountSuspended(username) || (mode != "all" && !fileExists(dir)) {
			continue
		}
		if !fileExists(dir) {
			added = append(added, domain)
		}
		if err := os.MkdirAll(dir, 0755); err != nil {
			return written, err
		}
		for _, d := range []string{filepath.Dir(suspendedPages), suspendedPages, dir} { // the agent's umask is 0077
			if err := os.Chmod(d, 0755); err != nil {
				return written, err
			}
		}
		if err := writeFileAtomic(filepath.Join(dir, suspendedFile), []byte(webpages.Render(webpages.Suspended, page, domain)), 0644); err != nil {
			return written, err
		}
		written++
		configs = append(configs, suspendedSite{domain, username, dir})
	}
	if mode == "files" || len(configs) == 0 {
		return written, nil
	}
	if err := writeSuspendedConfigs(stack, configs); err != nil {
		for _, domain := range added { // not shown: a later "existing" must not pick them up
			dropSuspendedPage(domain)
		}
		return 0, err
	}
	return written, nil
}

// suspendedSite is a site of a suspended account; dir holds its page.
type suspendedSite struct{ domain, user, dir string }

// writeSuspendedConfigs writes the config of every site, tests once and reloads once; on any
// failure all files are put back.
func writeSuspendedConfigs(stack string, sites []suspendedSite) error {
	var undos []func()
	undo := func() {
		for i := len(undos) - 1; i >= 0; i-- {
			undos[i]()
		}
	}
	if stack == "openlitespeed" {
		olsMu.Lock()
		defer olsMu.Unlock()
	}
	for _, site := range sites {
		safe := strings.ReplaceAll(site.domain, ".", "_")
		path, text, mode := "/etc/httpd/conf.d/otono-"+safe+".conf", "", os.FileMode(0644)
		switch stack {
		case "nginx_apache":
			path, mode = "/etc/nginx/conf.d/otono-"+safe+".conf", 0600
			text = suspendedNginx(site, string(mustRead(path)))
		case "openlitespeed":
			path, mode = filepath.Join(olsVhosts, "otono-"+safe, "vhconf.conf"), 0640
			text = suspendedOLS(site)
			if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
				undo()
				return err
			}
		default: // apache, and lsws, which reads Apache's config
			text = withApacheTLS(suspendedApache(site), site.domain)
		}
		old, readErr := os.ReadFile(path)
		undos = append(undos, func() { restoreFile(path, old, readErr, mode) })
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			undo()
			return err
		}
		if stack == "openlitespeed" {
			if info, err := os.Stat(olsConf); err == nil {
				if uid, gid, ok := statOwner(info); ok {
					_ = os.Chown(filepath.Dir(path), uid, gid)
					_ = os.Chown(path, uid, gid)
				}
			}
		}
	}
	if stack == "openlitespeed" {
		return olsCommit("", "", undo)
	}
	test, reload := exec.Command("httpd", "-t"), reloadHTTPD
	if stack == "nginx_apache" {
		test, reload = exec.Command("nginx", "-t"), reloadNginx
	}
	if out, err := test.CombinedOutput(); err != nil {
		undo()
		return fmt.Errorf("web server config test: %s", lastLines(string(out), 2))
	}
	if err := reload(); err != nil {
		undo()
		_ = reload()
		return fmt.Errorf("web server reload: %w", err)
	}
	return nil
}

// suspendedApache is the port 80 host of a suspended site (Apache and LiteSpeed Enterprise).
// The check folder stays open for a site named like the server (apacheACMEBlock).
func suspendedApache(site suspendedSite) string {
	safe := strings.ReplaceAll(site.domain, ".", "_")
	page := "ErrorDocument 403 /" + suspendedFile + "\n"
	return "<VirtualHost *:80>\n    ServerName " + apacheNames(site.domain, suspendedWWW(site.domain)) + "\n    DocumentRoot " + site.dir + "\n" + apacheACMEBlock +
		"    <Directory " + site.dir + ">\n        Options None\n        AllowOverride None\n        Require all granted\n    </Directory>\n" +
		"    RedirectMatch 403 \"^/(?!" + strings.ReplaceAll(suspendedFile, ".", "\\.") + "$|\\.well-known/acme-challenge/)\"\n" +
		// Twice: welcome.conf sets a 403 page for "/" in a LocationMatch, which only a later
		// section overrides; LiteSpeed skips LocationMatch and takes the plain line.
		"    " + page + "    <LocationMatch \"^/\">\n        " + page + "    </LocationMatch>\n" +
		"    <IfModule headers_module>\n        Header always set X-Robots-Tag \"noindex, nofollow\"\n        Header always set Cache-Control \"no-store\"\n    </IfModule>\n" +
		"    ErrorLog /var/log/httpd/otono-" + safe + "-error.log\n    CustomLog /var/log/httpd/otono-" + safe + "-access.log otonocombined\n</VirtualHost>\n"
}

// suspendedNginx is the server of a suspended site behind NGINX; current is its present config, whose
// address family (an IPv6 site listens on [::]) stays.
func suspendedNginx(site suspendedSite, current string) string {
	wild := ""
	if m := nginxListen80RE.FindStringSubmatch(current); m != nil {
		wild = m[1]
	}
	tls := ""
	crt, key := filepath.Join("/etc/otono/ssl", site.domain+".crt"), filepath.Join("/etc/otono/ssl", site.domain+".key")
	if fileExists(crt) && fileExists(key) {
		tls = "    listen " + wild + "443 ssl;\n    ssl_certificate " + crt + ";\n    ssl_certificate_key " + key + ";\n"
	}
	return "server {\n    listen " + wild + "80;\n" + tls + "    server_name " + nginxNames(site.domain, suspendedWWW(site.domain)) + ";\n    root " + site.dir + ";\n" +
		"    error_page 403 /" + suspendedFile + ";\n" +
		"    add_header X-Robots-Tag \"noindex, nofollow\" always;\n    add_header Cache-Control \"no-store\" always;\n" +
		"    location / { return 403; }\n    location = /" + suspendedFile + " { internal; }\n" +
		"    location ^~ /.well-known/acme-challenge/ { root " + acmeRoot + "; }\n}\n"
}

// suspendedOLS is the OpenLiteSpeed vhost of a suspended site. The first line keeps the owner: it is how a
// terminate finds the account's vhosts (olsSites).
func suspendedOLS(site suspendedSite) string {
	www := ""
	if name := suspendedWWW(site.domain); name != "" {
		www = olsWWWHeader + name + "\n"
	}
	return "# otono domain=" + site.domain + " user=" + site.user + " root=" + site.dir + "\n" + www +
		"docRoot                   " + site.dir + "/\nvhDomain                  " + site.domain + "\n\n" +
		"errorpage 403 {\n  url                     /" + suspendedFile + "\n}\n\n" +
		"rewrite  {\n  enable                  1\n  autoLoadHtaccess        0\n  rules                   <<<END_rules\n" +
		"RewriteCond %{REQUEST_URI} !^/" + strings.ReplaceAll(suspendedFile, ".", "\\.") + "$\n" +
		"RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/\nRewriteRule .* - [F,L]\nEND_rules\n}\n\n" +
		olsLogBlocks(strings.ReplaceAll(site.domain, ".", "_")) +
		olsACMEProxy + olsTLSBlock(site.domain, true)
}

// olsACMEProxy hands the certificate check folder to Apache's catch-all, as olsToolsVhost does.
const olsACMEProxy = "extprocessor otono-acme {\n  type                    proxy\n  address                 127.0.0.1:8008\n  maxConns                10\n  initTimeout             60\n  retryTimeout            0\n  respBuffer              0\n}\n\n" +
	"context /.well-known/acme-challenge/ {\n  type                    proxy\n  handler                 otono-acme\n  addDefaultCharset       off\n}\n"
