package main

// Server-wide web stack. One stack serves every site on the server:
//
//   apache        Apache on 80/443 itself (the default for new servers)
//   nginx_apache  NGINX on 80/443 in front of Apache on 127.0.0.1:8008; a site may
//                 also be served by NGINX directly
//   openlitespeed OpenLiteSpeed on 80/443 with lsphp; Apache stays on 127.0.0.1:8008
//                 for phpMyAdmin and webmail only (OpenLiteSpeed proxies them)
//   lsws          LiteSpeed Enterprise on 80/443, reading Apache's configuration; Apache
//                 is stopped and kept for "httpd -t"; PHP runs as lsphp (lsws.go)
//
// The stack is kept in /etc/otono/web-stack. A server without the file is detected
// from its configuration (not from running processes): an Apache that listens on
// 127.0.0.1:8008 sits behind NGINX.
//
// A switch renders every site for the new stack, tests the configs, stops the old
// front server, starts the new one and compares each site's answer with its answer
// before the switch. Any failure restores the configs from a snapshot taken first
// and starts the old stack again. Only after a good switch are the engines the new
// stack does not use parked: stopped and masked, but still installed for the way back.

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"otonopanel/v3/internal/phprt"
)

const (
	webStackPath    = "/etc/otono/web-stack"
	apacheStackConf = "/etc/httpd/conf.d/00-otono-stack.conf"
	// Not otono-*.conf: that glob means site configs (currentStack, siteHasName, unbindSites).
	nginxStackConf    = "/etc/nginx/conf.d/00-otono-stack.conf"
	apacheSSLConf     = "/etc/httpd/conf.d/ssl.conf"
	webStackSnapshots = "/var/lib/otono/webstack"
	webStackMarker    = "/var/lib/otono/webstack/in-progress" // old stack and snapshot path, one per line
	webmailPort       = "2090"
)

// webStacks are the valid stack names.
var webStacks = map[string]bool{"apache": true, "nginx_apache": true, "openlitespeed": true, "lsws": true}

// webStackMu: site, certificate and IP changes take it for reading (dispatch); a stack
// switch takes it for writing, so no site config is written while the stack changes.
var webStackMu sync.RWMutex

// webStackSwitching makes the render steps write and test only: no reload or restart
// while the old front server still runs.
var webStackSwitching atomic.Bool

// webStackOps change web server configs.
var webStackOps = map[string]bool{"account.provision": true, "site.apply": true, "site.apply.many": true, "site.remove": true, "ssl.install": true, "ssl.issue": true, "ssl.hostname": true, "ssl.selfsigned": true, "account.ip": true,
	"account.terminate": true, "account.terminate.keephome": true, "account.suspend": true, "account.unsuspend": true, "webdisk.sync": true, "web.pages": true, "backup.restore": true, "mail.domain": true, "mail.mailbox": true, "nginx.settings": true, "waf.rule": true, "mail.autoconfig": true}

// stackTask is the state of the running or last switch, shown by the status action.
var stackTask struct {
	sync.Mutex
	busy             bool
	target, lastErr  string
	started, lastEnd time.Time
	notes            []string
	log              []string // progress, one timestamped line per step, shown live in the panel
}

// stackStep adds a line to the running switch's progress log.
func stackStep(format string, args ...any) {
	stackTask.Lock()
	defer stackTask.Unlock()
	if len(stackTask.log) < 499 || strings.HasPrefix(format, "done") || strings.HasPrefix(format, "failed") {
		stackTask.log = append(stackTask.log, time.Now().Format("15:04:05")+" "+fmt.Sprintf(format, args...))
	}
}

// currentStack returns the server's web stack: from the stack file, else detected from the configs.
func currentStack() string {
	if raw, err := os.ReadFile(webStackPath); err == nil {
		if s := strings.TrimSpace(string(raw)); webStacks[s] {
			return s
		}
	}
	if raw, err := os.ReadFile("/etc/httpd/conf/httpd.conf"); err == nil && strings.Contains(string(raw), "\nListen 127.0.0.1:8008") {
		return "nginx_apache"
	}
	if raw, err := os.ReadFile(apacheStackConf); err == nil && strings.Contains(string(raw), "\nListen 127.0.0.1:8008") {
		return "nginx_apache"
	}
	if matches, _ := filepath.Glob("/etc/nginx/conf.d/otono-*.conf"); len(matches) > 0 && fileExists("/usr/sbin/nginx") {
		return "nginx_apache"
	}
	return "apache"
}

// nginxFront: NGINX answers on 80/443.
func nginxFront() bool { return currentStack() == "nginx_apache" }

// writeStackFile records the stack name in /etc/otono/web-stack.
func writeStackFile(stack string) error {
	if err := os.MkdirAll(filepath.Dir(webStackPath), 0750); err != nil {
		return err
	}
	return writeFileAtomic(webStackPath, []byte(stack+"\n"), 0644)
}

// reloadHTTPD reloads Apache unless a stack switch is rendering.
func reloadHTTPD() error {
	if webStackSwitching.Load() {
		return nil
	}
	return exec.Command("systemctl", "reload", httpdUnit()).Run()
}

// sslModuleLoaded reports whether mod_ssl is installed and its LoadModule file is in place.
func sslModuleLoaded() bool {
	return fileExists("/usr/lib64/httpd/modules/mod_ssl.so") && fileExists("/etc/httpd/conf.modules.d/00-ssl.conf")
}

// renderApacheBase writes the Listen lines and server-wide vhosts for the stack.
// httpd.conf keeps no Listen line of its own; the stock ssl.conf is emptied (a mod_ssl
// update leaves a changed file alone) so it cannot add a Listen 443 next to NGINX.
func renderApacheBase(stack string) error {
	const httpdConf = "/etc/httpd/conf/httpd.conf"
	raw, err := os.ReadFile(httpdConf)
	if err != nil {
		return err
	}
	config := regexp.MustCompile(`(?m)^Listen `).ReplaceAllString(string(raw), "#otono-stack# Listen ")
	config = strings.Replace(config, "ServerName www.example.com:80", "ServerName localhost:8080", 1)
	if config != string(raw) {
		if err := writeFileSynced(httpdConf, []byte(config), 0644); err != nil {
			return err
		}
	}
	const emptied = "# Otono Panel: emptied. Listen 443 and the TLS virtual hosts come from\n# 00-otono-stack.conf and the site configs. Keep this file: removing it\n# brings the stock one back with the next mod_ssl update.\n"
	// Also written when the file is missing (older servers renamed it away): the next
	// mod_ssl update would otherwise bring the stock one back.
	if old, err := os.ReadFile(apacheSSLConf); (err == nil && string(old) != emptied) || (os.IsNotExist(err) && fileExists("/usr/lib64/httpd/modules/mod_ssl.so")) {
		if err := writeFileSynced(apacheSSLConf, []byte(emptied), 0644); err != nil {
			return err
		}
	}
	stackConfMu.Lock()
	defer stackConfMu.Unlock()
	// Whole or not at all: a config test running beside this must never read the file empty.
	_, err = writeFileIfChanged(apacheStackConf, []byte(apacheStackConfig(stack)), 0644)
	return err
}

// stackConfMu serializes writes of 00-otono-stack.conf.
var stackConfMu sync.Mutex

var webmailPortLabel struct {
	sync.Once
	ok bool
}

// webmailPortLabelled: Apache (httpd_t) may bind the webmail port only with the
// http_port_t label. The agent does not add port labels; without the label the webmail
// host is left out and the agent logs why. (It does set httpd_can_network_connect and
// install the MailScanner module; see AGENTS.md.)
func webmailPortLabelled() bool {
	webmailPortLabel.Do(func() {
		out, err := exec.Command("semanage", "port", "-l").Output()
		if err != nil {
			webmailPortLabel.ok = true
			return
		} // no SELinux tools: nothing restricts the bind
		for _, line := range strings.Split(string(out), "\n") {
			f := strings.Fields(line)
			if len(f) >= 3 && f[0] == "http_port_t" && f[1] == "tcp" {
				for _, p := range strings.Split(strings.Join(f[2:], ""), ",") {
					if p == webmailPort {
						webmailPortLabel.ok = true
					}
				}
			}
		}
		if !webmailPortLabel.ok {
			log.Printf("web stack: port %s has no http_port_t label; webmail on :%s is left out (semanage port -a -t http_port_t -p tcp %s)", webmailPort, webmailPort, webmailPort)
		}
	})
	return webmailPortLabel.ok
}

// apacheStackConfig renders 00-otono-stack.conf: Apache's Listen lines and server-wide hosts for a stack.
func apacheStackConfig(stack string) string {
	b := "# Otono Panel web stack: " + stack + " (generated; edits are overwritten)\n" +
		"LogFormat \"%a %l %u %t \\\"%r\\\" %>s %b \\\"%{Referer}i\\\" \\\"%{User-Agent}i\\\"\" otonocombined\n"
	if stack == "apache" || stack == "nginx_apache" { // here Apache serves the sites
		b += apachePHPNames()
	}
	host, _ := os.Hostname()
	if !domainRE.MatchString(host) {
		host = "localhost"
	}
	if stack == "openlitespeed" || stack == "nginx_apache" {
		// The backend catch-all: phpMyAdmin and webmail for OpenLiteSpeed's otonotools host
		// (olsToolsVhost) and for NGINX's default servers (nginxStackConfig); first on
		// 127.0.0.1:8008, so it gets every name no site has. No header unset here: remoteip
		// takes the client address from the front server.
		// The hostname's certificate check comes through the front server too (NGINX's
		// default server, OpenLiteSpeed's otonotools context): certbot's webroot is acmeRoot.
		body := "    DocumentRoot /var/www/html\n" + apacheDotfileOnly + apacheToolsBlock + apacheMailPanel() + apacheACMEBlock
		name := host
		if stack == "nginx_apache" {
			name = nginxCatchAllName
		}
		b += proxyHTTPSEnv
		return b + "Listen 127.0.0.1:8008\n<VirtualHost 127.0.0.1:8008>\n    ServerName " + name + "\n" + body + "</VirtualHost>\n"
	}
	if stack != "apache" && stack != "lsws" {
		return b + "Listen 127.0.0.1:8008\n"
	}
	webmail := webmailPortLabelled()
	// Webmail takes mailbox passwords: TLS with the hostname's certificate whenever mod_ssl
	// is loaded; plain HTTP only without mod_ssl (a server before its first certificate
	// step). With mod_ssl but no usable certificate the host is left out (fail closed).
	webmailCrt, webmailKey := "", ""
	if webmail && sslModuleLoaded() {
		if crt, key, err := catchAllCert("/etc/otono/ssl", host); err == nil {
			webmailCrt, webmailKey = crt, key
		} else {
			log.Printf("web stack: webmail on :%s left out, no certificate: %v", webmailPort, err)
			webmail = false
		}
	}
	b += "Listen 80\n<IfModule http2_module>\n    Protocols h2 http/1.1\n</IfModule>\n"
	if webmail && webmailCrt != "" {
		b += "Listen " + webmailPort + " https\n"
	} else if webmail {
		b += "Listen " + webmailPort + "\n"
	}
	if sslModuleLoaded() {
		b += "Listen 443 https\n<IfModule ssl_module>\n    SSLSessionCache shmcb:/run/httpd/sslcache(512000)\n    SSLSessionCacheTimeout 300\n</IfModule>\n"
	}
	tools := apacheDotfileDeny + apacheToolsBlock
	if stack == "lsws" {
		tools += lswsToolsPHP() // LiteSpeed does not use the tools' PHP-FPM pool either
		// Apache turns the listing off in welcome.conf (a LocationMatch), which LiteSpeed skips.
		tools += "    <Directory /var/www/html>\n        Options -Indexes\n    </Directory>\n"
	}
	// The catch-all host also answers Let's Encrypt's check for the server hostname
	// (sslHostname), which has no site of its own.
	catchAll := "    DocumentRoot /var/www/html\n" + tools + apacheMailPanel() + apacheACMEBlock
	if rules := panelRootRules("    ", panelRootURL()); rules != "" {
		catchAll += "    RewriteEngine On\n" + rules
	}
	b += "# The first *:80 host answers names no site has (like NGINX's default_server).\n" +
		"<VirtualHost *:80>\n    ServerName " + host + "\n" + catchAll + "</VirtualHost>\n"
	if sslModuleLoaded() {
		if crt, key, err := catchAllCert("/etc/otono/ssl", host); err != nil {
			log.Printf("web stack: catch-all TLS host left out: %v", err)
		} else {
			b += apacheCatchAllTLS(host, catchAll, crt, key)
		}
	}
	if webmail {
		b += apacheWebmailHost(host, tools, webmailCrt, webmailKey)
	}
	return b
}

// apacheWebmailHost renders the webmail host on the webmail port. With a certificate it is
// TLS, and a plain-HTTP request (an old http:// bookmark), which mod_ssl answers with 400,
// is sent to the https:// address instead; only with a real hostname, since a redirect to
// "localhost" would leave the visitor's machine.
func apacheWebmailHost(host, tools, crt, key string) string {
	b := "<VirtualHost *:" + webmailPort + ">\n    ServerName " + host + "\n    DocumentRoot /var/www/html\n    RedirectMatch 302 ^/$ /webmail/\n" + tools
	if crt != "" {
		if host != "localhost" {
			b += "    ErrorDocument 400 https://" + host + ":" + webmailPort + "/webmail/\n"
		}
		b += "    SSLEngine on\n    SSLCertificateFile " + crt + "\n    SSLCertificateKeyFile " + key + "\n"
	}
	return b + "</VirtualHost>\n"
}

// apacheCatchAllTLS renders the TLS twin of the catch-all *:80 host (same body): a name no
// site has, the panel hostname and a client without SNI get the server's certificate, not
// the first site's. 00-otono-stack.conf loads before the site configs, so it is first in
// the *:443 set, and sites never bind an address of their own (see apacheBoundRE).
// shortcut: a dedicated-IP site does not get clients without SNI, fine while none needs them.
func apacheCatchAllTLS(host, body, crt, key string) string {
	return "# The first TLS host: names no site has get the hostname certificate.\n" +
		"<VirtualHost *:443>\n    ServerName " + host + "\n" + body +
		"    SSLEngine on\n    SSLCertificateFile " + crt + "\n    SSLCertificateKeyFile " + key + "\n</VirtualHost>\n"
}

// Site addresses: site configs listen on every address (Apache <VirtualHost *:80>, NGINX
// "listen 80"), also for an account with its own IP, which DNS and the layout record. A host
// bound to an address puts that address in a set of its own, and Apache and NGINX then no
// longer look at the * hosts for it: every shared site, the catch-all hosts and the
// hostname's certificate check would get the bound site there.
var (
	apacheBoundRE = regexp.MustCompile(`(?m)^<VirtualHost [^\s>*]+:(80|443)>`)
	nginxBoundRE  = regexp.MustCompile(`(?m)^(\s*listen\s+)[^\s;*]+:(80|443)((?: [a-z0-9_]+)*;)`)
)

// unbindApacheConf and unbindNginxConf put a site config an older build bound to an address
// back on every address (see apacheBoundRE); other ports (8008, 2090) are left alone.
func unbindApacheConf(s string) string {
	return apacheBoundRE.ReplaceAllString(s, "<VirtualHost *:$1>")
}

// An IPv6 address becomes [::]: a plain "listen 80" is IPv4 only in NGINX.
func unbindNginxConf(s string) string {
	return nginxBoundRE.ReplaceAllStringFunc(s, func(line string) string {
		m := nginxBoundRE.FindStringSubmatch(line)
		if strings.Contains(line, "[") {
			return m[1] + "[::]:" + m[2] + m[3]
		}
		return m[1] + m[2] + m[3]
	})
}

var (
	nginxListen80RE  = regexp.MustCompile(`(?m)^[ \t]*listen[ \t]+((?:\[::\]:)?)80;`)
	nginxListen443RE = regexp.MustCompile(`(?m)^[ \t]*listen[ \t]+(?:\[::\]:)?443 ssl`)
)

// nginxAddTLSListen adds a 443 listen after a site's first port 80 one, on the same family:
// an IPv6 site listens on [::]:80, and a 443 line without [::] would leave it IPv4 only.
func nginxAddTLSListen(config string) string {
	m := nginxListen80RE.FindStringSubmatchIndex(config)
	if m == nil || nginxListen443RE.MatchString(config) {
		return config
	}
	return config[:m[1]] + "\n    listen " + config[m[2]:m[3]] + "443 ssl;" + config[m[1]:]
}

// unbindSites rewrites the configs matching glob (except skip) with unbind and runs the test
// command; if it fails, every file is put back. It reports whether a file changed.
func unbindSites(glob, skip string, unbind func(string) string, test ...string) (bool, error) {
	paths, _ := filepath.Glob(glob)
	old, wrote := map[string][]byte{}, map[string]string{}
	restore := func() {
		for p, raw := range old {
			// Not over a file another site operation has written since (they run side by side).
			if string(mustRead(p)) == wrote[p] {
				_ = os.WriteFile(p, raw, 0644) // an existing file keeps its mode and label
			}
		}
	}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if p == skip || err != nil {
			continue
		}
		if s := unbind(string(raw)); s != string(raw) {
			old[p], wrote[p] = raw, s
			if err := os.WriteFile(p, []byte(s), 0644); err != nil {
				restore()
				return false, err
			}
		}
	}
	if len(old) == 0 {
		return false, nil
	}
	if out, err := exec.Command(test[0], test[1:]...).CombinedOutput(); err != nil {
		restore()
		names := make([]string, 0, len(old))
		for p := range old {
			names = append(names, filepath.Base(p))
		}
		return false, fmt.Errorf("listen on every address (%s): %s fails, files put back: %s", strings.Join(names, " "), test[0], lastLines(string(out), 2))
	}
	return true, nil
}

// unbindNginxSites puts NGINX site configs on every address, then the autoconfig server
// (it copies the sites' listen addresses) and reloads.
func unbindNginxSites() error {
	changed, err := unbindSites("/etc/nginx/conf.d/otono-*.conf", autoconfigConf, unbindNginxConf, "nginx", "-t")
	if err != nil {
		return err
	}
	if fileExists(autoconfigConf) {
		if err := ensureAutoconfig(panelPortEnv()); err != nil {
			return err
		}
	}
	if changed {
		return reloadNginx()
	}
	return nil
}

// catchAllCert returns the hostname certificate in dir when its pair loads (a broken pair
// would fail httpd -t, and with it every site change), else a self-signed fallback, made once.
// "_" is never in a domain, so neither name clashes with a site's files.
func catchAllCert(dir, host string) (crt, key string, err error) {
	for _, name := range []string{hostCertFile, "_fallback"} {
		crt, key = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
		if _, err := tls.LoadX509KeyPair(crt, key); err == nil {
			return crt, key, nil
		}
	}
	// 10 years: nothing renews it, and it is replaced by the hostname certificate anyway.
	certPEM, keyPEM, err := selfSignedPEM([]string{host}, 10)
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", err
	}
	if err := writeFileAtomic(key, keyPEM, 0600); err != nil {
		return "", "", err
	}
	if err := writeFileAtomic(crt, certPEM, 0644); err != nil {
		return "", "", err
	}
	_ = exec.Command("chcon", "-t", "cert_t", crt, key).Run()
	return crt, key, nil
}

// apacheHostCertChanged puts a new or renewed hostname certificate into the catch-all TLS
// host: the first one changes the config, a renewal only the files (a reload reads them).
func apacheHostCertChanged() error {
	if currentStack() == "openlitespeed" { // the otonoSecure listener's default certificate (olsRenderFor)
		olsMu.Lock()
		defer olsMu.Unlock()
		return olsCommit("", "", func() {}) // reloads even when the text is the same (a renewal)
	}
	if nginxFront() {
		changed, err := ensureNginxStack()
		if err == nil && !changed {
			return reloadNginx()
		}
		return err
	}
	if s := currentStack(); (s != "apache" && s != "lsws") || !fileExists(apacheStackConf) {
		return nil
	}
	old := mustRead(apacheStackConf)
	if err := ensureApacheACME(); err != nil {
		return err
	}
	if string(old) == string(mustRead(apacheStackConf)) {
		return reloadHTTPD()
	}
	return nil
}

// nginxCatchAllName is the backend catch-all's ServerName with NGINX in front, and the Host
// the default servers send it: no site can have it, so a site named like the server keeps
// its own backend host, and a request for a site's name that reaches a default server (port
// 2090, or 443 for a site without a certificate) gets the catch-all, not the site past its
// NGINX server. proxy_redirect turns Apache's absolute redirects back into relative ones.
const nginxCatchAllName = "otono-catchall.invalid"

// proxyHTTPSEnv tells PHP behind NGINX or OpenLiteSpeed that the client used HTTPS
// (HTTPS=on, as mod_ssl would): Laravel built http:// redirects and Roundcube left Secure
// off its cookie. Server level, so every backend vhost inherits it. Trusted only from a
// loopback peer (CONN_REMOTE_ADDR: remoteip has already replaced REMOTE_ADDR with the
// client), and 8008 listens on 127.0.0.1 only. A client's own header never gets through:
// every NGINX server that proxies there sets X-Forwarded-Proto $scheme, and OpenLiteSpeed
// overwrites it with the real scheme, except for a request from the server's own address.
// shortcut: a local account process can reach 8008 and claim https (same trust as remoteip).
// RewriteCond %{HTTPS} asks Apache itself, not the environment: our module answers it (apache_owner/).
const proxyHTTPSEnv = "<IfModule setenvif_module>\n" +
	"    SetEnvIfExpr \"(%{CONN_REMOTE_ADDR} -ipmatch '127.0.0.0/8' || %{CONN_REMOTE_ADDR} -ipmatch '::1/128') && req('X-Forwarded-Proto') == 'https'\" HTTPS=on\n" +
	"</IfModule>\n"

// nginxNamesHash: with the default bucket nginx -t fails on a name of about 47 characters or more,
// which "www." makes more likely.
const nginxNamesHash = "server_names_hash_bucket_size 256;\n"

// nginxHTTP2 turns HTTP/2 on for every TLS server: with "http2 on" since NGINX 1.25.1, before that on the
// address, which the default server sets for all. version is what nginx -v prints.
func nginxHTTP2(config, version string) string {
	m := regexp.MustCompile(`nginx/(\d+)\.(\d+)\.(\d+)`).FindStringSubmatch(version)
	if m == nil {
		return config
	}
	if slices.Compare([]int{atoiOr(m[1]), atoiOr(m[2]), atoiOr(m[3])}, []int{1, 25, 1}) < 0 {
		return strings.Replace(config, "listen 443 ssl default_server;", "listen 443 ssl http2 default_server;", 1)
	}
	return strings.Replace(config, "server {\n", "http2 on;\nserver {\n", 1)
}

var nginxNamesHashRE = regexp.MustCompile(`(?m)^\s*server_names_hash_bucket_size\s`)

// nginxStackConfig renders NGINX's 00-otono-stack.conf for nginx_apache: default servers on
// 80, 443 (when there is a certificate) and the webmail port hand every name no site has to
// Apache's catch-all on 127.0.0.1:8008 (apacheStackConfig), which serves phpMyAdmin, webmail
// and the hostname's certificate check. Proxied, not run here, so Apache's denials for the
// tools' subfolders apply. server_name _: the hostname must stay "no site's" (siteHasName).
// shortcut: IPv4 only, like the site servers ("listen 80;"); add [::] twins once site and
// autoconfig servers listen on [::] too, or IPv6 clients of a site would get these servers.
func nginxStackConfig(crt, key string, webmail bool, panel string) string {
	proxy := "    location / {\n        proxy_pass http://127.0.0.1:8008;\n        proxy_set_header Host " + nginxCatchAllName + ";\n" +
		"        proxy_set_header X-Forwarded-Host $host;\n        proxy_set_header Forwarded \"\";\n" +
		"        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $remote_addr;\n" +
		"        proxy_set_header X-Forwarded-Proto $scheme;\n" +
		"        proxy_redirect http://" + nginxCatchAllName + ":8008/ /;\n        proxy_redirect http://" + nginxCatchAllName + "/ /;\n" +
		"    }\n    location ~ /\\.(?!well-known) { deny all; }\n"
	b := "# Otono Panel web stack: nginx_apache (generated; edits are overwritten)\n" +
		"# Default servers: names no site has go to Apache's catch-all host on 127.0.0.1:8008.\n" + nginxNamesHash +
		"server {\n    listen 80 default_server;\n"
	if crt != "" {
		b += "    listen 443 ssl default_server;\n    ssl_certificate " + crt + ";\n    ssl_certificate_key " + key + ";\n"
	}
	b += "    server_name _;\n"
	if u, err := url.Parse(panel); err == nil && u.Hostname() != "" { // "/" of the panel's own name (panelRootURL)
		b += "    set $otono_root \"$host$uri\";\n    if ($otono_root = \"" + strings.ToLower(u.Hostname()) + "/\") { return 302 " + panel + "; }\n"
	}
	b += proxy + "}\n"
	if webmail && crt != "" {
		// TLS, like Apache's webmail host; 497 is NGINX's plain-HTTP-on-a-TLS-port answer, sent
		// to the https:// address of the name the client asked for.
		b += "server {\n    listen " + webmailPort + " ssl default_server;\n    ssl_certificate " + crt + ";\n    ssl_certificate_key " + key + ";\n" +
			"    error_page 497 =301 https://$host:" + webmailPort + "$request_uri;\n    server_name _;\n    location = / { return 302 /webmail/; }\n" + proxy + "}\n"
	} // no certificate: no webmail server, never plain HTTP for mailbox passwords (fail closed)
	return b
}

// nginxLegacyDefaults: default servers older installs wrote (install.sh's phpMyAdmin server,
// email-suite.sh's webmail server), by a line only they have. A second default_server on
// a port fails nginx -t, so they go when 00-otono-stack.conf comes.
var nginxLegacyDefaults = map[string]string{
	"/etc/nginx/conf.d/phpmyadmin.conf":    "Host phpmyadmin.local",
	"/etc/nginx/conf.d/otono-webmail.conf": "listen 2090 default_server",
}

// ensureNginxStack brings NGINX's 00-otono-stack.conf up to date and reloads NGINX when it
// changed; when nginx -t fails, every file is put back. A stack switch calls it while NGINX
// is down (reloadNginx then does nothing).
func ensureNginxStack() (bool, error) {
	host, _ := os.Hostname()
	if !domainRE.MatchString(host) {
		host = "localhost"
	}
	crt, key, err := catchAllCert("/etc/otono/ssl", host)
	if err != nil {
		log.Printf("web stack: NGINX catch-all TLS server left out: %v", err)
		crt, key = "", ""
	}
	want := nginxStackConfig(crt, key, webmailPortLabelled(), panelRootURL())
	if nginxNamesHashRE.Match(mustRead(nginxConf)) {
		want = strings.Replace(want, nginxNamesHash, "", 1) // set twice, NGINX refuses its config
	}
	version, _ := exec.Command("nginx", "-v").CombinedOutput()
	want = nginxHTTP2(want, string(version))
	stackConfMu.Lock()
	defer stackConfMu.Unlock()
	old, oldErr := os.ReadFile(nginxStackConf)
	legacy := map[string][]byte{}
	for path, mark := range nginxLegacyDefaults {
		if raw, err := os.ReadFile(path); err == nil && strings.Contains(string(raw), mark) {
			legacy[path] = raw
		}
	}
	tuned, err := nginxFirstTuning()
	if err != nil {
		return false, err
	}
	if oldErr == nil && string(old) == want && len(legacy) == 0 && !tuned {
		return false, nil
	}
	restore := func() {
		if tuned {
			_ = os.Remove(nginxTuningConf)
		}
		if oldErr == nil {
			_ = writeFileSynced(nginxStackConf, old, 0644)
		} else {
			_ = os.Remove(nginxStackConf)
		}
		for path, raw := range legacy {
			_ = os.WriteFile(path, raw, 0644)
		}
	}
	for path, raw := range legacy { // kept beside the switch snapshots for a look afterwards
		_ = os.MkdirAll(webStackSnapshots, 0700)
		_ = os.WriteFile(filepath.Join(webStackSnapshots, "legacy-"+filepath.Base(path)), raw, 0600)
		if err := os.Remove(path); err != nil {
			restore()
			return false, err
		}
	}
	if err := writeFileSynced(nginxStackConf, []byte(want), 0644); err != nil {
		restore()
		return false, err
	}
	if out, err := exec.Command("nginx", "-t").CombinedOutput(); err != nil {
		restore()
		return false, fmt.Errorf("nginx default servers: %s", lastLines(string(out), 2))
	}
	// nginx -t binds nothing: a port another program holds fails only here. NGINX must not
	// stay down (or fail every later start) on this file.
	if err := reloadNginx(); err != nil {
		restore()
		_ = reloadNginx()
		return false, fmt.Errorf("nginx default servers: reload failed, files put back: %w", err)
	}
	return true, nil
}

// apacheACMEBlock serves the http-01 files certbot writes to acmeRoot.
const apacheACMEBlock = "    Alias /.well-known/acme-challenge/ " + acmeRoot + "/.well-known/acme-challenge/\n" +
	"    <Directory " + acmeRoot + "/.well-known/acme-challenge/>\n        Require all granted\n    </Directory>\n"

// ensureApacheACME brings 00-otono-stack.conf up to date (older ones lack the check
// folder) and reloads Apache when it changed; the old file is put back if the new one fails.
func ensureApacheACME() error {
	stack := "apache"
	if s := currentStack(); s == "lsws" || s == "openlitespeed" || s == "nginx_apache" { // lsws: LiteSpeed's PHP lines for the tools; the others: the 127.0.0.1:8008 backend
		stack = s
	}
	stackConfMu.Lock() // dispatch runs web operations side by side
	defer stackConfMu.Unlock()
	want := apacheStackConfig(stack)
	old, err := os.ReadFile(apacheStackConf)
	if err != nil {
		return err
	}
	if string(old) == want {
		return nil
	}
	if err := writeFileSynced(apacheStackConf, []byte(want), 0644); err != nil {
		return err
	}
	if out, err := exec.Command("apachectl", "configtest").CombinedOutput(); err != nil {
		_ = writeFileSynced(apacheStackConf, old, 0644)
		return fmt.Errorf("apache config: %s", lastLines(string(out), 2))
	}
	return reloadHTTPD()
}

// apacheToolsBlock serves phpMyAdmin and webmail on the server's own names; their stock
// subfolder denials still apply (longer paths, merged later). phpMyAdmin's Alias is here
// too, not only in the package's phpMyAdmin.conf: LiteSpeed Enterprise maps a server-level
// Alias outside this host, where the lsphp handler below does not apply, and sent
// phpMyAdmin's PHP source as text. Apache serves the same folder either way.
const apacheToolsBlock = "    Alias /webmail /usr/share/roundcubemail\n" +
	"    Alias /phpmyadmin /usr/share/phpMyAdmin\n" +
	"    RedirectMatch 301 ^/(webmail|phpmyadmin)$ /$1/\n" +
	"    <Directory /usr/share/phpMyAdmin/>\n        Require all granted\n    </Directory>\n" +
	"    <Directory /usr/share/roundcubemail/>\n        DirectoryIndex index.php\n        Require all granted\n    </Directory>\n" +
	"    <DirectoryMatch \"^/usr/share/roundcubemail/(bin|config|installer|logs|temp|SQL)/\">\n        Require all denied\n    </DirectoryMatch>\n"

// apacheDotfileDeny also drops proxy headers a client could send: with Apache answering
// clients directly no proxy sets them, and PHP apps trust them for HTTPS and client IP.
const apacheDotfileOnly = "    <LocationMatch \"/\\.(?!well-known)\">\n        Require all denied\n    </LocationMatch>\n"

const apacheDotfileDeny = apacheDotfileOnly +
	"    <IfModule headers_module>\n        RequestHeader unset X-Forwarded-For early\n        RequestHeader unset X-Forwarded-Proto early\n        RequestHeader unset X-Forwarded-Host early\n        RequestHeader unset X-Real-IP early\n    </IfModule>\n"

// apacheDirect turns a backend vhost (127.0.0.1:8008) into one that answers clients on
// port 80 itself (every address: see apacheBoundRE), and adds the TLS copy when the site has a certificate.
func apacheDirect(vhost, domain string) string {
	vhost = strings.Replace(vhost, "<VirtualHost 127.0.0.1:8008>", "<VirtualHost *:80>", 1)
	vhost = strings.Replace(vhost, "</VirtualHost>\n", apacheDotfileDeny+"</VirtualHost>\n", 1)
	return withApacheTLS(vhost, domain)
}

// withApacheTLS appends a :443 copy of the site's first (port 80) vhost when the site
// has a certificate and mod_ssl is loaded. first must hold only the port 80 vhost.
func withApacheTLS(first, domain string) string {
	cert := filepath.Join("/etc/otono/ssl", domain+".crt")
	key := filepath.Join("/etc/otono/ssl", domain+".key")
	if !fileExists(cert) || !fileExists(key) || !sslModuleLoaded() {
		return first
	}
	tlsHost := regexp.MustCompile(`(?m)^<VirtualHost (\S+):80>`).ReplaceAllString(first, "<VirtualHost $1:443>")
	tlsHost = strings.Replace(tlsHost, "</VirtualHost>\n", "    SSLEngine on\n    SSLCertificateFile "+cert+"\n    SSLCertificateKeyFile "+key+"\n</VirtualHost>\n", 1)
	return first + tlsHost
}

// apacheSiteTLS re-renders an Apache-direct site config after a certificate change.
func apacheSiteTLS(domain string) error {
	path := "/etc/httpd/conf.d/otono-" + strings.ReplaceAll(domain, ".", "_") + ".conf"
	if !sslModuleLoaded() {
		return errors.New("mod_ssl is not installed: switch the web stack to Apache again to install it")
	}
	if err := ensureApache(); err != nil {
		return err
	} // Listen 443 if mod_ssl came later
	// Read after ensureApache, which may have put the file on every address (apacheBoundRE).
	original, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("site config: %w", err)
	}
	text := string(original)
	end := strings.Index(text, "</VirtualHost>\n")
	if end < 0 {
		return errors.New("site config has no virtual host")
	}
	return writeApacheSite(path, original, withApacheTLS(text[:end+len("</VirtualHost>\n")], domain))
}

// writeApacheSite writes a site config, tests it and reloads Apache; on failure the
// previous file (none when original is nil) is put back.
func writeApacheSite(path string, original []byte, config string) error {
	restore := func() {
		if original == nil {
			_ = os.Remove(path)
		} else {
			_ = os.WriteFile(path, original, 0644)
		}
	}
	if err := writeFileSynced(path, []byte(config), 0644); err != nil {
		return err
	}
	if out, err := exec.Command("httpd", "-t").CombinedOutput(); err != nil {
		restore()
		return fmt.Errorf("httpd test: %s", strings.TrimSpace(string(out)))
	}
	if err := reloadHTTPD(); err != nil {
		restore()
		return fmt.Errorf("httpd reload: %w", err)
	}
	return nil
}

// apacheSiteIP moves an Apache-direct site to another address.
func apacheSiteIP(domain, listenHost string) error {
	path := "/etc/httpd/conf.d/otono-" + strings.ReplaceAll(domain, ".", "_") + ".conf"
	original, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("site config: %w", err)
	}
	config := regexp.MustCompile(`(?m)^<VirtualHost \S+:(80|443)>`).ReplaceAllString(string(original), "<VirtualHost "+listenHost+":$1>")
	return writeApacheSite(path, original, config)
}

// ---- status and switch ---------------------------------------------------------

// installedPackage reports whether an RPM package is installed.
func installedPackage(name string) bool {
	return exec.Command("rpm", "-q", "--quiet", name).Run() == nil
}

// serviceActive reports whether a systemd unit is running.
func serviceActive(name string) bool {
	return exec.Command("systemctl", "is-active", "--quiet", name).Run() == nil
}

// webStackStatus returns the stack, the installed and running web servers and the switch task.
func webStackStatus() map[string]any {
	stackTask.Lock()
	task := map[string]any{"busy": stackTask.busy, "error": stackTask.lastErr, "target": stackTask.target, "notes": append([]string{}, stackTask.notes...), "log": append([]string{}, stackTask.log...)}
	if !stackTask.started.IsZero() {
		task["started"] = stackTask.started.UTC()
	}
	if !stackTask.lastEnd.IsZero() {
		task["finished"] = stackTask.lastEnd.UTC()
	}
	stackTask.Unlock()
	return map[string]any{
		"stack":     currentStack(),
		"installed": map[string]bool{"httpd": installedPackage("httpd"), "mod_ssl": installedPackage("mod_ssl"), "nginx": installedPackage("nginx"), "openlitespeed": installedPackage("openlitespeed"), "lsws": lswsInstalled()},
		"active":    map[string]bool{"httpd": serviceActive("httpd"), "nginx": serviceActive("nginx"), "openlitespeed": olsInstalled() && serviceActive(olsUnit), "lsws": lswsInstalled() && serviceActive(olsUnit)},
		"task":      task,
	}
}

// webStack is the "web.stack" operation. A switch runs in the background; the operations
// in webStackOps and the holders of serverToolMu wait for it. The caller polls the status action.
func webStack(payload map[string]any) (map[string]any, error) {
	if action := str(payload, "action"); action == "" || action == "status" {
		return webStackStatus(), nil
	}
	target := str(payload, "stack")
	if !webStacks[target] {
		return nil, errors.New("unknown web stack")
	}
	if err := imunifyStackErr(imunify, target); err != nil { // imunify.go
		return nil, err
	}
	var sites []map[string]any
	for _, raw := range anySlice(payload["sites"]) {
		site, ok := raw.(map[string]any)
		if !ok {
			return nil, errors.New("invalid site list")
		}
		sites = append(sites, site)
	}
	stackTask.Lock()
	if stackTask.busy {
		stackTask.Unlock()
		return nil, errors.New("a web server switch is already running")
	}
	stackTask.busy, stackTask.started, stackTask.lastErr, stackTask.target, stackTask.notes, stackTask.log = true, time.Now(), "", target, nil, nil
	stackTask.Unlock()
	stackStep("switch to %s started (%d sites)", target, len(sites))
	go func() {
		var err error
		var notes []string
		locked := false
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("internal error: %v", r)
				webStackSwitching.Store(false)
				if rerr := recoverWebStack(); rerr != nil {
					err = fmt.Errorf("%v; rollback: %v", err, rerr)
				}
				if locked {
					serverToolMu.Unlock()
					webStackMu.Unlock()
				}
			}
			if err != nil {
				stackStep("failed: %v", err)
			} else {
				stackStep("done")
			}
			stackTask.Lock()
			stackTask.busy, stackTask.lastEnd, stackTask.notes = false, time.Now(), notes
			if err != nil {
				stackTask.lastErr = err.Error()
			}
			stackTask.Unlock()
		}()
		// webStackMu first: dispatch holds it for reading and may then take serverToolMu.
		webStackMu.Lock()
		serverToolMu.Lock()
		locked = true
		// dnf's own lines (packages, lsphp, OpenLiteSpeed) go to the progress log too.
		err = withDNFSink(stackStep, func() (e error) {
			notes, e = switchWebStack(target, sites)
			return e
		})
		locked = false
		serverToolMu.Unlock()
		webStackMu.Unlock()
	}()
	return webStackStatus(), nil
}

// stackProbe is one HTTP check, sent to addr with the Host header host.
type stackProbe struct {
	name, addr, host, path string
	tls                    bool
	root                   string // the site's folder
}

// brokenBy tells whether the switch broke this address. A site without a front page that was refused (403) or
// missing (404) before had nothing to break: an empty subdomain folder inside a WordPress folder is a 403
// on LiteSpeed and, by the rewrite rules of the folder above, a 500 on Apache.
func (p stackProbe) brokenBy(before, after int) bool {
	if after >= 500 && (before == 403 || before == 404) && p.root != "" &&
		!fileExists(filepath.Join(p.root, "index.php")) && !fileExists(filepath.Join(p.root, "index.html")) && !fileExists(filepath.Join(p.root, "index.htm")) {
		return false
	}
	return probeBroken(before, after)
}

// status returns the HTTP status of the probe, -1 when there is no answer, or 508 for a page that
// redirects to itself: a site that takes every request for plain HTTP ("RewriteCond %{HTTPS} off").
func (p stackProbe) status() int {
	client := &http.Client{Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: p.host}}} // the answer is compared, not the certificate
	scheme := "http"
	if p.tls {
		scheme = "https"
	}
	req, err := http.NewRequest("GET", scheme+"://"+p.addr+p.path, nil)
	if err != nil {
		return -1
	}
	req.Host = p.host
	resp, err := client.Do(req)
	if err != nil {
		return -1
	}
	resp.Body.Close()
	if resp.StatusCode/100 == 3 && len(resp.Header["Set-Cookie"]) == 0 { // with a cookie the second answer may be another
		if page, err := url.Parse(scheme + "://" + p.host + p.path); err == nil {
			if to, err := page.Parse(resp.Header.Get("Location")); err == nil && to.String() == page.String() {
				return http.StatusLoopDetected
			}
		}
	}
	return resp.StatusCode
}

// probeBroken tells whether an address that worked before a switch is broken after it: no
// answer, a 5xx, a page (200) that is now refused (403: the new server cannot read the files), or a
// front page that is gone (404).
func probeBroken(before, after int) bool {
	return after < 0 || after >= 500 || before == 200 && after == 403 || before < 400 && after == 404
}

// primaryIPv4 is the first global address of the server, for the server-wide pages.
func primaryIPv4() string {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() && !n.IP.IsPrivate() {
			return n.IP.String()
		}
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			return n.IP.String()
		}
	}
	return "127.0.0.1"
}

// stackProbes lists the checks for a switch: phpMyAdmin, webmail and every site (and its TLS side).
func stackProbes(sites []map[string]any) []stackProbe {
	ip := primaryIPv4()
	probes := []stackProbe{
		{name: "phpMyAdmin", addr: net.JoinHostPort(ip, "80"), host: ip, path: "/phpmyadmin/"},
		{name: "webmail", addr: net.JoinHostPort(ip, webmailPort), host: ip, path: "/webmail/", tls: true}, // TLS on every stack
	}
	for _, site := range sites {
		domain := str(site, "domain")
		addr := str(site, "ipAddress")
		if addr == "" {
			addr = "127.0.0.1"
		}
		root := ""
		if str(site, "redirectTo") == "" {
			root = str(site, "documentRoot")
		}
		probes = append(probes, stackProbe{name: domain, addr: net.JoinHostPort(addr, "80"), host: domain, path: "/", root: root})
		if fileExists(filepath.Join("/etc/otono/ssl", domain+".crt")) {
			probes = append(probes, stackProbe{name: domain + " (TLS)", addr: net.JoinHostPort(addr, "443"), host: domain, path: "/", tls: true, root: root})
		}
	}
	return probes
}

// stackPackages lists the RPM packages a stack needs.
func stackPackages(stack string) []string {
	switch stack {
	case "apache":
		return []string{"httpd", "mod_ssl"}
	case "openlitespeed":
		return []string{"httpd"} // OpenLiteSpeed itself: olsStackReady
	case "lsws":
		return []string{"httpd", "mod_ssl"} // LiteSpeed reads their config; lswsStackReady
	}
	return []string{"httpd", "nginx"}
}

// olsStackReady installs and locks down OpenLiteSpeed and the lsphp versions the sites
// use, and refuses sites that rely on .htaccess access control (OpenLiteSpeed ignores it).
func olsStackReady(sites []map[string]any) ([]string, error) {
	var notes []string
	if lswsInstalled() && currentStack() == "lsws" {
		return notes, errors.New("LiteSpeed Enterprise serves the sites; switch to Apache first")
	}
	stackStep("checking .htaccess access rules of every site")
	var blocked []string
	for _, site := range sites {
		if str(site, "redirectTo") != "" || str(site, "documentRoot") == "" {
			continue
		}
		root, err := siteDocRoot(str(site, "account"), str(site, "documentRoot"))
		if err != nil {
			continue
		} // siteApply reports it
		// Password and deny rules are translated (ols_access.go); one that cannot be
		// would leave its folder open, so the switch stops before changing anything.
		if account, err := user.Lookup(str(site, "account")); err == nil {
			for _, p := range olsAccessProblems(root, account.HomeDir) {
				if len(blocked) < 50 {
					stackStep("%s: cannot translate %s", str(site, "domain"), p)
				}
				blocked = append(blocked, str(site, "domain")+": "+p)
			}
		}
	}
	if len(blocked) > 0 {
		more := ""
		if len(blocked) > 1 {
			more = fmt.Sprintf(" (and %d more, see the progress log)", len(blocked)-1)
		}
		return notes, fmt.Errorf("OpenLiteSpeed cannot apply this .htaccess access rule: %s%s; change it, or switch with the site suspended", blocked[0], more)
	}
	if !olsInstalled() || !olsInUse() {
		// Vhosts left from an earlier OpenLiteSpeed period may name gone accounts; nothing
		// serves them, and every live site is written again during the switch.
		dirs, _ := filepath.Glob(filepath.Join(olsVhosts, "otono-*"))
		for _, dir := range dirs {
			_ = os.RemoveAll(dir)
		}
	}
	// App trees of older versions are group nginx/apache 0750; OpenLiteSpeed serves static
	// files as nobody, or since 1.9.6 as lswrkr with nobody's groups.
	for _, group := range []string{"nginx", "apache"} {
		if _, err := user.LookupGroup(group); err == nil {
			if out, err := runFor(time.Minute, "usermod", "-aG", group, "nobody"); err != nil {
				return notes, fmt.Errorf("usermod: %s", lastLines(out, 2))
			}
		}
	}
	// The sites' lsphp versions first (a version LiteSpeed does not build for this OS stays on
	// PHP-FPM): one that cannot be installed must stop the switch before LiteSpeed Enterprise is
	// moved away or OpenLiteSpeed installed. lsphp RPMs live in lsphpNN folders, which
	// lswsRemove keeps.
	if !litespeedEnabled() {
		if err := enableLiteSpeed(); err != nil {
			return notes, fmt.Errorf("LiteSpeed repository: %w", err)
		}
	}
	seen := map[string]bool{}
	for _, site := range sites {
		version := str(site, "phpVersion")
		if version == "" || seen[version] {
			continue
		}
		seen[version] = true
		if phprt.NoLSPHP(version) {
			if _, err := phpRuntimeInstalled(version, phprt.FPM); err != nil {
				return notes, fmt.Errorf("%s: %w", str(site, "domain"), err)
			}
			notes = append(notes, "PHP "+version+" stays on PHP-FPM (LiteSpeed has no build of it)")
			continue
		}
		rt, err := phprt.Get(version, phprt.LSPHP)
		if err != nil {
			return notes, err
		}
		if !fileExists(rt.Binary) {
			stackStep("installing lsphp %s", version)
			if _, err := installRuntime(rt, false); err != nil {
				return notes, fmt.Errorf("install lsphp %s for %s: %w", version, str(site, "domain"), err)
			}
			notes = append(notes, "installed lsphp "+version)
		}
		if note := installSameExtensions(rt); note != "" {
			notes = append(notes, note)
		}
	}
	_, _ = runFor(time.Minute, "systemctl", "unmask", olsUnit) // masked by an earlier switch
	if lswsInstalled() {
		// The administrator chose OpenLiteSpeed: LiteSpeed Enterprise makes room (lswsRemove).
		// First make sure OpenLiteSpeed can be fetched, so a repository or network failure
		// never leaves the server with neither product.
		if !litespeedEnabled() {
			if err := enableLiteSpeed(); err != nil {
				return notes, fmt.Errorf("LiteSpeed repository: %w", err)
			}
		}
		stackStep("downloading OpenLiteSpeed")
		if out, err := dnfChange(10*time.Minute, "-y", "install", "--downloadonly", "openlitespeed"); err != nil {
			return notes, fmt.Errorf("download OpenLiteSpeed: %s", lastLines(out, 3))
		}
		// shortcut: an OpenLiteSpeed install that fails after this (bootstrap, start) leaves
		// Enterprise in dest for an administrator to move back; restore it here if that happens.
		stackStep("moving LiteSpeed Enterprise away")
		dest, err := lswsRemove()
		if err != nil {
			return notes, fmt.Errorf("remove LiteSpeed Enterprise: %w", err)
		}
		notes = append(notes, "LiteSpeed Enterprise removed; its files and licence key are kept in "+dest)
	}
	if !olsInstalled() || !olsBootstrapped() {
		if !litespeedEnabled() {
			if err := enableLiteSpeed(); err != nil {
				return notes, fmt.Errorf("LiteSpeed repository: %w", err)
			}
		}
		stackStep("installing OpenLiteSpeed")
		if _, err := installOLS(); err != nil {
			return notes, fmt.Errorf("install OpenLiteSpeed: %w", err)
		}
		notes = append(notes, "installed openlitespeed")
	}
	return notes, nil
}

// switchWebStack does the switch described at the top of this file and returns notes
// for the administrator.
func switchWebStack(target string, sites []map[string]any) (notes []string, err error) {
	old := currentStack()
	var missing []string
	for _, pkg := range stackPackages(target) {
		if !installedPackage(pkg) {
			missing = append(missing, pkg)
		}
	}
	if len(missing) > 0 {
		stackStep("installing %s", strings.Join(missing, " "))
		if out, err := dnfChange(15*time.Minute, append([]string{"-y", "install"}, missing...)...); err != nil {
			return nil, fmt.Errorf("install %s: %s", strings.Join(missing, " "), lastLines(out, 3))
		}
		notes = append(notes, "installed "+strings.Join(missing, " "))
	}
	if target == "nginx_apache" {
		restoreNginxConf()
	}
	if target == "openlitespeed" {
		added, err := olsStackReady(sites)
		notes = append(notes, added...)
		if err != nil {
			return notes, err
		}
	}
	if target == "lsws" {
		added, err := lswsStackReady(sites)
		notes = append(notes, added...)
		if err != nil {
			return notes, err
		}
	}
	// A freshly installed mod_ssl brings a stock ssl.conf (Listen 443): empty it before
	// the snapshot, so a rollback never restores it next to NGINX.
	if err := renderApacheBase(old); err != nil {
		return notes, err
	}
	probes := stackProbes(sites)
	stackStep("recording how %d addresses answer now", len(probes))
	before := make([]int, len(probes))
	for i, p := range probes {
		before[i] = p.status()
	}

	snapshot, err := snapshotWebConfigs()
	if err != nil {
		return notes, fmt.Errorf("snapshot: %w", err)
	}
	notes = append(notes, "snapshot "+snapshot)
	stackStep("configs saved in %s", snapshot)
	// The marker lets a panic or an agent restart roll back too (recoverWebStack).
	if err := writeFileAtomic(webStackMarker, []byte(old+"\n"+snapshot+"\n"), 0600); err != nil {
		return notes, err
	}
	rollback := func(cause error) ([]string, error) {
		stackStep("problem: %v; restoring %s", cause, old)
		webStackSwitching.Store(false)
		defer os.Remove(webStackMarker)
		if rerr := restoreWebStack(old, snapshot); rerr != nil {
			return notes, fmt.Errorf("%v; rollback failed too: %v (snapshot %s)", cause, rerr, snapshot)
		}
		return notes, fmt.Errorf("%v; the previous web stack (%s) was restored", cause, old)
	}
	// From here until startStack, render steps only write and test configs: the old front
	// server keeps serving.
	webStackSwitching.Store(true)
	if err := writeStackFile(target); err != nil {
		return rollback(err)
	}
	if err := ensureApache(); err != nil {
		return rollback(err)
	}
	if target == "nginx_apache" && old != "nginx_apache" {
		// Site configs left from the last NGINX period may name certificates or Web Disk
		// includes that are gone; every live site is rendered again below.
		confs, _ := filepath.Glob("/etc/nginx/conf.d/otono-*.conf")
		for _, path := range confs {
			if base := filepath.Base(path); base != "otono-webmail.conf" && base != "otono-autoconfig.conf" {
				_ = os.Remove(path)
			}
		}
	}
	for i, site := range sites {
		stackStep("site %d of %d: %s", i+1, len(sites), str(site, "domain"))
		if _, err := siteApply(site); err != nil {
			return rollback(fmt.Errorf("%s: %w", str(site, "domain"), err))
		}
	}
	if target == "openlitespeed" {
		// Listeners and the tools host, also when there is no site to write.
		olsMu.Lock()
		err := olsCommit("", "", func() {})
		olsMu.Unlock()
		if err != nil {
			return rollback(fmt.Errorf("OpenLiteSpeed config: %w", err))
		}
	}
	if olsInstalled() && (old == "openlitespeed" && target != old || target == "apache" && len(olsSites()) > 0) {
		// Vhosts left here (suspended accounts, older sites behind NGINX) would count as sites OpenLiteSpeed still serves
		// (olsInUse), and its config must not keep the public listeners while it is parked.
		olsRemoveSites(func(olsSite) bool { return true })
		olsMu.Lock()
		err := olsCommit("", "", func() {})
		olsMu.Unlock()
		if err != nil {
			return rollback(fmt.Errorf("OpenLiteSpeed config: %w", err))
		}
	}
	if out, err := exec.Command("httpd", "-t").CombinedOutput(); err != nil {
		return rollback(fmt.Errorf("httpd test: %s", lastLines(string(out), 3)))
	}
	if target == "nginx_apache" {
		if _, err := ensureNginxStack(); err != nil {
			return rollback(err)
		}
		if out, err := exec.Command("nginx", "-t").CombinedOutput(); err != nil {
			return rollback(fmt.Errorf("nginx test: %s", lastLines(string(out), 3)))
		}
	}
	webStackSwitching.Store(false)
	logMark := lswsLogSize()
	olsLogFolder()
	stackStep("stopping %s, starting %s", old, target)
	if err := startStack(target); err != nil {
		return rollback(err)
	}
	// Differences that are not a failure (probeBroken) are reported, such as 403 instead of 404.
	stackStep("checking that every site answers as before")
	var broken, differed []string
	compared, sitesCompared := 0, 0
	// The new front server may need a moment. One limit for all probes: a switch that broke
	// every site must roll back soon.
	settled := time.Now().Add(20 * time.Second)
	for i, p := range probes {
		if before[i] < 0 || before[i] >= 500 {
			continue
		} // nothing working to compare with
		after := p.status()
		for p.brokenBy(before[i], after) && time.Now().Before(settled) {
			time.Sleep(time.Second)
			after = p.status()
		}
		compared++
		if i >= 2 {
			sitesCompared++
		}
		switch {
		case p.brokenBy(before[i], after):
			hint := ""
			if after == 403 {
				hint = " (the new web server may not read its files, or refuses a folder listing)"
			} else if after == http.StatusLoopDetected {
				hint = " (it redirects to itself without end)"
			}
			broken = append(broken, fmt.Sprintf("%s answered %d, before %d%s", p.name, after, before[i], hint))
		case after != before[i]:
			differed = append(differed, fmt.Sprintf("%s %d (before %d)", p.name, after, before[i]))
		}
	}
	if target == "lsws" {
		// A status check misses PHP sent as source and LiteSpeed's licence page (403).
		for _, site := range sites {
			if err := lswsProbe(str(site, "domain"), str(site, "ipAddress")); err != nil {
				broken = append(broken, err.Error())
			}
		}
		if limit := lswsLimitHit(logMark); limit != "" {
			broken = append(broken, "LiteSpeed's licence does not cover every site ("+limit+"); the others get a licence error page")
		}
	}
	if len(broken) > 0 {
		return rollback(errors.New(strings.Join(broken, "; ")))
	}
	if len(sites) > 0 && sitesCompared == 0 {
		return rollback(errors.New("no site answered before the switch, so none could be checked after it"))
	}
	notes = append(notes, fmt.Sprintf("%d sites switched; %d of %d checks compared, none broken", len(sites), compared, len(probes)))
	if len(differed) > 0 {
		notes = append(notes, "answered differently: "+strings.Join(differed, "; "))
	}
	_ = os.Remove(webStackMarker) // the new stack stands; parking the others cannot break it
	stackStep("turning off web servers %s does not use", target)
	notes = append(notes, parkUnusedEngines(target)...)
	if target == "nginx_apache" {
		if err := ensureAutoconfig(panelPortEnv()); err != nil {
			notes = append(notes, "mail autoconfig: "+err.Error())
		}
	}
	return notes, nil
}

// startStack stops the old front server and starts the new one.
func startStack(stack string) error {
	run := func(args ...string) error {
		if out, err := runFor(2*time.Minute, "systemctl", args...); err != nil {
			return fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), lastLines(out, 2))
		}
		return nil
	}
	litespeedLimits()
	// Behind NGINX, sites still on the OpenLiteSpeed engine keep it (127.0.0.1:8088).
	legacyOLS := stack == "nginx_apache" && olsInstalled() && len(olsSites()) > 0
	if stack != "openlitespeed" && olsInstalled() && !legacyOLS {
		// A graceful stop leaves workers on 80/443 for a while: httpd would fail to bind.
		lswsStop()
	}
	if stack != "lsws" && lswsInstalled() {
		lswsStop()
		_ = lswsSetOffset(lswsPortOffset) // never on Apache's ports if started by hand
	}
	if stack == "lsws" {
		// Apache and NGINX give up 80/443, then LiteSpeed takes Apache's ports itself.
		if installedPackage("nginx") {
			_ = run("disable", "--now", "nginx")
		}
		if err := run("disable", "--now", "httpd"); err != nil {
			return err
		}
		if err := lswsSetOffset(0); err != nil {
			return err
		}
		_, _ = runFor(time.Minute, "systemctl", "unmask", olsUnit)
		if err := run("enable", olsUnit); err != nil {
			return err
		}
		return run("restart", olsUnit)
	}
	if stack == "openlitespeed" {
		// Apache gives up 80/443 (it keeps 127.0.0.1:8008), then OpenLiteSpeed takes them.
		if installedPackage("nginx") {
			_ = run("disable", "--now", "nginx")
		}
		if err := run("enable", "httpd"); err != nil {
			return err
		}
		if err := run("restart", "httpd"); err != nil {
			return err
		}
		_, _ = runFor(time.Minute, "systemctl", "unmask", olsUnit)
		if err := run("enable", olsUnit); err != nil {
			return err
		}
		if err := run("restart", olsUnit); err != nil || !fileExists(olsWAFConf) {
			return err
		}
		return olsWAFCheck(30 * time.Second)
	}
	if stack == "apache" {
		if installedPackage("nginx") {
			_ = run("disable", "--now", "nginx")
		}
		if err := run("enable", "httpd"); err != nil {
			return err
		}
		return run("restart", "httpd")
	}
	// Apache gives up 80/443 first, then NGINX takes them.
	if err := run("enable", "httpd"); err != nil {
		return err
	}
	if err := run("restart", "httpd"); err != nil {
		return err
	}
	_, _ = runFor(time.Minute, "systemctl", "unmask", "nginx")
	if err := run("enable", "nginx"); err != nil {
		return err
	}
	if err := run("restart", "nginx"); err != nil {
		return err
	}
	if legacyOLS {
		_, _ = runFor(time.Minute, "systemctl", "unmask", olsUnit)
		if err := run("enable", olsUnit); err != nil {
			return err
		}
		return run("restart", olsUnit)
	}
	return nil
}

var webSnapshotPaths = []string{"etc/httpd", "etc/nginx", "usr/local/lsws/conf", "etc/otono/web-stack", "etc/otono/accounts"}

// snapshotWebConfigs saves the web server configs (they hold TLS key paths and the
// Web Disk keys: root only).
func snapshotWebConfigs() (string, error) {
	if err := os.MkdirAll(webStackSnapshots, 0700); err != nil {
		return "", err
	}
	path := filepath.Join(webStackSnapshots, "before-"+time.Now().UTC().Format("20060102-150405")+".tar")
	args := []string{"-C", "/", "--selinux", "--xattrs", "-cpf", path}
	// The sites' PHP-FPM pools too: a switch to OpenLiteSpeed removes them (removeSitePools),
	// and a rollback without them leaves every FPM site answering 503.
	paths := append([]string{}, webSnapshotPaths...)
	// The accounts' own PHP-FPM masters: their pools and units (fpm_account.go).
	// with the sites' own masters (per-site extensions) and their php.d links.
	paths = append(paths, strings.TrimPrefix(accountFPMRoot, "/"))
	// The php.d of OpenLiteSpeed sites with their own extension choices (php_stack.go).
	paths = append(paths, strings.TrimPrefix(olsScanBase, "/"))
	if units, _ := filepath.Glob("/etc/systemd/system/otono-php*.service"); len(units) > 0 {
		for _, u := range units {
			paths = append(paths, strings.TrimPrefix(u, "/"))
		}
	}
	for _, dir := range phprt.PoolDirs() {
		if dir != "" {
			paths = append(paths, strings.TrimPrefix(dir, "/"))
		}
	}
	for _, p := range paths {
		if _, err := os.Lstat("/" + p); err == nil {
			args = append(args, p)
		}
	}
	if out, err := runFor(5*time.Minute, "tar", args...); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("tar: %s", lastLines(out, 2))
	}
	if err := os.Chmod(path, 0600); err != nil {
		return "", err
	}
	return path, nil
}

// restoreWebStack puts the snapshot back and starts the old stack. The config folders
// written during the switch are kept beside the originals for a look afterwards.
func restoreWebStack(old, snapshot string) error {
	_, _ = runFor(time.Minute, "systemctl", "stop", "nginx")
	_, _ = runFor(time.Minute, "systemctl", "stop", "httpd")
	if olsInstalled() || lswsInstalled() {
		// Waits for the workers to go: a graceful stop leaves them on 80/443. The old stack's
		// start enables the unit again if it was LiteSpeed.
		lswsStop()
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	moved := map[string]string{}
	for _, dir := range []string{"/etc/httpd", "/etc/nginx", olsVhosts} {
		if _, err := os.Lstat(dir); err == nil && os.Rename(dir, dir+".otono-failed-"+stamp) == nil {
			moved[dir] = dir + ".otono-failed-" + stamp
		}
	}
	if out, err := runFor(5*time.Minute, "tar", "-C", "/", "--selinux", "--xattrs", "-xpf", snapshot); err != nil {
		// Better the switched configs than none: put them back and start what works.
		for dir, aside := range moved {
			_ = os.RemoveAll(dir)
			_ = os.Rename(aside, dir)
		}
		_ = startStack(currentStack())
		return fmt.Errorf("untar: %s", lastLines(out, 2))
	}
	if err := writeStackFile(old); err != nil {
		return err
	}
	olsLogFolder()
	for _, dir := range phprt.PoolDirs() { // pools put back: their units read them again
		if pools, _ := filepath.Glob(filepath.Join(dir, "otono-*.conf")); len(pools) > 0 {
			if err := fpmReload(phprt.ServiceForPoolDir(dir)); err != nil {
				log.Printf("web stack rollback: %v", err)
			}
		}
	}
	startAccountFPMs()
	if err := startStack(old); err != nil {
		return err
	}
	// The failed switch unmasked the other server. Not on lsws: Enterprise has OpenLiteSpeed's unit
	// name, and putting it back by hand (docs/WEB_SERVER.md) needs that unit.
	if old != "lsws" {
		for _, note := range parkUnusedEngines(old) {
			log.Printf("web stack rollback: %s", note)
		}
	}
	return nil
}

// restoreNginxConf brings back the panel's nginx.conf after NGINX was removed and
// installed again (the package keeps a changed file as .rpmsave), or turns off the
// stock default server so the panel's phpMyAdmin server gets unmatched requests.
func restoreNginxConf() {
	const conf = "/etc/nginx/nginx.conf"
	if saved, err := os.ReadFile(conf + ".rpmsave"); err == nil {
		if writeFileSynced(conf, saved, 0644) == nil {
			_ = os.Remove(conf + ".rpmsave")
		}
	}
	raw, err := os.ReadFile(conf)
	if err != nil {
		return
	}
	stock := regexp.MustCompile(`(?s)\n    server \{\n        listen       80;\n.*?\n    \}\n`)
	if loc := stock.FindStringIndex(string(raw)); loc != nil && strings.Contains(string(raw)[loc[0]:loc[1]], "server_name  _;") {
		_ = writeFileSynced(conf, []byte(string(raw)[:loc[0]]+"\n    # stock default server disabled by Otono Panel\n"+string(raw)[loc[1]:]), 0644)
	}
}

// parkUnusedEngines stops the web servers the stack does not use and keeps them installed, so
// the way back needs no download. Masked, not only disabled: the openlitespeed package restarts
// its service after every update, which would bring up a second web server. startStack unmasks.
func parkUnusedEngines(stack string) []string {
	var notes []string
	park := func(service, name string) {
		_, _ = runFor(time.Minute, "systemctl", "disable", "--now", service)
		if out, err := runFor(time.Minute, "systemctl", "mask", service); err != nil {
			notes = append(notes, fmt.Sprintf("%s could not be masked, an update may start it: %s", name, lastLines(out, 2)))
			return
		}
		notes = append(notes, name+" stopped, kept installed")
	}
	if stack != "nginx_apache" && installedPackage("nginx") {
		park("nginx", "NGINX")
	}
	if olsInstalled() && !olsInUse() {
		if err := lsadminSetEnabled(false); err != nil { // WebAdmin starts off when the stack comes back
			notes = append(notes, "OpenLiteSpeed WebAdmin: "+err.Error())
		}
		park(olsUnit, "OpenLiteSpeed")
	}
	return notes
}

// removeParkedOLS uninstalls an OpenLiteSpeed that serves nothing: LiteSpeed Enterprise needs its
// folder. dnf must not take any other package along.
func removeParkedOLS() error {
	// No switch to OpenLiteSpeed and no other package change meanwhile. The caller holds lswsMu,
	// which their holders take after these two: waiting without a limit could hang both.
	deadline := time.Now().Add(time.Minute)
	for _, mu := range []interface {
		TryLock() bool
		Unlock()
	}{&webStackMu, &serverToolMu} {
		for !mu.TryLock() {
			if time.Now().After(deadline) {
				return errors.New("a web server switch, a site change or a package change is running; try again when it is done")
			}
			time.Sleep(200 * time.Millisecond)
		}
		defer mu.Unlock()
	}
	if olsInUse() {
		return errors.New("OpenLiteSpeed serves sites; switch to Apache first")
	}
	packages, allowed := []string{"openlitespeed"}, map[string]bool{"openlitespeed": true}
	mods, _ := exec.Command("rpm", "-qa", "--qf", "%{NAME}\n", "openlitespeed-mod-*").Output()
	for _, m := range strings.Fields(string(mods)) {
		allowed[m] = true
		packages = append(packages, m)
	}
	out, _ := runFor(5*time.Minute, "dnf", append([]string{"remove", "--assumeno", "--setopt=clean_requirements_on_remove=False"}, packages...)...)
	if !strings.Contains(out, "Removing:") || !strings.Contains(out, "Transaction Summary") {
		return fmt.Errorf("remove OpenLiteSpeed: the dry run failed: %s", lastLines(out, 1)) // never remove unchecked
	}
	if extra := dnfRemovals(out, allowed); len(extra) > 0 {
		return fmt.Errorf("remove OpenLiteSpeed: it would also remove %s", strings.Join(extra, " "))
	}
	lswsStop()
	if out, err := dnfChange(10*time.Minute, append([]string{"-y", "remove", "--setopt=clean_requirements_on_remove=False"}, packages...)...); err != nil {
		return fmt.Errorf("remove OpenLiteSpeed: %s", lastLines(out, 2))
	}
	_, _ = runFor(time.Minute, "systemctl", "unmask", olsUnit) // Enterprise uses the same unit name
	return nil
}

// dnfRemovals lists the packages in a dnf remove transaction that are not allowed.
func dnfRemovals(out string, allowed map[string]bool) []string {
	var extra []string
	inList := false
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "Removing"):
			inList = true
			continue
		case trimmed == "" || strings.HasPrefix(trimmed, "Transaction Summary"):
			inList = false
			continue
		}
		if f := strings.Fields(trimmed); inList && len(f) >= 3 && !allowed[f[0]] {
			extra = append(extra, f[0])
		}
	}
	return extra
}

func init() {
	// Runs after mail_pipe.go's init (file name order): the pipe helper ("otono-agent
	// mail-pipe", run as an account user in postfix_local_t) must exit before this reads
	// /etc/httpd, which that domain may not search. TestPipeHelperRunsFirst checks it.
	// A missing stack file is written once from the detected setup, so later detection
	// cannot change the answer (a removed package, an edited httpd.conf).
	if !fileExists(webStackPath) && fileExists("/etc/httpd/conf/httpd.conf") {
		if err := writeStackFile(currentStack()); err != nil {
			log.Printf("web stack: %v", err)
		}
	}
}

// recoverWebStack rolls back a switch that did not finish (a panic, or the agent was
// restarted during it): the marker names the stack before it and the snapshot.
func recoverWebStack() error {
	raw, err := os.ReadFile(webStackMarker)
	if err != nil {
		return nil
	}
	defer os.Remove(webStackMarker)
	f := strings.Fields(string(raw))
	if len(f) != 2 || !webStacks[f[0]] || !strings.HasPrefix(f[1], webStackSnapshots+"/") || !fileExists(f[1]) {
		return fmt.Errorf("unreadable switch marker: %q", string(raw))
	}
	log.Printf("web stack: a switch did not finish; restoring %s from %s", f[0], f[1])
	webStackSwitching.Store(false)
	return restoreWebStack(f[0], f[1])
}
