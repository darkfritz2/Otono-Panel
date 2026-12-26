// Server-wide Apache setup that every site relies on.

package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// ensureApache writes Apache's base config for the current stack, applies the handler
// hardening, tests the config and starts or reloads Apache.
func ensureApache() error {
	// Listen lines and server-wide hosts for the web stack (webstack.go).
	if err := renderApacheBase(currentStack()); err != nil {
		return err
	}
	if s := currentStack(); s == "apache" || s == "lsws" {
		if _, err := unbindSites("/etc/httpd/conf.d/otono-*.conf", "", unbindApacheConf, "httpd", "-t"); err != nil {
			log.Printf("web stack: %v", err)
		}
	}
	_ = exec.Command("usermod", "-aG", "nginx", "apache").Run()
	// The local backends, and PHP's mail(): sendmail starts from PHP-FPM, which may not read Postfix's settings otherwise.
	if out, err := exec.Command("setsebool", "-P", "httpd_can_network_connect=1", "httpd_can_sendmail=1").CombinedOutput(); err != nil {
		log.Printf("apache: SELinux settings: %v: %s", err, strings.TrimSpace(string(out)))
	}
	hardenWebHandlers()
	if out, err := exec.Command("httpd", "-t").CombinedOutput(); err != nil {
		return fmt.Errorf("httpd test: %s", strings.TrimSpace(string(out)))
	}
	if webStackSwitching.Load() {
		return nil
	} // the switch starts the servers itself
	if err := exec.Command("systemctl", "enable", "--now", httpdUnit()).Run(); err != nil {
		return fmt.Errorf("httpd start: %w", err)
	}
	if err := reloadHTTPD(); err != nil {
		return fmt.Errorf("httpd reload: %w", err)
	}
	return nil
}

// Account .htaccess files may pick handlers (SetHandler, AddHandler, RewriteRule [H=],
// [P]), and Apache runs as a user that reads every account's app folders. So:
//   - modules whose handlers would run code or leak as apache are not loaded (Lua,
//     server-status/info, the HTTP-type proxies: SSRF); proxy_fcgi stays for PHP;
//   - the stock "www" FPM pools (apache user; phpMyAdmin and webmail) get an
//     open_basedir, so a handler pointed at them cannot run an account's script.
//
// Account pools have their own open_basedir; CGI and SSI exec are off by AllowOverride.
var (
	hardenOffRE   = regexp.MustCompile(`(?m)^([[:blank:]]*LoadModule (?:info|status|lua|cgid?|proxy_(?:ajp|balancer|connect|express|fdpass|ftp|http|http2|hcheck|scgi|uwsgi|wstunnel))_module .*)$`)
	hardenWWWDirs = "/usr/share/phpMyAdmin:/etc/phpMyAdmin:/var/lib/phpMyAdmin:/usr/share/roundcubemail:/etc/roundcubemail:/var/lib/roundcubemail:/var/log/roundcubemail:/usr/share/php:/usr/share/pear:/var/lib/php:/etc/mime.types"
	hardenWWWTmp  = "/var/lib/php/otono-www-tmp" // inside /var/lib/php; the shared /tmp is reachable by account PHP
)

// htaccessOptions are the Options an .htaccess may set. ExecCGI and Includes (SSI exec)
// run nothing once mod_cgi and mod_cgid are unloaded (hardenWebHandlers); while either
// is loaded they stay out, and an .htaccess naming them gives a 500.
func htaccessOptions() string {
	out, _ := exec.Command("httpd", "-M").Output()
	if strings.Contains(string(out), " cgi_module ") || strings.Contains(string(out), " cgid_module ") || len(out) == 0 { // not authnz_fcgi_module
		return "Indexes,SymLinksIfOwnerMatch,MultiViews,IncludesNOEXEC"
	}
	return "Indexes,SymLinksIfOwnerMatch,MultiViews,IncludesNOEXEC,Includes,ExecCGI"
}

// followSymLinks lets .htaccess say FollowSymLinks, as the files of Joomla, Drupal, Magento and OpenCart do. It
// turns Apache's owner check of links off, so it counts only while our module, which checks the owner
// itself, is loaded (apache_owner.go): Apache decides that at each start.
func followSymLinks(options string) string {
	return "        <IfModule otono_links_module>\n            AllowOverride AuthConfig Indexes Limit Options=" + options + ",FollowSymLinks\n        </IfModule>\n"
}

// htaccessDirectives are the FileInfo directives an account's .htaccess may use.
const htaccessDirectives = "RewriteEngine RewriteBase RewriteCond RewriteRule RewriteOptions Redirect RedirectMatch RedirectPermanent RedirectTemp ErrorDocument Header RequestHeader SetEnv UnsetEnv SetEnvIf SetEnvIfNoCase SetEnvIfExpr BrowserMatch BrowserMatchNoCase AddType RemoveType ForceType AddCharset AddDefaultCharset AddEncoding AddLanguage DefaultLanguage LanguagePriority ForceLanguagePriority AddOutputFilterByType AcceptPathInfo FileETag Substitute SetOutputFilter AddOutputFilter RemoveOutputFilter SetHandler AddHandler RemoveHandler"

// remoteIPConf makes Apache see the client address NGINX passes on (X-Forwarded-For
// set by NGINX to the peer address, trusted only from loopback). Without it every request comes from
// 127.0.0.1: .htaccess IP rules, logs and leech protection would see the proxy only.
// otonocombined logs %a (the restored client) where combined logs %h (the proxy).
const remoteIPConfPath = "/etc/httpd/conf.d/00-otono-remoteip.conf"

const remoteIPConf = "# Otono Panel: client address from NGINX (generated; edits are overwritten)\n<IfModule remoteip_module>\n    RemoteIPHeader X-Forwarded-For\n    RemoteIPInternalProxy 127.0.0.1 ::1\n</IfModule>\nLogFormat \"%a %l %u %t \\\"%r\\\" %>s %b \\\"%{Referer}i\\\" \\\"%{User-Agent}i\\\"\" otonocombined\n"

// ensureRemoteIP writes or removes remoteIPConf to match the web stack (see above).
func ensureRemoteIP() {
	if currentStack() == "apache" || currentStack() == "lsws" {
		// Apache (or LiteSpeed) answers clients itself: no proxy header is to be trusted.
		if fileExists(remoteIPConfPath) && os.Remove(remoteIPConfPath) == nil {
			_ = reloadHTTPD()
		}
		return
	}
	old, readErr := os.ReadFile(remoteIPConfPath)
	if readErr == nil && string(old) == remoteIPConf {
		return
	}
	if err := writeFileSynced(remoteIPConfPath, []byte(remoteIPConf), 0644); err != nil {
		log.Printf("web hardening: %v", err)
		return
	}
	if out, err := exec.Command("httpd", "-t").CombinedOutput(); err != nil {
		log.Printf("web hardening: remoteip config refused, removed: %s", strings.TrimSpace(string(out)))
		if readErr == nil {
			_ = writeFileSynced(remoteIPConfPath, old, 0644)
		} else {
			_ = os.Remove(remoteIPConfPath)
		}
		return
	}
	_ = reloadHTTPD()
}

// hardenMu serialises hardenWebHandlers: the start-up goroutine and a web stack install
// may run it at once.
var hardenMu sync.Mutex

// hardenWebHandlers applies the rules described above hardenOffRE. Each change is tested
// (httpd -t, php-fpm -t) and taken back when the test fails.
func hardenWebHandlers() {
	hardenMu.Lock()
	defer hardenMu.Unlock()
	ensureRemoteIP()
	if err := ensureOwnerModule(); err != nil {
		log.Printf("web hardening: %v", err)
	}
	// A web server installed after the homes were closed needs its ACL entry in each.
	refreshClosedHomes()
	restore := map[string][]byte{}
	files, _ := filepath.Glob("/etc/httpd/conf.modules.d/*.conf")
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil || !hardenOffRE.Match(raw) {
			continue
		}
		if os.WriteFile(path, hardenOffRE.ReplaceAll(raw, []byte("#otono-off#$1")), 0644) == nil {
			restore[path] = raw
		}
	}
	if len(restore) > 0 {
		if out, err := exec.Command("httpd", "-t").CombinedOutput(); err != nil {
			log.Printf("web hardening: httpd test failed, modules left loaded: %s", strings.TrimSpace(string(out)))
			for path, raw := range restore {
				_ = os.WriteFile(path, raw, 0644)
			}
		} else {
			_ = reloadHTTPD()
		}
	}
	pools, _ := filepath.Glob("/etc/php-fpm.d/www.conf")
	remi, _ := filepath.Glob("/etc/opt/remi/*/php-fpm.d/www.conf")
	for _, path := range append(pools, remi...) {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		const marker = "\n; Otono Panel: this pool runs as apache"
		block := marker + ", which account .htaccess handlers can reach:\n; it may only run phpMyAdmin and webmail.\nphp_admin_value[open_basedir] = " + hardenWWWDirs + "\nphp_admin_value[upload_tmp_dir] = " + hardenWWWTmp + "\nphp_admin_value[sys_temp_dir] = " + hardenWWWTmp + "\n"
		base := string(raw)
		if i := strings.Index(base, marker); i >= 0 {
			base = base[:i]
		} // an older block of ours is replaced
		if strings.HasSuffix(string(raw), block) || regexp.MustCompile(`(?m)^\s*php_admin_value\[open_basedir\]`).MatchString(base) {
			continue
		}
		if err := os.MkdirAll(hardenWWWTmp, 0700); err != nil {
			continue
		}
		_ = exec.Command("chown", "apache:apache", hardenWWWTmp).Run()
		_ = exec.Command("restorecon", hardenWWWTmp).Run()
		if err := os.WriteFile(path, []byte(base+block), 0644); err != nil {
			continue
		}
		service := "php-fpm"
		if strings.HasPrefix(path, "/etc/opt/remi/") {
			service = strings.Split(path, "/")[4] + "-php-fpm"
		}
		test := exec.Command("php-fpm", "-t")
		if service != "php-fpm" {
			test = exec.Command("/opt/remi/"+strings.Split(path, "/")[4]+"/root/usr/sbin/php-fpm", "-t")
		}
		if out, err := test.CombinedOutput(); err != nil {
			log.Printf("web hardening: %s test failed, left as it was: %s", path, strings.TrimSpace(string(out)))
			_ = os.WriteFile(path, raw, 0644)
			continue
		}
		_ = exec.Command("systemctl", "try-reload-or-restart", service).Run()
	}
}
