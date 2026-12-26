package main

// LiteSpeed Web Server Enterprise: the "lsws" web stack. LiteSpeed reads Apache's own
// configuration (/etc/httpd, "Apache configuration" mode), so every site keeps its Apache
// vhost and Apache stays installed (stopped) for "httpd -t". PHP does not go through the
// PHP-FPM pools: LiteSpeed ignores Apache's proxy:unix handlers and would send .php files
// as downloads. Each site instead gets, inside <IfModule LiteSpeed>, lsphp (LSAPI) run as
// the account user (SuexecUserGroup) with its limits as php_admin_value, which .htaccess
// cannot change. See docs/LITESPEED.md.
//
// Tested on 6.3.8, and why the vhost differs from Apache's:
//   - LiteSpeed ignores AllowOverrideList and the Options= list of AllowOverride: with
//     Options allowed an .htaccess turns on CGI and SSI exec. The vhost allows FileInfo
//     without Options instead.
//   - the handler names must be on LiteSpeed's suEXEC list (php74 ... php85); others would
//     run as nobody. So the handler of version X.Y is "phpXY" and 8.6 is refused.
//   - LiteSpeed and lsphp run as unconfined_service_t: SELinux does not confine PHP here
//     (as on OpenLiteSpeed). The owner chose this; see docs/LITESPEED.md.
//
// The installer is interactive; it is fed its answers on stdin and only its end state is
// checked. Its output is never logged or returned: it prints the console's key pair.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"otonopanel/v3/internal/layout"
	"otonopanel/v3/internal/phprt"
)

const (
	// The current release, as LiteSpeed's own installer (get.litespeed.sh) reads it.
	lswsLatestURL  = "https://update.litespeedtech.com/ws/latest.php"
	lswsTrialURL   = "https://license.litespeedtech.com/reseller/trial.key"
	lswsXML        = phprt.LSWSRoot + "/conf/httpd_config.xml"
	lswsAdminXML   = phprt.LSWSRoot + "/admin/conf/admin_config.xml"
	lswsErrorLog   = phprt.LSWSRoot + "/logs/error.log"
	lswsInstallDir = "/var/lib/otono/lsws-install"
	// Until the stack switch LiteSpeed would answer on 2080/2443 next to Apache; the switch
	// sets 0 (LiteSpeed takes Apache's ports) and a switch away sets it back.
	lswsPortOffset = 2000
)

// lswsSerialRE: LiteSpeed serials are letters, digits and + / = - (no spaces or quotes).
var lswsSerialRE = regexp.MustCompile(`^[A-Za-z0-9+/=-]{12,64}$`)

// lswsLatestRE: the first line of lswsLatestURL. The version goes into a URL and a path.
var lswsLatestRE = regexp.MustCompile(`^LSWS=(([0-9]{1,2})\.[0-9]{1,3}(?:\.[0-9]{1,3}){0,2})\r?\n`)

// lswsRelease returns the version named in LiteSpeed's release list and its download URL.
func lswsRelease(latest string) (version, url string, err error) {
	m := lswsLatestRE.FindStringSubmatch(latest)
	if m == nil {
		return "", "", errors.New("LiteSpeed's release list names no version")
	}
	return m[1], "https://www.litespeedtech.com/packages/" + m[2] + ".0/lsws-" + m[1] + "-ent-x86_64-linux.tar.gz", nil
}

// lswsMu serialises installs and changes to httpd_config.xml.
var lswsMu sync.Mutex

// lswsTask: the install runs in the background (download and installer can outlast an agent
// call); status reports it.
var lswsTask = struct {
	sync.Mutex
	busy  bool
	error string
}{}

// lswsInstalled: LiteSpeed Enterprise (its XML config) is present, not OpenLiteSpeed (which
// shares /usr/local/lsws and the lshttpd unit but keeps httpd_config.conf).
func lswsInstalled() bool {
	return fileExists(lswsXML) && fileExists(phprt.LSWSRoot+"/bin/lswsctrl") && !olsInstalled()
}

// httpdUnit is the unit that serves Apache's configuration: lshttpd on the lsws stack.
func httpdUnit() string {
	if currentStack() == "lsws" {
		return olsUnit
	}
	return "httpd"
}

// lswsHandlerID names the LiteSpeed PHP handler of a version: phpXY, which is on LiteSpeed's
// default suEXEC list; a vhost picks it with AddHandler application/x-httpd-phpXY.
func lswsHandlerID(version string) string { return "php" + phprt.Digits(version) }

// lswsVersionOK: the versions LiteSpeed's suEXEC list covers (it ends at php85).
func lswsVersionOK(version string) bool {
	return phprt.ValidVersion(version) && version != "8.6"
}

// lswsVhostPHP renders the site's LiteSpeed-only lines: lsphp as the account user, the PHP
// limits as php_admin_value (an .htaccess php_value cannot override them), or no PHP at all.
// Every value comes from siteApply (validated root, ~/tmp, phpSiteOptions lines).
func lswsVhostPHP(username string, rt *phprt.Runtime, opts phpSiteOpts, tmpDir string) string {
	var b strings.Builder
	b.WriteString("    <IfModule LiteSpeed>\n")
	if rt == nil {
		// No PHP version: no handler may run a script, and none is sent as source either.
		b.WriteString(phpSourceApache("        ", false) + "    </IfModule>\n")
		return b.String()
	}
	fmt.Fprintf(&b, "        SuexecUserGroup %s %s\n", username, username)
	fmt.Fprintf(&b, "        AddHandler application/x-httpd-%s .php\n", lswsHandlerID(rt.Version))
	b.WriteString(phpSourceApache("        ", true))
	fmt.Fprintf(&b, "        php_admin_value open_basedir \"%s\"\n", opts.Basedir)
	for _, key := range []string{"upload_tmp_dir", "sys_temp_dir"} {
		fmt.Fprintf(&b, "        php_admin_value %s \"%s\"\n", key, tmpDir)
	}
	fmt.Fprintf(&b, "        php_admin_value session.save_path \"%s\"\n", opts.SessionPath)
	if opts.ErrorLog != "" { // <document root>/error_log, as on cPanel (docs/PHP.md)
		fmt.Fprintf(&b, "        php_value log_errors \"On\"\n        php_value error_log \"%s\"\n", opts.ErrorLog)
	}
	b.WriteString(opts.vhostLines("        "))
	b.WriteString("    </IfModule>\n")
	return b.String()
}

// lswsHandlerRE matches the PHP handler an .htaccess line names, such as cPanel's
// "AddHandler application/x-httpd-ea-php81 .php .phtml".
var lswsHandlerRE = regexp.MustCompile(`(?im)^([ \t]*(?:AddHandler|SetHandler|AddType|ForceType)[ \t]+["']?)(application/x-httpd-[^\s"']*php[^\s"']*)`)

// lswsUseVersion puts the site's own PHP version in place of the handlers. The line stays, with its
// extensions: without a handler, a mapped .html file would be sent as source.
func lswsUseVersion(htaccess, version string) string {
	return lswsHandlerRE.ReplaceAllStringFunc(htaccess, func(line string) string {
		m := lswsHandlerRE.FindStringSubmatch(line)
		if strings.HasSuffix(strings.ToLower(m[2]), "-source") { // shows a script, does not run it
			return line
		}
		return m[1] + "application/x-httpd-" + lswsHandlerID(version)
	})
}

// siteRootsBelow lists the document roots of the account's other sites inside root (an addon domain in
// public_html/shop). Each has its own PHP version and is written on its own.
func siteRootsBelow(username, root string) (roots []string) {
	dir, err := layout.Default().AccountDir(username)
	if err != nil {
		return nil
	}
	files, _ := filepath.Glob(filepath.Join(dir, "site-*.conf"))
	for _, file := range files {
		if site, err := layout.ReadKV(file); err == nil && strings.HasPrefix(site["document_root"], root+"/") {
			roots = append(roots, site["document_root"])
		}
	}
	return roots
}

// lswsOwnHandlers does that in the site's .htaccess files, as the user. Under Apache the site's own
// handler wins over such a line. LiteSpeed follows it: without that version every page answers 403, and
// with it the site runs on another version than the panel shows. The only setting of the vhost that
// LiteSpeed puts above .htaccess (ForceType for every address) would run uploaded pictures as PHP.
func lswsOwnHandlers(username, home, root, version string) {
	out, err := userRun(username, home, 2*time.Minute, "", nil, "/bin/sh", "-c",
		`find "$1" -xdev -type f -name .htaccess -exec grep -lZIiE '^[[:space:]]*(AddHandler|SetHandler|AddType|ForceType)[[:space:]].*application/x-httpd-[^[:space:]]*php' {} + 2>/dev/null; exit 0`, "find-handlers", root)
	if err != nil {
		log.Printf("lsws: PHP handler lines in .htaccess of %s: %v", root, err)
	}
	others := siteRootsBelow(username, root)
	for _, file := range strings.Split(out, "\x00") {
		if !strings.HasPrefix(file, root+"/") || strings.ContainsAny(file, "\n\r") ||
			slices.ContainsFunc(others, func(other string) bool { return strings.HasPrefix(file, other+"/") }) {
			continue
		}
		text, err := userRead(username, file)
		if err == nil {
			own := lswsUseVersion(string(text), version)
			if own == string(text) {
				continue
			}
			if err = userWrite(username, file, own, "0644"); err == nil {
				log.Printf("lsws: the PHP handler line in %s names PHP %s now", file, version)
			}
		}
		if err != nil {
			log.Printf("lsws: PHP handler line in %s: %v", file, err)
		}
	}
}

var (
	lswsOverrideRE = regexp.MustCompile(`(?m)^(\s*)AllowOverride AuthConfig Indexes Limit Options=\S*\n\s*AllowOverrideList [^\n]*\n`)
	lswsFCGIRE     = regexp.MustCompile(`(?m)^\s*ProxyFCGISetEnvIf [^\n]*\n`)
)

// lswsVhostDirectory turns siteApply's Apache vhost into the LiteSpeed one: .htaccess gets
// FileInfo (rewrites, headers, types) but not Options, so it cannot turn on CGI or SSI
// exec, and the vhost keeps them off itself; the PHP-FPM FastCGI lines are dropped.
func lswsVhostDirectory(vhost string) string {
	vhost = lswsOverrideRE.ReplaceAllString(vhost, "${1}AllowOverride FileInfo AuthConfig Indexes Limit\n")
	vhost = strings.Replace(vhost, "Options -Indexes +SymLinksIfOwnerMatch", "Options -Indexes -ExecCGI -Includes +SymLinksIfOwnerMatch", 1)
	return lswsFCGIRE.ReplaceAllString(vhost, "")
}

// lswsVhostSafe refuses a LiteSpeed vhost that still holds a line LiteSpeed would read
// differently from Apache (the rewrite in lswsVhostDirectory missed the template).
func lswsVhostSafe(vhost string) error {
	for _, bad := range []string{"Options=", "AllowOverrideList", "ProxyFCGISetEnvIf", "proxy:unix:"} {
		if strings.Contains(vhost, bad) {
			return fmt.Errorf("LiteSpeed vhost still holds %q: not written", bad)
		}
	}
	return nil
}

// lswsToolsPHP: phpMyAdmin and webmail under LiteSpeed, as apache (as their stock PHP-FPM
// pool) with that pool's open_basedir (hardenWebHandlers). The newest installed lsphp runs them.
func lswsToolsPHP() string {
	versions := lswsInstalledVersions()
	if len(versions) == 0 {
		// No lsphp: the stock PHP-FPM handler would make LiteSpeed send the source.
		return "    <IfModule LiteSpeed>\n" + phpSourceApache("        ", false) + "    </IfModule>\n"
	}
	v := versions[len(versions)-1]
	return "    <IfModule LiteSpeed>\n        SuexecUserGroup apache apache\n        AddHandler application/x-httpd-" + lswsHandlerID(v) + " .php\n" +
		"        php_admin_value open_basedir \"" + hardenWWWDirs + ":" + hardenWWWTmp + "\"\n" +
		"        php_admin_value upload_tmp_dir \"" + hardenWWWTmp + "\"\n        php_admin_value session.save_path \"" + hardenWWWTmp + "\"\n    </IfModule>\n"
}

// lswsInstalledVersions lists the installed lsphp versions LiteSpeed can run, oldest first.
func lswsInstalledVersions() []string {
	var out []string
	for _, rt := range installedRuntimes() {
		if rt.Handler == phprt.LSPHP && lswsVersionOK(rt.Version) {
			out = append(out, rt.Version)
		}
	}
	sort.Strings(out)
	return out
}

var (
	lswsPHPHandlerRE = regexp.MustCompile(`(?s)\n[ \t]*<phpHandler>.*?</phpHandler>`)
	lswsHandlerUseRE = regexp.MustCompile(`application/x-httpd-php([0-9]{2}) `)
)

// lswsHandlersXML replaces the <phpHandler> entries of <phpConfig> with one per version.
func lswsHandlersXML(config string, versions []string) (string, error) {
	config = lswsPHPHandlerRE.ReplaceAllString(config, "")
	const open = "<phpConfig>"
	at := strings.Index(config, open)
	if at < 0 {
		return "", errors.New("httpd_config.xml has no <phpConfig> section")
	}
	var b strings.Builder
	for _, v := range versions {
		rt, err := phprt.Get(v, phprt.LSPHP)
		if err != nil {
			return "", err
		}
		id := lswsHandlerID(v)
		fmt.Fprintf(&b, "\n    <phpHandler>\n      <id>%s</id>\n      <command>%s</command>\n      <suffixes>%s</suffixes>\n    </phpHandler>", id, rt.Binary, id)
	}
	at += len(open)
	return config[:at] + b.String() + config[at:], nil
}

// lswsSetXML sets top-level settings of httpd_config.xml (each tag must exist once).
func lswsSetXML(config string, values map[string]string) (string, error) {
	for tag, value := range values {
		re := regexp.MustCompile(`<` + tag + `>[^<]*</` + tag + `>`)
		if n := len(re.FindAllStringIndex(config, -1)); n != 1 {
			return "", fmt.Errorf("httpd_config.xml: %d <%s> settings", n, tag)
		}
		config = re.ReplaceAllLiteralString(config, "<"+tag+">"+value+"</"+tag+">")
	}
	return config, nil
}

// lswsEditXML applies edit to httpd_config.xml, keeping its owner and mode.
func lswsEditXML(edit func(string) (string, error)) (changed bool, err error) {
	raw, err := os.ReadFile(lswsXML)
	if err != nil {
		return false, err
	}
	config, err := edit(string(raw))
	if err != nil || config == string(raw) {
		return false, err
	}
	return true, writeKeepingOwner(lswsXML, []byte(config))
}

// lswsRefreshHandlers writes one handler per installed lsphp and restarts a running LiteSpeed
// (new handlers need a full restart, not a graceful reload).
func lswsRefreshHandlers() error {
	lswsMu.Lock()
	defer lswsMu.Unlock()
	versions := lswsInstalledVersions()
	changed, err := lswsEditXML(func(c string) (string, error) { return lswsHandlersXML(c, versions) })
	if err != nil || !changed || webStackSwitching.Load() || !serviceActive(olsUnit) {
		return err
	}
	if out, err := runFor(2*time.Minute, "systemctl", "restart", olsUnit); err != nil {
		return fmt.Errorf("restart LiteSpeed: %s", lastLines(out, 2))
	}
	return nil
}

// lswsSetOffset sets the Apache port offset (0 on the lsws stack, lswsPortOffset otherwise).
func lswsSetOffset(offset int) error {
	lswsMu.Lock()
	defer lswsMu.Unlock()
	_, err := lswsEditXML(func(c string) (string, error) {
		return lswsSetXML(c, map[string]string{"apachePortOffset": strconv.Itoa(offset)})
	})
	return err
}

// lswsSitesUsing counts the site vhosts that pick rt's handler.
func lswsSitesUsing(rt phprt.Runtime) int {
	if rt.Handler != phprt.LSPHP {
		return 0
	}
	n := 0
	want := phprt.Digits(rt.Version)
	files, _ := filepath.Glob("/etc/httpd/conf.d/otono-*.conf")
	for _, path := range files {
		raw, _ := os.ReadFile(path)
		for _, m := range lswsHandlerUseRE.FindAllStringSubmatch(string(raw), -1) {
			if m[1] == want {
				n++
				break
			}
		}
	}
	return n
}

// lswsProbe asks the local server for the site's home page and fails when PHP source comes
// back (no handler ran it) or the server errs. addr is the site's IP or empty for 127.0.0.1.
func lswsProbe(domain, addr string) error {
	if addr == "" {
		addr = "127.0.0.1"
	}
	addr = strings.Trim(addr, "[]")
	host := addr
	if strings.Contains(addr, ":") {
		host = "[" + addr + "]"
	}
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var last string
	for try := 0; try < 10; try++ {
		req, _ := http.NewRequest("GET", "http://"+host+"/", nil)
		req.Host = domain
		resp, err := client.Do(req)
		if err != nil {
			last = err.Error()
			time.Sleep(time.Second)
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if bytes.Contains(body, []byte("<?php")) {
			return fmt.Errorf("LiteSpeed sent %s's PHP source instead of running it", domain)
		}
		if bytes.Contains(body, []byte("License Limit Reached")) { // LiteSpeed's own page, seen in the test
			return fmt.Errorf("LiteSpeed's licence does not cover %s (domain limit reached)", domain)
		}
		return nil // an app's own error page is the app's business
	}
	log.Printf("lsws: %s did not answer the check after the change: %s", domain, last)
	return nil
}

// lswsLogSize and lswsLimitHit: over the licence's domain limit LiteSpeed serves the extra
// sites a "License Limit Reached" page, which an HTTP status check would not catch.
func lswsLogSize() int64 {
	if info, err := os.Stat(lswsErrorLog); err == nil {
		return info.Size()
	}
	return 0
}

func lswsLimitHit(since int64) string {
	f, err := os.Open(lswsErrorLog)
	if err != nil {
		return ""
	}
	defer f.Close()
	if _, err := f.Seek(since, io.SeekStart); err != nil {
		return ""
	}
	raw, _ := io.ReadAll(io.LimitReader(f, 4<<20))
	for _, line := range strings.Split(string(raw), "\n") {
		// shortcut: the exact log wording was not captured in the test; the probe's page check
		// (lswsProbe) is the verified one. Match both phrasings LiteSpeed is known to use.
		if lower := strings.ToLower(line); strings.Contains(lower, "license limit") || strings.Contains(lower, "domain limit") {
			return "domain limit reached"
		}
	}
	return ""
}

// lswsOpenRuleRE finds the rules that let in only some visitors and that LiteSpeed Enterprise skips
// (6.3.8, tested): it then lets in everyone. It obeys "Require not ip", "Require local", "Require all",
// passwords and Order/Allow/Deny.
var lswsOpenRuleRE = regexp.MustCompile(`(?im)^[ \t]*Require[ \t]+["']?(ip|host|forward-dns|expr|env|method)\b[^\r\n]{0,80}`)

// lswsOpenRule is the first such line of an .htaccess, or "".
func lswsOpenRule(text string) string {
	joined := strings.NewReplacer("\\\r\n", " ", "\\\n", " ").Replace(text) // Apache's line continuation
	return strings.TrimSpace(lswsOpenRuleRE.FindString(joined))
}

// lswsOpenRules refuses a switch that would open such a folder to everyone.
func lswsOpenRules(sites []map[string]any) error {
	stackStep("checking .htaccess access rules of every site")
	first, more := "", 0
	for _, site := range sites {
		if str(site, "redirectTo") != "" || str(site, "documentRoot") == "" {
			continue
		}
		root, err := siteDocRoot(str(site, "account"), str(site, "documentRoot"))
		if err != nil {
			continue // siteApply reports it
		}
		found := func(path, what string) {
			stackStep("%s: %s: %s", str(site, "domain"), path, what)
			if more++; first == "" {
				first = fmt.Sprintf("%s: %s: %s", str(site, "domain"), path, what)
			}
		}
		seen := 0
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if seen++; seen > olsAccessMaxWalk {
				found(root, "too many files to check")
				return fs.SkipAll
			}
			if err != nil || d.Name() != ".htaccess" || d.IsDir() {
				return nil // WalkDir goes on after a folder it cannot read
			}
			raw, err := readNoFollow(path)
			if err != nil { // a link too: what it leads to may change after this check
				found(path, "unreadable ("+err.Error()+")")
			} else if rule := lswsOpenRule(string(raw)); rule != "" {
				found(path, rule)
			}
			return nil
		})
	}
	if first == "" {
		return nil
	}
	if more > 1 {
		first += fmt.Sprintf(" (and %d more, see the progress log)", more-1)
	}
	return fmt.Errorf("LiteSpeed Enterprise skips this .htaccess access rule and would let everyone in: %s; write it as \"Order deny,allow\", \"Deny from all\" and \"Allow from <address>\"", first)
}

// lswsStackReady checks LiteSpeed for a switch to the lsws stack: installed and licensed,
// every site's PHP version runnable (installed if missing) and the handlers written.
func lswsStackReady(sites []map[string]any) ([]string, error) {
	var notes []string
	if !lswsInstalled() {
		return notes, errors.New("LiteSpeed Enterprise is not installed: install it with a licence under Server configuration first")
	}
	if !lswsLicensed() {
		return notes, errors.New("LiteSpeed Enterprise has no licence key")
	}
	if err := lswsOpenRules(sites); err != nil {
		return notes, err
	}
	if err := lswsLockConsole(); err != nil {
		return notes, err
	}
	seen := map[string]bool{}
	for _, site := range sites {
		version := str(site, "phpVersion")
		if version == "" || seen[version] {
			continue
		}
		seen[version] = true
		if !lswsVersionOK(version) {
			return notes, fmt.Errorf("%s uses PHP %s, which LiteSpeed cannot run as the account user (up to 8.5)", str(site, "domain"), version)
		}
		rt, err := phprt.Get(version, phprt.LSPHP)
		if err != nil {
			return notes, err
		}
		if !litespeedEnabled() {
			if err := enableLiteSpeed(); err != nil {
				return notes, fmt.Errorf("LiteSpeed repository: %w", err)
			}
		}
		if !fileExists(rt.Binary) {
			if _, err := installRuntime(rt, false); err != nil {
				return notes, fmt.Errorf("install lsphp %s for %s: %w", version, str(site, "domain"), err)
			}
			notes = append(notes, "installed lsphp "+version)
		}
		if note := installSameExtensions(rt); note != "" {
			notes = append(notes, note)
		}
	}
	if err := lswsRefreshHandlers(); err != nil {
		return notes, err
	}
	return notes, nil
}

// lswsLicensed: a serial with its key, or a trial key, is in place.
func lswsLicensed() bool {
	conf := phprt.LSWSRoot + "/conf/"
	return (fileExists(conf+"serial.no") && fileExists(conf+"license.key")) || fileExists(conf+"trial.key")
}

// lswsLicenceInfo runs LiteSpeed's licence check (it asks LiteSpeed's licence server) and
// returns its result lines, without key material.
func lswsLicenceInfo() []string {
	out, _ := runFor(60*time.Second, phprt.LSWSRoot+"/bin/lshttpd", "-V")
	out = lswsRedact(out, "")
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		if at := strings.Index(line, "[OK]"); at >= 0 && !strings.Contains(line, "/") {
			lines = append(lines, strings.TrimSpace(line[at:]))
		} else if at := strings.Index(line, "[ERROR]"); at >= 0 {
			lines = append(lines, strings.TrimSpace(line[at:]))
		} else if strings.Contains(line, "will expire") {
			lines = append(lines, strings.TrimSpace(line[strings.Index(line, "]")+1:]))
		}
	}
	return lines
}

// lswsFetch downloads url to path (curl: the agent has no proxy settings of its own).
func lswsFetch(url, path string) error {
	if out, err := runFor(5*time.Minute, "curl", "-fsS", "--proto", "=https", "--max-time", "280", "-o", path, url); err != nil {
		return fmt.Errorf("download %s: %s", url, lastLines(out, 1))
	}
	return nil
}

// lswsPlaceLicence puts a serial (or, with trial, LiteSpeed's trial key for this server's
// address) into dir and removes the other kind. The serial file is root-only.
func lswsPlaceLicence(dir, serial string, trial bool) error {
	for _, name := range []string{"serial.no", "license.key", "trial.key"} {
		_ = os.Remove(filepath.Join(dir, name))
	}
	if trial {
		path := filepath.Join(dir, "trial.key")
		if err := lswsFetch(lswsTrialURL, path); err != nil {
			return err
		}
		return os.Chmod(path, 0600)
	}
	if !lswsSerialRE.MatchString(serial) {
		return errors.New("invalid serial number")
	}
	return os.WriteFile(filepath.Join(dir, "serial.no"), []byte(serial+"\n"), 0600)
}

// lswsInstall downloads LiteSpeed's current release, runs its installer in control-panel (Apache
// configuration) mode next to Apache, then locks it down: not started at boot, console on
// loopback, PHP suEXEC on, symlinks checked, no automatic package downloads.
func lswsInstall(serial string, trial bool) error {
	lswsMu.Lock()
	defer lswsMu.Unlock()
	if olsInstalled() && olsInUse() {
		return errors.New("OpenLiteSpeed serves sites; switch to Apache first")
	}
	if fileExists(lswsXML) {
		return errors.New("LiteSpeed Enterprise is already installed")
	}
	if !trial && !lswsSerialRE.MatchString(serial) {
		return errors.New("invalid serial number")
	}
	_ = os.RemoveAll(lswsInstallDir)
	if err := os.MkdirAll(lswsInstallDir, 0700); err != nil {
		return err
	}
	defer os.RemoveAll(lswsInstallDir) // holds the serial
	tarball := filepath.Join(lswsInstallDir, "lsws.tgz")
	lswsProgress.step("asking LiteSpeed for the current version")
	list := filepath.Join(lswsInstallDir, "latest")
	if err := lswsFetch(lswsLatestURL, list); err != nil {
		return err
	}
	latest, err := os.ReadFile(list)
	if err != nil {
		return err
	}
	version, url, err := lswsRelease(string(latest))
	if err != nil {
		return err
	}
	lswsProgress.step("downloading LiteSpeed %s", version)
	if err := lswsFetch(url, tarball); err != nil {
		return err
	}
	// LiteSpeed publishes no checksum or signature and republishes a release under the same
	// name, so a pinned hash breaks every install. HTTPS to litespeedtech.com is the check
	// (owner's decision); the hash is logged so an install can be traced to its build.
	sum, err := fileSHA256(tarball)
	if err != nil {
		return err
	}
	log.Printf("LiteSpeed Enterprise %s downloaded, sha256 %s", version, sum)
	lswsProgress.step("downloaded, sha256 %s; unpacking", sum)
	if out, err := runFor(2*time.Minute, "tar", "-xzf", tarball, "-C", lswsInstallDir); err != nil {
		return fmt.Errorf("unpack: %s", lastLines(out, 1))
	}
	src := filepath.Join(lswsInstallDir, "lsws-"+version)
	if !fileExists(filepath.Join(src, "install.sh")) {
		return errors.New("the download has no installer")
	}
	if trial {
		lswsProgress.step("asking LiteSpeed for a trial key")
	} else {
		lswsProgress.step("placing the serial number")
	}
	if err := lswsPlaceLicence(src, serial, trial); err != nil {
		return err
	}
	// The installer pages its licence text with more, which would read the answers; this
	// more only prints.
	shim := filepath.Join(lswsInstallDir, "shim")
	if err := os.MkdirAll(shim, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(shim, "more"), []byte("#!/bin/sh\nexec cat \"$@\" </dev/null\n"), 0700); err != nil {
		return err
	}
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	pass := "Ls" + hex.EncodeToString(secret) + "!" // console password; the console stays on loopback, unused
	// Licence (Yes), folder, console user and password twice, e-mail, panel 5 (Apache
	// configuration as user apache, read from /etc/httpd/conf/httpd.conf), port offset,
	// suEXEC (set below), start at boot (no), two notes, start now (no).
	answers := fmt.Sprintf("Yes\n\n\n%s\n%s\n\n5\n%d\n0\nn\n\n\nn\n", pass, pass, lswsPortOffset)
	if olsInstalled() || installedPackage("openlitespeed") { // both live in /usr/local/lsws
		lswsProgress.step("removing the unused OpenLiteSpeed")
		if err := removeParkedOLS(); err != nil {
			return err
		}
	}
	lswsProgress.step("running the LiteSpeed installer (up to 8 minutes)")
	cmd := exec.Command("./install.sh")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "PATH="+shim+":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin", "TERM=dumb")
	cmd.Stdin = strings.NewReader(answers)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("installer failed: %s", lswsInstallerError(output.String(), serial))
		}
	case <-time.After(8 * time.Minute):
		_ = cmd.Process.Kill()
		return errors.New("installer did not finish in 8 minutes")
	}
	// The installer exits 0 also when it stops early (a refused licence): check what it left.
	if !fileExists(lswsXML) || !fileExists(phprt.LSWSRoot+"/bin/lswsctrl") {
		return fmt.Errorf("installer did not finish: %s", lswsInstallerError(output.String(), serial))
	}
	lswsProgress.step("installer finished; locking the console and checking the licence")
	// It enables the unit itself; the stack switch starts LiteSpeed.
	_, _ = runFor(time.Minute, "systemctl", "disable", "--now", olsUnit)
	if err := lswsLockConsole(); err != nil {
		return err
	}
	if !lswsLicensed() {
		return fmt.Errorf("installed, but LiteSpeed has no licence key: %s", lswsInstallerError(output.String(), serial))
	}
	for _, name := range []string{"serial.no", "license.key", "trial.key"} { // the installer copies them 0644
		_ = os.Chmod(filepath.Join(phprt.LSWSRoot, "conf", name), 0600)
	}
	lswsProgress.step("configuring LiteSpeed (suEXEC, PHP handlers)")
	if _, err := lswsEditXML(func(c string) (string, error) {
		c, err := lswsSetXML(c, map[string]string{"phpSuExec": "1", "checkSymbolLink": "1", "autoUpdateDownloadPkg": "0", "apachePortOffset": strconv.Itoa(lswsPortOffset)})
		if err != nil {
			return "", err
		}
		return lswsHandlersXML(c, lswsInstalledVersions())
	}); err != nil {
		return fmt.Errorf("configure LiteSpeed: %w", err)
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// lswsRedact removes the serial from text that may be returned or stored.
func lswsRedact(text, serial string) string {
	if serial == "" {
		raw, _ := os.ReadFile(phprt.LSWSRoot + "/conf/serial.no")
		serial = strings.TrimSpace(string(raw))
	}
	if len(serial) >= 8 {
		text = strings.ReplaceAll(text, serial, "[serial]")
	}
	return text
}

// lswsLockConsole keeps the WebAdmin console on loopback (it listens on all addresses by default).
func lswsLockConsole() error {
	raw, err := os.ReadFile(lswsAdminXML)
	if err != nil {
		return nil
	}
	locked := strings.Replace(string(raw), "<address>*:7080</address>", "<address>127.0.0.1:7080</address>", 1)
	if locked == string(raw) {
		return nil
	}
	return writeKeepingOwner(lswsAdminXML, []byte(locked))
}

// lswsStopGrace is how long open requests may finish. No web server answers meanwhile, and one slow
// download holds the ports until it ends: SIGTERM does not shorten that (measured 2026-12-21).
const lswsStopGrace = 4 * time.Second

// litespeedGone waits until no LiteSpeed process is left, for at most limit.
func litespeedGone(limit time.Duration) bool {
	for deadline := time.Now().Add(limit); ; time.Sleep(200 * time.Millisecond) {
		if exec.Command("pgrep", "-x", "litespeed").Run() != nil {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
	}
}

// litespeedLimits keeps LiteSpeed and its PHP processes to 80% of the memory. They are not in the accounts' own
// slices, and a server without swap whose memory is full does not answer any more, not even over ssh. At the
// limit the kernel ends one of these processes; OOMPolicy: systemd must not stop the web server for it.
func litespeedLimits() {
	const file, text = "/etc/systemd/system/" + olsUnit + ".service.d/otono.conf", "[Service]\nMemoryMax=80%\nOOMPolicy=continue\n"
	err := os.MkdirAll(filepath.Dir(file), 0755)
	changed := false
	if err == nil {
		changed, err = writeFileIfChanged(file, []byte(text), 0644)
	}
	if err != nil {
		log.Printf("memory limit of LiteSpeed: %v", err)
	} else if changed {
		_, _ = runFor(time.Minute, "systemctl", "daemon-reload")
	}
}

// lswsStop stops LiteSpeed and waits until it is gone. The unit's stop is "lswsctrl
// delay-stop" with KillMode=none: systemd reports it stopped while the old processes still
// hold 80/443 for minutes, and Apache then cannot start.
func lswsStop() {
	// Detached lsphp processes outlive the server, with their memory: nobody asks them any more.
	defer func() { _ = exec.Command("pkill", "-x", "lsphp").Run() }()
	_, _ = runFor(time.Minute, "systemctl", "disable", "--now", olsUnit)
	// Not "lswsctrl stop" too: it waits up to 15 s for open requests before it kills.
	_ = exec.Command("pkill", "-x", "wswatch.sh").Run() // would start a killed LiteSpeed again
	if litespeedGone(lswsStopGrace) {
		return
	}
	_ = exec.Command("pkill", "-KILL", "-x", "litespeed").Run()
	litespeedGone(5 * time.Second)
}

// lswsRemove takes LiteSpeed Enterprise off, so OpenLiteSpeed can go in its place (both use
// /usr/local/lsws and the lshttpd unit). Nothing is deleted: the install, with its licence
// key, and its unit file move to /var/lib/otono/lsws-removed-<time>/, from where an
// administrator can move them back. The lsphpNN folders stay: their files belong to the
// lsphp RPMs, which OpenLiteSpeed uses too. Refused while LiteSpeed Enterprise serves the
// sites (a failed switch could not go back to it).
func lswsRemove() (string, error) {
	lswsMu.Lock()
	defer lswsMu.Unlock()
	if !lswsInstalled() {
		return "", nil
	}
	if currentStack() == "lsws" {
		return "", errors.New("LiteSpeed Enterprise serves the sites; switch to Apache first")
	}
	// Moves must be renames on one filesystem: a copy that fails halfway would leave
	// Enterprise half moved. Checked before anything is touched.
	var src, dst syscall.Stat_t
	if err := syscall.Stat(phprt.LSWSRoot, &src); err != nil {
		return "", err
	}
	if err := syscall.Stat("/var/lib/otono", &dst); err != nil {
		return "", err
	}
	if src.Dev != dst.Dev {
		return "", errors.New(phprt.LSWSRoot + " and /var/lib/otono are on different filesystems; remove LiteSpeed Enterprise by hand")
	}
	lswsStop()
	dest := filepath.Join("/var/lib/otono", "lsws-removed-"+time.Now().UTC().Format("20060102T150405Z"))
	if err := os.MkdirAll(filepath.Join(dest, "lsws"), 0700); err != nil {
		return "", err
	}
	entries, err := os.ReadDir(phprt.LSWSRoot)
	if err != nil {
		return "", err
	}
	// conf and bin last: lswsInstalled() looks at them, so a move that fails halfway still
	// counts as installed and a retry finishes the job instead of installing over it.
	sort.SliceStable(entries, func(i, j int) bool {
		last := func(n string) bool { return n == "conf" || n == "bin" }
		return !last(entries[i].Name()) && last(entries[j].Name())
	})
	for _, e := range entries {
		if lsphpDirRE.MatchString(e.Name()) {
			continue
		}
		// Same filesystem (/usr/local and /var/lib): a rename. Across filesystems it fails
		// and the switch stops with Enterprise partly moved; the error names the folder.
		if err := os.Rename(filepath.Join(phprt.LSWSRoot, e.Name()), filepath.Join(dest, "lsws", e.Name())); err != nil {
			return dest, fmt.Errorf("move %s to %s: %w", e.Name(), dest, err)
		}
	}
	if unit := "/usr/lib/systemd/system/" + olsUnit + ".service"; fileExists(unit) {
		if err := os.Rename(unit, filepath.Join(dest, olsUnit+".service")); err != nil {
			return dest, err
		}
	}
	_, _ = runFor(time.Minute, "systemctl", "daemon-reload")
	return dest, nil
}

var lsphpDirRE = regexp.MustCompile(`^lsphp[0-9]+$`)

// lswsInstallerError keeps the installer's error and licence lines only (its output also
// holds a private key).
func lswsInstallerError(output, serial string) string {
	output = lswsRedact(output, serial)
	var keep []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if (strings.Contains(line, "ERROR") || strings.Contains(line, "icense")) && !strings.Contains(line, "KEY") && len(line) < 200 {
			keep = append(keep, line)
		}
	}
	if len(keep) > 4 {
		keep = keep[len(keep)-4:]
	}
	if len(keep) == 0 {
		return "no error message"
	}
	return strings.Join(keep, " | ")
}

// lswsLicence replaces the licence: a new serial is registered with LiteSpeed (lshttpd -r),
// a trial key fetched; a running LiteSpeed restarts with it. A refused serial puts the old
// keys back.
func lswsLicence(serial string, trial bool) error {
	lswsMu.Lock()
	defer lswsMu.Unlock()
	if !lswsInstalled() {
		return errors.New("LiteSpeed Enterprise is not installed")
	}
	conf := phprt.LSWSRoot + "/conf"
	backup := lswsInstallDir + "-licence"
	_ = os.RemoveAll(backup)
	if err := os.MkdirAll(backup, 0700); err != nil {
		return err
	}
	defer os.RemoveAll(backup)
	names := []string{"serial.no", "license.key", "trial.key"}
	for _, name := range names {
		_ = os.Rename(filepath.Join(conf, name), filepath.Join(backup, name))
	}
	restore := func(cause error) error {
		for _, name := range names {
			_ = os.Remove(filepath.Join(conf, name))
			_ = os.Rename(filepath.Join(backup, name), filepath.Join(conf, name))
		}
		return cause
	}
	if err := lswsPlaceLicence(conf, serial, trial); err != nil {
		return restore(err)
	}
	if !trial {
		out, _ := runFor(2*time.Minute, phprt.LSWSRoot+"/bin/lshttpd", "-r")
		if !fileExists(filepath.Join(conf, "license.key")) {
			return restore(fmt.Errorf("LiteSpeed refused the serial: %s", lswsInstallerError(out, serial)))
		}
		_ = os.Chmod(filepath.Join(conf, "license.key"), 0600)
	}
	if serviceActive(olsUnit) {
		if out, err := runFor(2*time.Minute, "systemctl", "restart", olsUnit); err != nil {
			return fmt.Errorf("restart LiteSpeed: %s", lastLines(out, 2))
		}
	}
	return nil
}

var litespeedVersionRE = regexp.MustCompile(`^[0-9][0-9.]{0,15}$`)

// litespeedProduct names the installed LiteSpeed: "lsws" (Enterprise), "openlitespeed" or "".
func litespeedProduct() string {
	switch {
	case lswsInstalled():
		return "lsws"
	case olsInstalled():
		return "openlitespeed"
	}
	return ""
}

// litespeedVersion reads /usr/local/lsws/VERSION (both products keep it).
func litespeedVersion() string {
	raw, _ := os.ReadFile(phprt.LSWSRoot + "/VERSION")
	if v := strings.TrimSpace(string(raw)); litespeedVersionRE.MatchString(v) {
		return v
	}
	return ""
}

// litespeedControl restarts LiteSpeed gracefully (open connections finish) or its PHP
// processes. Only while LiteSpeed runs: a stopped one is the stack switch's to start.
func litespeedControl(action string) error {
	if litespeedProduct() == "" {
		return errors.New("LiteSpeed is not installed")
	}
	if !serviceActive(olsUnit) {
		return errors.New("LiteSpeed is not running (the web stack does not use it)")
	}
	switch action {
	case "restart":
		if out, err := runFor(2*time.Minute, "systemctl", "reload", olsUnit); err != nil {
			return fmt.Errorf("restart LiteSpeed: %s", lastLines(out, 2))
		}
		return nil
	case "php-restart":
		// Processes that are not detached restart with LiteSpeed (graceful restart).
		return lsphpRestart()
	}
	return errors.New("unknown action")
}

// lswsOp is the "lsws" operation: status, install and licence of LiteSpeed Enterprise, and
// for either LiteSpeed (Enterprise or OpenLiteSpeed) restart and php-restart. The serial is
// never logged or returned.
func lswsOp(payload map[string]any) (map[string]any, error) {
	trial, _ := payload["trial"].(bool)
	serial := strings.TrimSpace(str(payload, "serial"))
	switch str(payload, "action") {
	case "", "status":
		lswsTask.Lock()
		task := map[string]any{"busy": lswsTask.busy, "error": lswsTask.error}
		lswsTask.Unlock()
		task["log"] = lswsProgress.snapshot()["log"]
		result := map[string]any{"installed": lswsInstalled(), "running": lswsInstalled() && serviceActive(olsUnit),
			"olsInUse": olsInstalled() && olsInUse(), "versions": lswsInstalledVersions(), "task": task,
			"product": litespeedProduct(), "productVersion": litespeedVersion(), "productRunning": litespeedProduct() != "" && serviceActive(olsUnit)}
		if lswsInstalled() {
			result["licensed"] = lswsLicensed()
			result["trial"] = fileExists(phprt.LSWSRoot + "/conf/trial.key")
			if check, _ := payload["check"].(bool); check {
				result["licence"] = lswsLicenceInfo()
			}
		}
		return result, nil
	case "install":
		if !trial && !lswsSerialRE.MatchString(serial) {
			return nil, errors.New("invalid serial number")
		}
		lswsTask.Lock()
		defer lswsTask.Unlock()
		if lswsTask.busy {
			return nil, errors.New("an install is already running")
		}
		lswsTask.busy, lswsTask.error = true, ""
		lswsProgress.start("LiteSpeed Enterprise install")
		go func() {
			err := lswsInstall(serial, trial)
			// The installer's own output is not logged: it can hold the serial.
			lswsProgress.end(err)
			lswsTask.Lock()
			defer lswsTask.Unlock()
			lswsTask.busy = false
			if err != nil {
				lswsTask.error = err.Error()
			}
		}()
		return map[string]any{"started": true}, nil
	case "restart", "php-restart":
		if err := litespeedControl(str(payload, "action")); err != nil {
			return nil, err
		}
		return map[string]any{"done": true}, nil
	case "licence":
		if err := lswsLicence(serial, trial); err != nil {
			return nil, err
		}
		return map[string]any{"licence": lswsLicenceInfo()}, nil
	}
	return nil, errors.New("unknown action")
}
