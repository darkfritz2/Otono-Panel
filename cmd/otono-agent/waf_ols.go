package main

// ModSecurity on the OpenLiteSpeed web stack: its own module (libmodsecurity 3) with the OWASP rules
// the panel keeps for Apache. Apache still runs behind it (phpMyAdmin, webmail), so installing, trying
// and switching the rules stays as it is (waf_crs_update.go); this file hands the result on.
//
// The engine is on for the whole server and a site turns it off or down in its own vhost: only there is
// it tied to the site that answers, whatever Host a client sends. Tested 2026-12-26 with 1.9.6:
// SecRuleEngine in a vhost is ignored, "modsecurity off", ctl:ruleEngine and SecRuleRemoveById count.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	olsWAFModule = olsRoot + "/modules/mod_security.so"
	olsWAFConf   = olsRoot + "/conf/otono-modsecurity.conf" // present = the module is loaded

	olsWAFLogDir = "/var/log/otono-waf"
	olsWAFLog    = olsWAFLogDir + "/audit.log"
	olsWAFRotate = "/etc/logrotate.d/otono-waf"

	// A host only this check asks for. OpenLiteSpeed starts without any rule, and says so in its error
	// log alone, when it cannot read one of them: the last rule of the file refuses the check's request.
	olsWAFHost  = "otono-waf-check.invalid"
	olsWAFVhost = olsVhosts + "/otonowaf/vhconf.conf"

	olsWAFBegin = "# otono-waf begin\n"
	olsWAFEnd   = "# otono-waf end\n"
)

// olsWAFWanted: the rules are on. Apache's files say so, on every web stack.
func olsWAFWanted() bool {
	return fileExists(crsInclude) && !fileExists(crsSetup) && fileExists(olsWAFModule)
}

var wafApacheOnlyRE = regexp.MustCompile(`(?m)^[ \t]*</?IfModule\b.*\n?`)

// olsWAFText is the rule file. own and off are Apache's files with the administrator's own rules and the
// rules switched off for the whole server.
func olsWAFText(version, own, off string) string {
	dir, custom := crsBase+"/"+version, crsBase+"/custom"
	text := `# Written by Otono Panel (Security > OWASP rule set); changes here are lost.
# Your own settings and exceptions: ` + custom + `/
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess Off
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/([a-z0-9.-]+[+])?json" "id:90014,phase:1,pass,nolog,t:none,t:lowercase,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "@rx ^(?:application(?:/soap\+|/)|text/)xml" "id:90015,phase:1,pass,nolog,t:none,t:lowercase,ctl:requestBodyProcessor=XML"
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^$"
# No bodies: they hold passwords, and the page shows none.
SecAuditLogParts ABFHZ
SecAuditLogType Serial
SecAuditLog ` + olsWAFLog + "\n" + crsLimits +
		`Include ` + dir + `/crs-setup.conf.example
Include ` + custom + `/setup.conf
Include ` + custom + `/before.conf
Include ` + dir + `/rules/*.conf
Include ` + custom + `/after.conf
` + wafApacheOnlyRE.ReplaceAllString(own, "") + wafApacheOnlyRE.ReplaceAllString(off, "") +
		`SecRule REQUEST_HEADERS:Host "@streq ` + olsWAFHost + `" "id:90016,phase:1,deny,status:403,nolog,noauditlog,t:none,chain"
`
	// The word is another one in every version: during a reload the old process still answers.
	return text + fmt.Sprintf("SecRule ARGS_GET:check \"@streq %x\" \"t:none\"\n", sha256.Sum256([]byte(text)))
}

var olsWAFWordRE = regexp.MustCompile(`ARGS_GET:check "@streq ([0-9a-f]{64})"`)

// olsWAFWrite brings the rule file in line with Apache's; the caller reloads. undo puts it back.
func olsWAFWrite() (changed bool, undo func(), err error) {
	undo = func() {}
	old, readErr := os.ReadFile(olsWAFConf)
	if readErr != nil && !os.IsNotExist(readErr) {
		return false, undo, readErr
	}
	text := ""
	if olsWAFWanted() {
		parts := [2]string{}
		for i, path := range []string{wafOwnConf, wafOffConf} {
			raw, err := os.ReadFile(path)
			if err != nil && !os.IsNotExist(err) {
				return false, undo, err
			}
			parts[i] = string(raw)
		}
		text = olsWAFText(crsReadState().Version, parts[0], parts[1])
		if err := olsWAFFolders(); err != nil {
			return false, undo, err
		}
		if err := olsWAFOldSites(); err != nil {
			return false, undo, err
		}
	}
	if text == string(old) {
		return false, undo, nil
	}
	undo = func() {
		if readErr != nil {
			_ = os.Remove(olsWAFConf)
		} else {
			_ = writeFileAtomic(olsWAFConf, old, 0644)
		}
	}
	if text == "" {
		return true, undo, os.Remove(olsWAFConf)
	}
	return true, undo, writeFileAtomic(olsWAFConf, []byte(text), 0644)
}

// olsWAFOldSites turns the engine off in vhosts written before this file existed: without a word of their
// own they would get the server's "on", whatever the account chose. Their next site.apply says it.
func olsWAFOldSites() error {
	paths, err := filepath.Glob(filepath.Join(olsVhosts, "otono-*", "vhconf.conf"))
	if err != nil {
		return err
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !strings.Contains(string(raw), olsWAFBegin) {
			if err := writeKeepingOwner(path, []byte(strings.TrimRight(string(raw), "\n")+"\n"+olsWAFSite("SecRuleEngine Off"))); err != nil {
				return err
			}
		}
	}
	return nil
}

// olsWAFFolders makes the log, which OpenLiteSpeed's workers write, and the host of the check.
func olsWAFFolders() error {
	// The workers' group: their user is nobody or, since 1.9.6, lswrkr, whatever the config says.
	group, err := user.LookupGroup("nobody")
	if err != nil {
		return err
	}
	gid := atoiOr(group.Gid)
	if err := os.MkdirAll(olsWAFLogDir, 0710); err != nil {
		return err
	}
	if err := errors.Join(os.Lchown(olsWAFLogDir, 0, gid), os.Chmod(olsWAFLogDir, 0710)); err != nil {
		return err
	}
	// Write only for the workers: it names requests, cookies too, of every site, and a customer can point a
	// document root at any folder (olsLogFolder).
	f, err := os.OpenFile(olsWAFLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0620)
	if err != nil {
		return err
	}
	if err := errors.Join(f.Chown(0, gid), f.Chmod(0620), f.Close()); err != nil {
		return err
	}
	// copytruncate: the module keeps the file open and would go on writing to a renamed one.
	if _, err := writeFileIfChanged(olsWAFRotate, []byte(olsWAFLog+" {\n    daily\n    rotate 14\n    missingok\n    notifempty\n    maxsize 100M\n    copytruncate\n}\n"), 0644); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(olsWAFVhost), 0750); err != nil {
		return err
	}
	if err := writeFileSynced(olsWAFVhost, []byte("docRoot                   /var/www/html/\n"), 0640); err != nil {
		return err
	}
	if info, err := os.Stat(olsConf); err == nil {
		if uid, gid, ok := statOwner(info); ok {
			_ = os.Chown(filepath.Dir(olsWAFVhost), uid, gid)
			_ = os.Chown(olsWAFVhost, uid, gid)
		}
	}
	return nil
}

// olsWAFServer is what httpd_config.conf gets: the module, and the host of the check with its map line.
func olsWAFServer(on bool) (block, listener string) {
	if !on {
		return "", ""
	}
	return "module mod_security {\n  modsecurity             on\n  modsecurity_rules_file  " + olsWAFConf + "\n  ls_enabled              1\n}\n" +
			"virtualhost otonowaf {\n  vhRoot                  /var/www/html/\n  configFile              " + olsWAFVhost + "\n" +
			"  allowSymbolLink         0\n  enableScript           0\n  restrained              1\n}\n",
		"    map                      otonowaf " + olsWAFHost + "\n"
}

// olsWAFSite is a site's part, always between its marks: directives is what an Apache site gets
// (wafEngine and wafOffLines).
func olsWAFSite(directives string) string {
	rules := ""
	for _, line := range strings.Split(directives, "\n") {
		switch line = strings.TrimSpace(line); {
		case line == "SecRuleEngine On", line == "":
		case line == "SecRuleEngine DetectionOnly":
			rules += "SecAction \"id:90020,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly\"\n"
		case strings.HasPrefix(line, "SecRuleRemoveById "):
			rules += line + "\n"
		default: // off, and anything unknown: a site must not be blocked by a mistake here
			return olsWAFBegin + "module mod_security {\n  modsecurity             off\n}\n" + olsWAFEnd
		}
	}
	if rules == "" {
		return olsWAFBegin + olsWAFEnd
	}
	return olsWAFBegin + "module mod_security {\n  modsecurity             on\n  modsecurity_rules       `\n" + rules + "`\n}\n" + olsWAFEnd
}

var olsWAFSiteRE = regexp.MustCompile(`(?s)` + olsWAFBegin + `.*?` + olsWAFEnd)

// olsWAFSiteOff writes the rules switched off for a site into its vhost. ok is false when they have no
// place there: a redirect, a site whose firewall is off, or one from before this file existed.
func olsWAFSiteOff(conf string, list []wafOff, site string) (text string, ok bool) {
	block := olsWAFSiteRE.FindString(conf)
	if block == "" || strings.Contains(block, "modsecurity             off") {
		return conf, false
	}
	engine := "SecRuleEngine On"
	if strings.Contains(block, "DetectionOnly") {
		engine = "SecRuleEngine DetectionOnly"
	}
	return olsWAFSiteRE.ReplaceAllLiteralString(conf, olsWAFSite(engine+wafOffLines(list, site))), true
}

// olsWAFSync loads the rules as Apache has them now. On other web stacks there is nothing to do.
func olsWAFSync() error {
	if currentStack() != "openlitespeed" {
		return nil
	}
	olsMu.Lock()
	defer olsMu.Unlock()
	return olsCommit("", "", func() {})
}

// olsWAFSiteSwitch is wafRuleSwitch for one site: after is the whole list.
func olsWAFSiteSwitch(after []wafOff, site string) error {
	olsMu.Lock()
	defer olsMu.Unlock()
	path := olsWAFSiteConf(site)
	old, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	text, ok := olsWAFSiteOff(string(old), after, site)
	if !ok || text == string(old) {
		return nil
	}
	if err := writeKeepingOwner(path, []byte(text)); err != nil {
		return err
	}
	return olsCommit(site, "", func() { _ = writeKeepingOwner(path, old) })
}

func olsWAFSiteConf(site string) string {
	return filepath.Join(olsVhosts, "otono-"+strings.ReplaceAll(site, ".", "_"), "vhconf.conf")
}

// olsWAFCheck asks the running server whether it refuses what the last rule refuses.
func olsWAFCheck(wait time.Duration) error {
	raw, err := os.ReadFile(olsWAFConf)
	if err != nil {
		return err
	}
	word := olsWAFWordRE.FindSubmatch(raw)
	if word == nil {
		return fmt.Errorf("%s was changed by hand; switch the OWASP rules off and on", olsWAFConf)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ask := func(query string) int {
		req, err := http.NewRequest("GET", "http://127.0.0.1/otono-waf-check"+query, nil)
		if err != nil {
			return 0
		}
		req.Host = olsWAFHost
		res, err := client.Do(req)
		if err != nil {
			return 0
		}
		res.Body.Close()
		return res.StatusCode
	}
	for deadline := time.Now().Add(wait); ; time.Sleep(500 * time.Millisecond) {
		refused, plain := ask("?check="+string(word[1])), ask("")
		if refused == 403 && plain != 403 && plain != 0 {
			return nil
		}
		if time.Now().After(deadline) {
			reason := fmt.Sprintf("answers %d and %d", refused, plain)
			if raw, err := tailFile(olsRoot+"/logs/error.log", 64<<10); err == nil {
				if all := olsWAFErrorRE.FindAllString(string(raw), -1); len(all) > 0 {
					reason = all[len(all)-1]
				}
			}
			return fmt.Errorf("OpenLiteSpeed does not check requests with these rules (%s)", reason)
		}
	}
}

var olsWAFErrorRE = regexp.MustCompile(`setSecRule\(.{0,400}`)
