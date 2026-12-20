package main

// The WAF page for administrators: requests ModSecurity blocked or flagged, and single rules
// switched off for the server or for one site. See docs/SECURITY_TOOLS.md.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	wafAuditLog = "/var/log/httpd/modsec_audit.log"
	wafReadMax  = 8 << 20 // from the end of the log
	wafHitsMax  = 200

	wafOffState = crsDir + "/otono-rules-off.json"
	// Last of all files mod_security.conf reads: a rule can only be removed after it was loaded.
	// Outside otono-crs, so a change of the rule set's version does not touch it.
	wafOffConf = crsDir + "/local_rules/zz-otono-rules-off.conf"
)

// ---- requests ------------------------------------------------------------------------

type wafRule struct {
	ID       int    `json:"id"`
	Message  string `json:"message"`
	Severity string `json:"severity"`
	Locked   string `json:"locked"` // why it cannot be switched off
	Off      string `json:"off"`    // "server" or "site" when it is switched off by now
}

type wafHit struct {
	Time    string    `json:"time"`
	IP      string    `json:"ip"`
	Host    string    `json:"host"`
	Site    string    `json:"site"` // the panel's site of that host, if there is one
	Method  string    `json:"method"`
	Path    string    `json:"path"`
	Status  int       `json:"status"`
	Blocked bool      `json:"blocked"`
	Rules   []wafRule `json:"rules"`
}

var (
	wafEndRE     = regexp.MustCompile(`^--([0-9a-f]{8})-Z--$`)
	wafStartRE   = regexp.MustCompile(`^\[([^\]]{10,60})\] \S+ (\S+) \d+ `)
	wafRequestRE = regexp.MustCompile(`^([A-Za-z_-]{1,20}) (\S+)`)
	wafStatusRE  = regexp.MustCompile(`^HTTP/\S+ (\d{3})`)
	// What ModSecurity itself appends to a message. It escapes quotes in the matched data but not
	// in the name of a form field, which comes before: the last match is the real one.
	wafMetaRE     = regexp.MustCompile(`\[file "[^"]*"\] \[line "\d+"\] \[id "(\d{1,10})"\]`)
	wafSeverityRE = regexp.MustCompile(`\[severity "([A-Z]{1,12})"\]`)
)

// wafParseLog reads a serial audit log from its end, newest request first, and returns those for
// which keep is true, with the time of the oldest entry it looked at. Only the fields of wafHit
// leave this function: the log also holds passwords, cookies and bodies.
//
// An entry is found by its last line and then its first, which carry the same random mark. Read
// forwards, a body that a client filled with log lines could pass as an entry when the part read
// starts in the middle of it.
func wafParseLog(raw []byte, proxied bool, max int, keep func(*wafHit) bool) (hits []wafHit, oldest string) {
	hits = []wafHit{}
	for end := len(raw); end > 0 && len(hits) < max; {
		i := bytes.LastIndex(raw[:end], []byte("-Z--\n"))
		if i < 0 {
			break
		}
		line := bytes.LastIndexByte(raw[:i], '\n') + 1
		m := wafEndRE.FindSubmatch(raw[line : i+4])
		if m == nil {
			end = i
			continue
		}
		first := "--" + string(m[1]) + "-A--\n"
		start := bytes.LastIndex(raw[:line], []byte("\n"+first)) + 1
		if start == 0 && !bytes.HasPrefix(raw, []byte(first)) {
			break // the part read starts inside this entry
		}
		hit, at := wafParseEntry(string(raw[start:line]), string(m[1]), proxied)
		if at != "" {
			oldest = at
		}
		if hit != nil && keep(hit) {
			hits = append(hits, *hit)
		}
		end = start
	}
	return hits, oldest
}

// wafParseEntry returns nil when no rule matched: the log holds every refused request.
func wafParseEntry(entry, mark string, proxied bool) (*wafHit, string) {
	parts := map[string]string{}
	heads := regexp.MustCompile(`(?m)^--`+mark+`-([A-Z])--\n`).FindAllStringSubmatchIndex(entry, -1)
	for i, h := range heads {
		end := len(entry)
		if i+1 < len(heads) {
			end = heads[i+1][0]
		}
		parts[entry[h[2]:h[3]]] = entry[h[1]:end]
	}
	m := wafStartRE.FindStringSubmatch(parts["A"])
	if m == nil {
		return nil, ""
	}
	at, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[1]) // also reads the fraction of a second
	if err != nil {
		return nil, ""
	}
	hit := &wafHit{Time: at.Format(time.RFC3339), Rules: []wafRule{}}
	if ip := net.ParseIP(m[2]); ip != nil {
		hit.IP = ip.String()
	}
	for _, line := range strings.Split(parts["H"], "\n") {
		switch {
		case strings.HasPrefix(line, "Action: Intercepted"):
			hit.Blocked = true
		case strings.HasPrefix(line, "Message: "):
			all := wafMetaRE.FindAllStringSubmatchIndex(line, -1)
			if all == nil {
				continue
			}
			meta := all[len(all)-1]
			id, _ := strconv.Atoi(line[meta[2]:meta[3]])
			if slices.ContainsFunc(hit.Rules, func(r wafRule) bool { return r.ID == id }) {
				continue
			}
			rule := wafRule{ID: id, Locked: wafRuleLocked(id)}
			if s := wafSeverityRE.FindStringSubmatch(line[meta[1]:]); s != nil {
				rule.Severity = s[1]
			}
			hit.Rules = append(hit.Rules, rule)
		}
	}
	if len(hit.Rules) == 0 {
		return nil, hit.Time
	}
	lines := strings.Split(parts["B"], "\n")
	if m := wafRequestRE.FindStringSubmatch(lines[0]); m != nil {
		hit.Method, hit.Path = m[1], wafPath(m[2])
	}
	for _, line := range lines[1:] {
		name, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		switch strings.ToLower(name) {
		case "host":
			host := strings.ToLower(value)
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			if domainRE.MatchString(host) || net.ParseIP(strings.Trim(host, "[]")) != nil {
				hit.Host = host
			}
		case "x-forwarded-for":
			// Behind NGINX the connection comes from this server. NGINX sets this header itself;
			// on any other stack a client could write it.
			if from, ip := net.ParseIP(hit.IP), net.ParseIP(value); proxied && from != nil && from.IsLoopback() && ip != nil {
				hit.IP = ip.String()
			}
		}
	}
	if m := wafStatusRE.FindStringSubmatch(parts["F"]); m != nil {
		hit.Status, _ = strconv.Atoi(m[1])
	}
	return hit, hit.Time
}

// wafPath is the path alone: no query string, no ;jsessionid=..., no name and password of a
// full address.
func wafPath(target string) string {
	if i := strings.IndexAny(target, "?#;"); i >= 0 {
		target = target[:i]
	}
	if !strings.HasPrefix(target, "/") {
		_, rest, found := strings.Cut(target, "://")
		slash := strings.IndexByte(rest, '/')
		if !found || slash < 0 {
			return ""
		}
		target = rest[slash:]
	}
	target = strings.ToValidUTF8(target, "?")
	if r := []rune(target); len(r) > 300 {
		target = string(r[:300]) + "..."
	}
	return target
}

var (
	wafDirectiveRE = regexp.MustCompile(`(?m)^[ \t]*Sec(?:Rule|Action)\s`)
	wafRuleIDRE    = regexp.MustCompile(`[",]\s*id:'?(\d{1,10})\b`)
	wafRuleMsgRE   = regexp.MustCompile(`msg:'((?:[^'\\]|\\.)*)'`)
	wafMacroRE     = regexp.MustCompile(`%\{[^}]*\}`)
	wafContinueRE  = regexp.MustCompile(`\\\r?\n\s*`)
)

// wafRuleTexts reads the message of each rule from a rule file. Not from the log: a message there
// may have parts of the request filled in (%{MATCHED_VAR}).
func wafRuleTexts(conf string, texts map[int]string) {
	conf = wafContinueRE.ReplaceAllString(conf, "")
	starts := wafDirectiveRE.FindAllStringIndex(conf, -1)
	for i, s := range starts {
		end := len(conf)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		block := conf[s[0]:end]
		id, msg := wafRuleIDRE.FindStringSubmatch(block), wafRuleMsgRE.FindStringSubmatch(block)
		if id != nil && msg != nil {
			n, _ := strconv.Atoi(id[1])
			texts[n] = wafMacroRE.ReplaceAllString(msg[1], "...")
		}
	}
}

func wafLoadedTexts() map[int]string {
	texts := map[int]string{}
	for _, pattern := range []string{
		"/etc/httpd/conf.d/mod_security.conf", crsDir + "/activated_rules/*.conf", crsDir + "/local_rules/*.conf",
		crsBase + "/custom/*.conf", crsBase + "/" + crsReadState().Version + "/rules/*.conf",
		"/etc/sysconfig/imunify360/generic/*.conf",
	} {
		files, _ := filepath.Glob(pattern)
		for _, f := range files {
			if raw, err := tailFile(f, 4<<20); err == nil { // a rule without its text is still listed
				wafRuleTexts(string(raw), texts)
			}
		}
	}
	return texts
}

// wafHits lists requests that matched a rule, filtered by site, address and rule, and the rules
// that are switched off.
func wafHits(payload map[string]any) (map[string]any, error) {
	off, err := wafOffRead()
	if err != nil {
		return nil, err
	}
	stack, texts := currentStack(), wafLoadedTexts()
	for i := range off {
		off[i].Message = texts[off[i].Rule]
	}
	result := map[string]any{"stack": stack, "hits": []wafHit{}, "off": off, "oldest": "", "note": "", "max": wafHitsMax}
	switch {
	case stack == "openlitespeed":
		result["note"] = "OpenLiteSpeed runs no ModSecurity in this panel: nothing is checked or listed. Rules switched off here count again after a switch to a web stack with Apache."
		return result, nil
	case !fileExists(modSecurityModule):
		result["note"] = "ModSecurity is not installed. Install it on the OWASP rule set page."
		return result, nil
	case stack == "lsws":
		result["note"] = "LiteSpeed Enterprise checks requests with an engine of its own. Only what it writes to Apache's ModSecurity log is listed, so the list can be empty or incomplete."
	}
	raw, err := tailFile(wafAuditLog, wafReadMax)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read the ModSecurity log: %w", err)
	}
	site, ip, rule := strings.ToLower(str(payload, "site")), str(payload, "ip"), intValue(payload, "rule", 0)
	hits, oldest := wafParseLog(raw, stack == "nginx_apache", wafHitsMax, func(h *wafHit) bool {
		return strings.Contains(h.Host, site) && strings.Contains(h.IP, ip) &&
			(rule == 0 || slices.ContainsFunc(h.Rules, func(r wafRule) bool { return r.ID == rule }))
	})
	for i := range hits {
		h := &hits[i]
		if domainRE.MatchString(h.Host) && fileExists(wafSiteConf(h.Host)) {
			h.Site = h.Host
		}
		for j := range h.Rules {
			r := &h.Rules[j]
			r.Message = texts[r.ID]
			for _, o := range off {
				if o.Rule == r.ID && o.Site == "" {
					r.Off = "server"
				} else if o.Rule == r.ID && o.Site == h.Site && r.Off == "" {
					r.Off = "site"
				}
			}
		}
	}
	result["hits"], result["oldest"] = hits, oldest
	return result, nil
}

// ---- rules switched off ----------------------------------------------------------------

type wafOff struct {
	Rule    int    `json:"rule"`
	Site    string `json:"site"` // "" = the whole server
	By      string `json:"by"`
	At      string `json:"at"`
	Reason  string `json:"reason"`
	Message string `json:"message,omitempty"` // filled in for the page, not stored
}

// wafRuleLocked is why a rule cannot be switched off, or "". Without these rules the others
// would still run and count, but nothing would be blocked any more, or too much.
func wafRuleLocked(id int) string {
	group := id / 1000
	switch {
	case id < 1 || id > 1<<31-1:
		return "This is not a rule number."
	case group >= 900 && group <= 909:
		return "This rule sets up the rule set; the other rules need it."
	case group == 949 || group == 959 || group == 980:
		return "This rule only adds up what the other rules found and blocks for all of them. Switch off the rule that caused it."
	case group >= 910 && group <= 979 && id%1000 >= 11 && id%1000 <= 18:
		return "This rule chooses which other rules run. Change the paranoia level in the rule set's setup.conf instead."
	case id > 90002 && id <= 90099:
		return "This rule belongs to the panel and protects the server from slow checks."
	}
	return ""
}

func wafSiteConf(domain string) string {
	return "/etc/httpd/conf.d/otono-" + strings.ReplaceAll(domain, ".", "_") + ".conf"
}

// wafOffRead lists the rules switched off. A damaged file is an error, never an empty list: the
// next change would forget every entry.
func wafOffRead() ([]wafOff, error) {
	raw, err := os.ReadFile(wafOffState)
	if os.IsNotExist(err) {
		return []wafOff{}, nil
	}
	if err != nil {
		return nil, err
	}
	return wafOffParse(raw)
}

func wafOffParse(raw []byte) ([]wafOff, error) {
	list := []wafOff{}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("%s is damaged (%v): repair it, or delete it to switch every rule on again", wafOffState, err)
	}
	for _, o := range list { // these values go into Apache's config
		if wafRuleLocked(o.Rule) != "" || o.Site != "" && !domainRE.MatchString(o.Site) {
			return nil, fmt.Errorf("%s names a rule or site that is not allowed (%d, %q): remove that entry", wafOffState, o.Rule, o.Site)
		}
	}
	return list, nil
}

func wafOffWrite(list []wafOff) error {
	raw, err := json.MarshalIndent(list, "", " ")
	if err != nil {
		return err
	}
	return writeFileAtomic(wafOffState, append(raw, '\n'), 0600)
}

// wafOffLines is what follows SecRuleEngine in the config of a site ("" = the whole server).
func wafOffLines(list []wafOff, site string) string {
	lines := ""
	for _, o := range list {
		if o.Site == site {
			lines += "\n        SecRuleRemoveById " + strconv.Itoa(o.Rule)
		}
	}
	return lines
}

func wafOffServerConf(list []wafOff) string {
	return "# Written by Otono Panel (Security > WAF, rules switched off); changes here are lost.\n" +
		"# Your own exceptions: " + crsBase + "/custom/\n<IfModule security2_module>" + wafOffLines(list, "") + "\n</IfModule>\n"
}

var wafSiteBlockRE = regexp.MustCompile(`(<IfModule security2_module>\n        SecRuleEngine \w+)((?:\n        SecRuleRemoveById \d+)*)(\n    </IfModule>)`)

// wafOffSiteConf puts the lines into a site's config, in each of its hosts (80 and 443). ok is
// false when the config has no place for them: a redirect or a suspended site.
func wafOffSiteConf(conf string, list []wafOff, site string) (text string, ok bool) {
	return wafSiteBlockRE.ReplaceAllString(conf, "${1}"+wafOffLines(list, site)+"${3}"), wafSiteBlockRE.MatchString(conf)
}

// wafOffChange returns the list after one switch.
func wafOffChange(list []wafOff, action string, entry wafOff) ([]wafOff, error) {
	at := slices.IndexFunc(list, func(o wafOff) bool { return o.Rule == entry.Rule && o.Site == entry.Site })
	switch action {
	case "off":
		if reason := wafRuleLocked(entry.Rule); reason != "" {
			return nil, errors.New(reason)
		}
		if at >= 0 {
			return nil, errors.New("this rule is already switched off there")
		}
		return append(slices.Clone(list), entry), nil
	case "on":
		if at < 0 {
			return nil, errors.New("this rule is not switched off there")
		}
		return slices.Delete(slices.Clone(list), at, at+1), nil
	}
	return nil, errors.New("action must be on or off")
}

// wafRuleSwitch switches one rule off or on again. The caller holds serverToolMu.
func wafRuleSwitch(payload map[string]any) (map[string]any, error) {
	if currentStack() == "openlitespeed" {
		return nil, errors.New("OpenLiteSpeed runs no ModSecurity in this panel, so there is no rule to switch")
	}
	if !fileExists(modSecurityModule) {
		return nil, errors.New("ModSecurity is not installed")
	}
	entry := wafOff{Rule: intValue(payload, "rule", 0), Site: strings.ToLower(str(payload, "site")), By: wafLine(str(payload, "by")),
		At: time.Now().UTC().Format(time.RFC3339), Reason: wafLine(str(payload, "reason"))}
	if entry.Site != "" && !domainRE.MatchString(entry.Site) {
		return nil, errors.New("invalid site")
	}
	before, err := wafOffRead()
	if err != nil {
		return nil, err
	}
	action := str(payload, "action")
	after, err := wafOffChange(before, action, entry)
	if err != nil {
		return nil, err
	}
	path, text := wafOffConf, wafOffServerConf(after)
	if entry.Site != "" {
		path = wafSiteConf(entry.Site)
	}
	old, err := os.ReadFile(path)
	if err != nil && (entry.Site != "" && action == "off" || !os.IsNotExist(err)) {
		return nil, fmt.Errorf("read the web config: %w", err)
	}
	if entry.Site != "" {
		var ok bool
		if text, ok = wafOffSiteConf(string(old), after, entry.Site); !ok && action == "off" {
			return nil, errors.New("this site is a redirect or suspended and has no firewall rules of its own")
		}
	}
	// The list first: if the agent stops in between, the next site.apply writes what it says.
	if err := wafOffWrite(after); err != nil {
		return nil, err
	}
	if text != string(old) {
		if err := wafPutConf(path, old, text); err != nil {
			if werr := wafOffWrite(before); werr != nil {
				err = fmt.Errorf("%w; the list of rules could not be put back: %v", err, werr)
			}
			return nil, err
		}
	}
	return map[string]any{"rule": entry.Rule, "site": entry.Site, "off": action == "off"}, nil
}

// wafPutConf writes a config file, checks it and reloads the web server; on any failure the old
// file (none when old is nil) is back and loaded.
func wafPutConf(path string, old []byte, text string) (err error) {
	defer func() {
		if err == nil {
			return
		}
		if old == nil {
			_ = os.Remove(path)
		} else if werr := writeFileAtomic(path, old, 0644); werr != nil {
			err = fmt.Errorf("%w; the old file could not be put back: %v", err, werr)
		}
		if out, rerr := runFor(time.Minute, "systemctl", "reload-or-restart", httpdUnit()); rerr != nil {
			err = fmt.Errorf("%w; the web server did not come back: %s", err, lastLines(out, 2))
		}
	}()
	if err := writeFileAtomic(path, []byte(text), 0644); err != nil {
		return err
	}
	// With the list of files read: a changed mod_security.conf may leave this one out, and the
	// rule would be "off" on the page only.
	out, err := runFor(time.Minute, "httpd", "-t", "-D", "DUMP_INCLUDES")
	if err != nil {
		return fmt.Errorf("the web server rejected the configuration: %s", lastLines(out, 3))
	}
	if !strings.Contains(out, path) {
		return fmt.Errorf("the web server does not read %s; check /etc/httpd/conf.d/mod_security.conf", path)
	}
	if out, err := runFor(time.Minute, "systemctl", "reload", httpdUnit()); err != nil {
		return fmt.Errorf("reload the web server: %s", lastLines(out, 3))
	}
	time.Sleep(2 * time.Second) // a reload that fails ends the service a moment later
	if out, err := runFor(time.Minute, "systemctl", "is-active", httpdUnit()); err != nil {
		return fmt.Errorf("the web server stopped after the reload (%s)", out)
	}
	return nil
}

// wafOffForget drops the entries of a removed site: a later owner of the name starts with all rules.
func wafOffForget(domain string) {
	list, err := wafOffRead()
	if err == nil {
		kept := slices.DeleteFunc(slices.Clone(list), func(o wafOff) bool { return o.Site == domain })
		if len(kept) == len(list) {
			return
		}
		err = wafOffWrite(kept)
	}
	if err != nil {
		log.Printf("waf rules of %s: %v", domain, err)
	}
}

// wafLine: one line of plain text, at most 200 characters.
func wafLine(text string) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
	if r := []rune(text); len(r) > 200 {
		text = string(r[:200])
	}
	return text
}
