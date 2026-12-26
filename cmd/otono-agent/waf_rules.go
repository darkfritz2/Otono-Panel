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

	id string // of the request, as the web server wrote it
}

var wafSeverities = []string{"EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"}

var (
	// --0a1b2c3d-Z-- from Apache, 16 digits from LiteSpeed Enterprise, ---WE4xun9z---Z-- from OpenLiteSpeed.
	wafEndRE     = regexp.MustCompile(`^(-{2,3}[0-9A-Za-z]{8,16}-{1,3})Z--$`)
	wafStartRE   = regexp.MustCompile(`^\[([^\]]{10,60})\] (\S+) (\S+) \d+ `)
	wafDeniedRE  = regexp.MustCompile(`^(?:Message|ModSecurity): Access denied with code (\d{3}) `)
	wafRequestRE = regexp.MustCompile(`^([A-Za-z_-]{1,20}) (\S+)`)
	wafStatusRE  = regexp.MustCompile(`^HTTP/\S+ (\d{3})`)
	// What ModSecurity itself appends to a message. It escapes quotes in the matched data but not
	// in the name of a form field, which comes before: the last match is the real one.
	wafMetaRE     = regexp.MustCompile(`\[file "[^"]*"\] \[line "\d+"\] \[id "(\d{1,10})"\]`)
	wafSeverityRE = regexp.MustCompile(`\[severity "([A-Z]{1,12}|[0-7])"\]`)
)

// wafParseLog reads a serial audit log from its end, newest request first, and returns those for
// which keep is true, with the time of the oldest entry it looked at. Only the fields of wafHit
// leave this function: the log also holds passwords, cookies and bodies.
//
// An entry is found by its last line and then its first, which carry the same random mark. Read
// forwards, a body that a client filled with log lines could pass as an entry when the part read
// starts in the middle of it.
//
// LiteSpeed Enterprise writes one entry for each rule of a request, all with the request's ID.
func wafParseLog(raw []byte, proxied bool, max int, keep func(*wafHit) bool) (hits []wafHit, oldest string) {
	hits = []wafHit{}
	var request *wafHit
	flush := func() {
		if request != nil && keep(request) && len(hits) < max {
			hits = append(hits, *request)
		}
		request = nil
	}
	defer flush()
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
		first := string(m[1]) + "A--\n"
		start := bytes.LastIndex(raw[:line], []byte("\n"+first)) + 1
		if start == 0 && !bytes.HasPrefix(raw, []byte(first)) {
			break // the part read starts inside this entry
		}
		hit, at := wafParseEntry(string(raw[start:line]), string(m[1]), proxied)
		if at != "" {
			oldest = at
		}
		if hit != nil {
			if request == nil || request.id != hit.id {
				flush()
				request = hit
			} else {
				request.merge(hit)
			}
		}
		end = start
	}
	return hits, oldest
}

// merge adds an earlier entry of the same request.
func (h *wafHit) merge(earlier *wafHit) {
	for _, r := range h.Rules {
		if !slices.ContainsFunc(earlier.Rules, func(e wafRule) bool { return e.ID == r.ID }) {
			earlier.Rules = append(earlier.Rules, r)
		}
	}
	h.Rules = earlier.Rules
	if earlier.Blocked && !h.Blocked {
		h.Blocked, h.Status = true, earlier.Status
	}
}

// wafParseEntry returns nil when no rule matched: the log holds every refused request.
func wafParseEntry(entry, mark string, proxied bool) (*wafHit, string) {
	parts := map[string]string{}
	heads := regexp.MustCompile(`(?m)^`+mark+`([A-Z])--\n`).FindAllStringSubmatchIndex(entry, -1)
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
	hit := &wafHit{Time: at.Format(time.RFC3339), Rules: []wafRule{}, id: m[2]}
	if ip := net.ParseIP(m[3]); ip != nil {
		hit.IP = ip.String()
	}
	denied := 0
	for _, line := range strings.Split(parts["H"], "\n") {
		if m := wafDeniedRE.FindStringSubmatch(line); m != nil {
			hit.Blocked = true
			denied, _ = strconv.Atoi(m[1])
		}
		switch {
		case strings.HasPrefix(line, "Action: Intercepted"):
			hit.Blocked = true
		case strings.HasPrefix(line, "Message: "), strings.HasPrefix(line, "ModSecurity: "):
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
				if n := int(s[1][0] - '0'); n >= 0 && n < len(wafSeverities) { // OpenLiteSpeed writes the number
					rule.Severity = wafSeverities[n]
				}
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
	if denied > 0 { // LiteSpeed Enterprise logs before it answers
		hit.Status = denied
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

// wafLoadedTexts maps each loaded rule to its message. Not from the log: a message there may have
// parts of the request filled in (%{MATCHED_VAR}).
func wafLoadedTexts() map[int]string {
	texts := map[int]string{}
	for _, f := range wafLoadedFiles() {
		if raw, err := tailFile(f.path, 4<<20); err == nil { // a rule without its text is still listed
			for _, r := range wafParseRules(string(raw)) {
				texts[r.ID] = r.Message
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
	path := wafAuditLog
	switch {
	case !fileExists(modSecurityModule):
		result["note"] = "ModSecurity is not installed. Install it on the OWASP rule set page."
		return result, nil
	case stack == "lsws":
		result["note"] = "LiteSpeed Enterprise checks requests with an engine of its own. It leaves out some rules, mostly about uploads (docs/SECURITY_TOOLS.md)."
	case stack == "openlitespeed":
		path = olsWAFLog
		if !olsWAFWanted() {
			result["note"] = "The OWASP rules are off or not installed (OWASP rule set page): OpenLiteSpeed checks nothing."
		} else if err := olsWAFCheck(0); err != nil {
			result["note"] = err.Error()
		}
	}
	raw, err := tailFile(path, wafReadMax)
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
		if stack == "lsws" && h.Blocked && h.Site != "" { // it says "denied" also where it only logs
			if conf, err := os.ReadFile(wafSiteConf(h.Site)); err == nil && strings.Contains(string(conf), "SecRuleEngine DetectionOnly") {
				h.Blocked, h.Status = false, 0
			}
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
	if currentStack() == "openlitespeed" {
		return olsWAFSiteConf(domain)
	}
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
	return "# Written by Otono Panel (Security > ModSecurity, rules switched off); changes here are lost.\n" +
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
	ols := currentStack() == "openlitespeed"
	old, err := os.ReadFile(path)
	if err != nil && (entry.Site != "" && action == "off" || !os.IsNotExist(err)) {
		return nil, fmt.Errorf("read the web config: %w", err)
	}
	if entry.Site != "" {
		var ok bool
		if text, ok = wafOffSiteConf(string(old), after, entry.Site); ols {
			text, ok = olsWAFSiteOff(string(old), after, entry.Site)
		}
		if !ok && action == "off" {
			return nil, errors.New("this site has no firewall rules of its own: it is a redirect, suspended, or its firewall is off")
		}
	}
	// The list first: if the agent stops in between, the next site.apply writes what it says.
	if err := wafOffWrite(after); err != nil {
		return nil, err
	}
	if text != string(old) {
		put := func() error { return wafPutConf(path, old, text) }
		if ols && entry.Site != "" {
			put = func() error { return olsWAFSiteSwitch(after, entry.Site) }
		}
		if err := put(); err != nil {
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
	return olsWAFSync()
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
