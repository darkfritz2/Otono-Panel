package main

// The Rules tab of the ModSecurity page: every rule the web server loads, read from the installed
// rule files, and the administrator's own rules. See docs/SECURITY_TOOLS.md.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	wafOwnState = crsDir + "/otono-own-rules.json"
	// Read before zz-otono-rules-off.conf, so an own rule can be switched off like any other.
	wafOwnConf     = crsDir + "/local_rules/otono-own-rules.conf"
	wafOwnTextMax  = 16 << 10
	wafOwnMax      = 500
	wafRulesPage   = 50
	modSecTested   = "2.9"
	wafOwnVendor   = "Own rules"
	wafMessageNone = "No description"
)

// ---- reading rule files ------------------------------------------------------------------

type wafRuleEntry struct {
	ID       int      `json:"id"`
	Message  string   `json:"message"`
	Severity string   `json:"severity"`
	Vendor   string   `json:"vendor"`
	File     string   `json:"file"`
	Locked   string   `json:"locked"`
	Off      bool     `json:"off"`      // switched off on this page, for the whole server
	OffSites []string `json:"offSites"` // and for these sites
	Removed  bool     `json:"removed"`  // a config file takes it out again
	Text     string   `json:"text,omitempty"`
}

type wafRuleFile struct{ path, vendor string }

// wafLoadedFiles lists the rule files the web server reads.
func wafLoadedFiles() []wafRuleFile {
	list := []wafRuleFile{}
	add := func(vendor, pattern string) {
		files, _ := filepath.Glob(pattern)
		for _, f := range files {
			v := vendor
			if f == wafOwnConf {
				v = wafOwnVendor
			}
			list = append(list, wafRuleFile{f, v})
		}
	}
	add("ModSecurity", "/etc/httpd/conf.d/mod_security.conf")
	if version := crsReadState().Version; version != "" && fileExists(crsInclude) {
		add("Otono Panel", crsInclude)
		add("OWASP "+version, crsBase+"/custom/*.conf")
		add("OWASP "+version, crsBase+"/"+version+"/rules/*.conf")
	}
	add("Other", crsDir+"/activated_rules/*.conf")
	add("Local files", crsDir+"/local_rules/*.conf")
	add("Imunify360", "/etc/sysconfig/imunify360/generic/*.conf")
	return list
}

var (
	wafSeverityInRE = regexp.MustCompile(`severity:'?([A-Za-z]{1,12}|[0-7])\b`)
	wafRemoveRE     = regexp.MustCompile(`(?mi)^[ \t]*SecRuleRemoveById[ \t]+(.+)$`)
	wafRangeRE      = regexp.MustCompile(`(\d{1,10})(?:-(\d{1,10}))?`)
)

// wafParseRules reads the rules of a file. A rule is a directive with an id, together with the
// directives without one that follow it: those are its chain.
func wafParseRules(conf string) []wafRuleEntry {
	rules := []wafRuleEntry{}
	conf = strings.ReplaceAll(conf, "\r\n", "\n")
	for _, s := range wafDirectiveRE.FindAllStringIndex(conf, -1) {
		text := ""
		for rest := conf[s[0]:]; ; {
			line, more, _ := strings.Cut(rest, "\n")
			text += line + "\n"
			if !strings.HasSuffix(line, "\\") || more == "" {
				break
			}
			rest = more
		}
		flat := wafContinueRE.ReplaceAllString(text, "")
		id := wafRuleIDRE.FindStringSubmatch(flat)
		if id == nil {
			if len(rules) > 0 {
				rules[len(rules)-1].Text += text
			}
			continue
		}
		n, _ := strconv.Atoi(id[1])
		rules = append(rules, wafRuleFrom(n, text))
	}
	return rules
}

func wafRuleFrom(id int, text string) wafRuleEntry {
	r, flat := wafRuleEntry{ID: id, Text: text}, wafContinueRE.ReplaceAllString(text, "")
	if m := wafRuleMsgRE.FindStringSubmatch(flat); m != nil {
		r.Message = wafMacroRE.ReplaceAllString(m[1], "...")
	}
	if m := wafSeverityInRE.FindStringSubmatch(flat); m != nil {
		r.Severity = wafSeverityName(m[1])
	}
	return r
}

func wafSeverityName(v string) string {
	names := []string{"EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"}
	if n, err := strconv.Atoi(v); err == nil && n < len(names) {
		return names[n]
	}
	return strings.ToUpper(v)
}

// wafRemoved tells which rules the config files themselves take out (SecRuleRemoveById).
func wafRemoved(conf string) [][2]int {
	list := [][2]int{}
	for _, line := range wafRemoveRE.FindAllStringSubmatch(conf, -1) {
		for _, m := range wafRangeRE.FindAllStringSubmatch(line[1], -1) {
			from, _ := strconv.Atoi(m[1])
			to := from
			if m[2] != "" {
				to, _ = strconv.Atoi(m[2])
			}
			list = append(list, [2]int{from, to})
		}
	}
	return list
}

// wafAllRules reads every loaded rule, with its state.
func wafAllRules() ([]wafRuleEntry, []string, error) {
	off, err := wafOffRead()
	if err != nil {
		return nil, nil, err
	}
	rules, removed, unread := []wafRuleEntry{}, [][2]int{}, []string{}
	for _, f := range wafLoadedFiles() {
		raw, err := tailFile(f.path, 4<<20)
		if err != nil {
			unread = append(unread, f.path)
			continue
		}
		if f.path != wafOffConf { // that file is the page's own list
			removed = append(removed, wafRemoved(string(raw))...)
		}
		found := wafParseRules(string(raw))
		if f.path == wafOwnConf {
			// From the panel's own list: it has the text as written, comments too, and also rules in a
			// form the parser does not know.
			own, err := wafOwnRead()
			if err != nil {
				return nil, nil, err
			}
			found = nil
			for _, o := range own {
				found = append(found, wafRuleFrom(o.ID, o.Text))
			}
		}
		for _, r := range found {
			r.Vendor, r.File, r.Locked = f.vendor, f.path, wafRuleLocked(r.ID)
			rules = append(rules, r)
		}
	}
	for i := range rules {
		r := &rules[i]
		r.OffSites = []string{}
		for _, o := range off {
			if o.Rule == r.ID && o.Site == "" {
				r.Off = true
			} else if o.Rule == r.ID {
				r.OffSites = append(r.OffSites, o.Site)
			}
		}
		r.Removed = slices.ContainsFunc(removed, func(x [2]int) bool { return r.ID >= x[0] && r.ID <= x[1] })
	}
	slices.SortStableFunc(rules, func(a, b wafRuleEntry) int { return a.ID - b.ID })
	return rules, unread, nil
}

// wafNextOwn is a free number for an own rule.
func wafNextOwn(rules []wafRuleEntry) int {
	next := 1001
	for _, r := range rules { // sorted by number
		if r.ID == next {
			next++
		}
	}
	return next
}

// wafRulesList is the waf.rules op: one page of the rules, or with id one rule and its text.
func wafRulesList(payload map[string]any) (map[string]any, error) {
	if currentStack() == "openlitespeed" {
		return map[string]any{"note": "OpenLiteSpeed runs no ModSecurity in this panel, so no rule is loaded.", "rules": []wafRuleEntry{}, "vendors": []string{}, "total": 0, "page": 1, "pages": 1}, nil
	}
	if !fileExists(modSecurityModule) {
		return map[string]any{"note": "ModSecurity is not installed. Install it on the OWASP rule set page.", "rules": []wafRuleEntry{}, "vendors": []string{}, "total": 0, "page": 1, "pages": 1}, nil
	}
	rules, unread, err := wafAllRules()
	if err != nil {
		return nil, err
	}
	if id := intValue(payload, "id", 0); id != 0 {
		i := slices.IndexFunc(rules, func(r wafRuleEntry) bool { return r.ID == id })
		if i < 0 {
			return nil, errors.New("no loaded rule has this number")
		}
		return map[string]any{"rule": rules[i], "nextOwn": wafNextOwn(rules)}, nil
	}
	vendors := []string{}
	for _, r := range rules {
		if !slices.Contains(vendors, r.Vendor) {
			vendors = append(vendors, r.Vendor)
		}
	}
	slices.Sort(vendors)
	q, vendor, state := strings.ToLower(strings.TrimSpace(str(payload, "q"))), str(payload, "vendor"), str(payload, "state")
	found := []wafRuleEntry{}
	for _, r := range rules {
		isOff := r.Off || r.Removed
		if vendor != "" && r.Vendor != vendor || state == "on" && isOff || state == "off" && !isOff && len(r.OffSites) == 0 ||
			q != "" && !strings.Contains(strconv.Itoa(r.ID), q) && !strings.Contains(strings.ToLower(r.Message), q) {
			continue
		}
		r.Text, r.File = "", filepath.Base(r.File)
		if r.Message == "" {
			r.Message = wafMessageNone
		}
		found = append(found, r)
	}
	pages := max(1, (len(found)+wafRulesPage-1)/wafRulesPage)
	page := min(max(1, intValue(payload, "page", 1)), pages)
	from := (page - 1) * wafRulesPage
	version, _ := outFor(10*time.Second, "rpm", "-q", "--qf", "%{VERSION}", "mod_security")
	note := ""
	if len(unread) > 0 {
		note = "Not read, so their rules are missing here: " + strings.Join(unread, ", ")
	}
	return map[string]any{"rules": found[from:min(from+wafRulesPage, len(found))], "vendors": vendors, "total": len(found), "all": len(rules),
		"page": page, "pages": pages, "note": note, "ownVendor": wafOwnVendor, "nextOwn": wafNextOwn(rules), "software": softwareNote("ModSecurity", string(version), modSecTested)}, nil
}

// ---- own rules -------------------------------------------------------------------------------

type wafOwn struct {
	ID   int    `json:"id"`
	Text string `json:"text"`
	By   string `json:"by"`
	At   string `json:"at"`
}

// wafConfWords splits a config line into its arguments, as Apache does.
func wafConfWords(line string) ([]string, error) {
	words := []string{}
	for line = strings.TrimLeft(line, " \t"); line != ""; line = strings.TrimLeft(line, " \t") {
		quote := line[0]
		if quote != '"' && quote != '\'' {
			end := strings.IndexAny(line, " \t")
			if end < 0 {
				end = len(line)
			}
			words, line = append(words, line[:end]), line[end:]
			continue
		}
		word, i := "", 1
		for ; i < len(line) && line[i] != quote; i++ {
			if line[i] == '\\' && i+1 < len(line) && (line[i+1] == quote || line[i+1] == '\\') {
				i++
			}
			word += line[i : i+1]
		}
		if i >= len(line) {
			return nil, errors.New("a quote is not closed")
		}
		if line = line[i+1:]; line != "" && line[0] != ' ' && line[0] != '\t' {
			return nil, errors.New("a space is missing after a closing quote")
		}
		words = append(words, word)
	}
	return words, nil
}

var (
	wafJoinRE     = regexp.MustCompile(`\\\n`)
	wafNumQuoteRE = regexp.MustCompile(`'(\d+)'`)
	wafQuotedRE   = regexp.MustCompile(`'(?:[^'\\]|\\.)*'`)
	// ModSecurity ends an action at a comma or a "|". Apache refuses a space there; it counts here all
	// the same, so that the reason given is a clear one.
	wafActIDRE    = regexp.MustCompile(`(?i)(?:^|[,|\s])\s*id\s*:\s*(\d{1,10})\b`)
	wafActChainRE = regexp.MustCompile(`(?i)(?:^|[,|\s])chain(?:[,|\s]|$)`)
	// setenv reaches PHP-FPM with the request, where PHP_ADMIN_VALUE sets any PHP option of a site.
	wafActBadRE = regexp.MustCompile(`(?i)\b(?:exec|setenv|proxy)\s*:`)
	// Operators that run a program or make the web server read a file or address of their own.
	wafBadOperatorRE = regexp.MustCompile(`(?i)^\s*!?\s*@\s*(?:inspectfile|\w*fromfile|pmf|ipmatchf|fuzzyhash|validatedtd|validateschema)\b`)
)

// wafOwnCheck accepts one rule, with its chain, and returns its text and number. The text goes into
// Apache's config with its quotes, unlike other values of the panel, so its form is checked here
// line by line: SecRule and SecAction only, nothing that runs a program or reads a file.
func wafOwnCheck(text string) (string, int, error) {
	text = strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
	if text == "" || len(text) > wafOwnTextMax {
		return "", 0, fmt.Errorf("write one rule of at most %d KB", wafOwnTextMax>>10)
	}
	if strings.ContainsFunc(text, func(r rune) bool { return r < 32 && r != '\n' && r != '\t' || r == 127 || r == 0xFFFD }) {
		return "", 0, errors.New("the rule has control characters or is not valid UTF-8")
	}
	if strings.HasSuffix(text, "\\") {
		return "", 0, errors.New("the last line ends with \\, which would continue into the next rule")
	}
	joined := wafJoinRE.ReplaceAllString(text, "")
	if strings.Contains(joined, "${") { // Apache puts a variable there before the rule is read
		return "", 0, errors.New("${ is not allowed: the web server would replace it; write \\x24{ in a pattern")
	}
	id, chained, count := 0, false, 0
	for _, line := range strings.Split(joined, "\n") {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		words, err := wafConfWords(line)
		if err != nil {
			return "", 0, err
		}
		name, actions := strings.ToLower(words[0]), ""
		switch {
		case name == "secrule" && (len(words) == 3 || len(words) == 4):
			if wafBadOperatorRE.MatchString(words[2]) {
				return "", 0, errors.New("operators that run a program or read a file are not allowed here")
			}
			if len(words) == 4 {
				actions = words[3]
			}
		case name == "secaction" && len(words) == 2:
			actions = words[1]
		case name == "secrule" || name == "secaction":
			return "", 0, fmt.Errorf("%s has the wrong number of parts: SecRule VARIABLES \"OPERATOR\" \"ACTIONS\"; quote parts with spaces", words[0])
		default:
			return "", 0, fmt.Errorf("only SecRule and SecAction are allowed, not %.40q", words[0])
		}
		if wafActBadRE.MatchString(actions) {
			return "", 0, errors.New("the actions exec, setenv and proxy are not allowed here: they reach past the firewall")
		}
		bare := wafQuotedRE.ReplaceAllString(wafNumQuoteRE.ReplaceAllString(actions, "$1"), "")
		ids := wafActIDRE.FindAllStringSubmatch(bare, -1)
		switch {
		case count > 0 && !chained:
			return "", 0, errors.New("write one rule at a time; only a chain has several SecRule lines")
		case count > 0 && len(ids) > 0:
			return "", 0, errors.New("only the first rule of a chain has an id")
		case count == 0 && len(ids) != 1:
			return "", 0, errors.New("the rule needs one number, for example id:1001")
		case count == 0:
			id, _ = strconv.Atoi(ids[0][1])
		}
		chained = wafActChainRE.MatchString(bare)
		count++
	}
	switch {
	case count == 0:
		return "", 0, errors.New("write one rule")
	case chained:
		return "", 0, errors.New("the chain is not finished: its last rule must not have the action chain")
	case id < 1 || id > 89999:
		return "", 0, errors.New("own rules use the numbers 1 to 89999; the others belong to the panel and to rule sets")
	}
	return text, id, nil
}

// wafOwnRead lists the own rules. Each is checked again, and a damaged file is an error: the next
// change would lose every rule.
func wafOwnRead() ([]wafOwn, error) {
	raw, err := os.ReadFile(wafOwnState)
	if os.IsNotExist(err) {
		return []wafOwn{}, nil
	}
	if err != nil {
		return nil, err
	}
	return wafOwnParse(raw)
}

func wafOwnParse(raw []byte) ([]wafOwn, error) {
	list := []wafOwn{}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("%s is damaged (%v): repair or delete it", wafOwnState, err)
	}
	for _, o := range list {
		if _, id, err := wafOwnCheck(o.Text); err != nil || id != o.ID {
			return nil, fmt.Errorf("%s holds a rule that is not allowed (%d): remove that entry", wafOwnState, o.ID)
		}
	}
	return list, nil
}

func wafOwnWrite(list []wafOwn) error {
	raw, err := json.MarshalIndent(list, "", " ")
	if err != nil {
		return err
	}
	return writeFileAtomic(wafOwnState, append(raw, '\n'), 0600)
}

func wafOwnRender(list []wafOwn) string {
	text := "# Written by Otono Panel (Security > ModSecurity > Rules, own rules); changes here are lost.\n<IfModule security2_module>\n"
	for _, o := range list {
		text += "\n" + o.Text + "\n"
	}
	return text + "\n</IfModule>\n"
}

// wafOwnRule is the waf.own op: save (with old = the number it replaces, 0 for a new rule) or
// delete. The caller holds serverToolMu.
func wafOwnRule(payload map[string]any) (map[string]any, error) {
	if currentStack() == "openlitespeed" {
		return nil, errors.New("OpenLiteSpeed runs no ModSecurity in this panel, so there is no place for a rule")
	}
	if !fileExists(modSecurityModule) {
		return nil, errors.New("ModSecurity is not installed")
	}
	before, err := wafOwnRead()
	if err != nil {
		return nil, err
	}
	old, id := intValue(payload, "old", 0), 0
	at := slices.IndexFunc(before, func(o wafOwn) bool { return o.ID == old })
	if at < 0 && old != 0 {
		return nil, errors.New("this is not one of your own rules, or it was deleted meanwhile")
	}
	after := slices.Clone(before)
	switch str(payload, "action") {
	case "delete":
		if at < 0 {
			return nil, errors.New("which rule?")
		}
		id, after = old, slices.Delete(after, at, at+1)
	case "save":
		var text string
		if text, id, err = wafOwnCheck(str(payload, "text")); err != nil {
			return nil, err
		}
		if id != old {
			rules, _, err := wafAllRules()
			if err != nil {
				return nil, err
			}
			if slices.ContainsFunc(rules, func(r wafRuleEntry) bool { return r.ID == id }) {
				return nil, fmt.Errorf("the number %d is in use: every rule needs its own", id)
			}
		}
		entry := wafOwn{ID: id, Text: text, By: wafLine(str(payload, "by")), At: time.Now().UTC().Format(time.RFC3339)}
		if at >= 0 {
			after[at] = entry
		} else if len(after) >= wafOwnMax {
			return nil, fmt.Errorf("at most %d own rules", wafOwnMax)
		} else {
			after = append(after, entry)
		}
	default:
		return nil, errors.New("action must be save or delete")
	}
	previous, err := os.ReadFile(wafOwnConf)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	// The web server first: it refuses a rule it cannot read, and then nothing has changed.
	if err := wafPutConf(wafOwnConf, previous, wafOwnRender(after)); err != nil {
		return nil, err
	}
	if err := wafOwnWrite(after); err != nil {
		if perr := wafPutConf(wafOwnConf, previous, wafOwnRender(before)); perr != nil {
			err = fmt.Errorf("%w; the rules in use could not be put back: %v", err, perr)
		}
		return nil, err
	}
	return map[string]any{"rule": id}, nil
}
