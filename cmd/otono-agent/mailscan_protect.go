package main

// Mail filtering, protection (phase 2): match rules on headers and body, attachment blocking,
// outbound burst counting, queue alerts, queue auto-clean and firewall auto-ban of clients
// that keep sending spam. The decisions are in mailScanFilter (mailscan.go); this file holds
// the pieces it calls.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	mailBanPorts = "25,465,587" // bans cover mail only: a shared or office address keeps the web
	ruleBodyMax  = 32 << 10     // body text a rule reads
	ruleBudget   = 5 * time.Second
)

// mailScanBanLog: a variable so tests write elsewhere.
var mailScanBanLog = mailScanDir + "/bans.jsonl"

// scanRule: when field matches pattern, the message gets action. Server rules run before the
// domain's own; the first match wins. "deliver" makes a match never spam (like the allow list).
type scanRule struct {
	Name    string `json:"name,omitempty"`
	Field   string `json:"field"` // subject, from, to, sender, body, header:Name
	Match   string `json:"match"` // contains (any case) or regex (RE2, any case)
	Pattern string `json:"pattern"`
	Action  string `json:"action"`
	Origin  string `json:"-"` // "server" for the server default's rules (set by effectivePolicy)
}

var (
	ruleHeaderRE = regexp.MustCompile(`^header:[A-Za-z0-9-]{1,76}$`)
	extRE        = regexp.MustCompile(`^[a-z0-9]{1,10}$`)
	authRE       = regexp.MustCompile(`(?i)\bwith (E?SMTPS?A|LMTPS?A)\b`)
	ruleREs      struct {
		sync.Mutex
		m map[string]*regexp.Regexp
	}
)

// validRules checks rules as stored: fields, sizes, and for a regex the size of its program.
func validRules(rules []scanRule) error {
	if len(rules) > 50 {
		return errors.New("at most 50 rules")
	}
	for _, r := range rules {
		if len(r.Name) > 80 || strings.ContainsAny(r.Name, "\r\n\t\x00") {
			return errors.New("rule names: at most 80 characters, one line")
		}
		switch r.Field {
		case "subject", "from", "to", "sender", "body":
		default:
			if !ruleHeaderRE.MatchString(r.Field) {
				return fmt.Errorf("rule field %q: subject, from, to, sender, body or header:Name", r.Field)
			}
			if strings.EqualFold(r.Field, "header:received") {
				return errors.New("rules cannot match Received headers")
			}
		}
		if r.Pattern == "" || len(r.Pattern) > 300 || strings.ContainsAny(r.Pattern, "\r\n\x00") {
			return errors.New("rule patterns: 1 to 300 characters, one line")
		}
		switch r.Match {
		case "contains":
		case "regex":
			// RE2 time is input length times program size: big programs (stacked repeats) are refused.
			re, err := syntax.Parse("(?i)"+r.Pattern, syntax.Perl)
			if err != nil {
				return fmt.Errorf("rule pattern %q: %v", r.Pattern, err)
			}
			prog, err := syntax.Compile(re.Simplify())
			if err != nil || len(prog.Inst) > 1500 {
				return fmt.Errorf("rule pattern %q is too complex (use fewer or smaller repeats)", r.Pattern)
			}
		default:
			return errors.New("rule match: contains or regex")
		}
		if !mailScanActions[r.Action] {
			return errors.New("rule action: deliver, junk, quarantine or delete")
		}
	}
	return nil
}

// validExtensions checks a list of blocked attachment extensions.
func validExtensions(list []string) error {
	if len(list) > 100 {
		return errors.New("at most 100 file extensions")
	}
	for _, e := range list {
		if !extRE.MatchString(e) {
			return fmt.Errorf("invalid file extension %q (letters and digits, no dot)", e)
		}
	}
	return nil
}

// ruleRE compiles a rule's pattern once (any case) and caches it.
func ruleRE(pattern string) *regexp.Regexp {
	ruleREs.Lock()
	defer ruleREs.Unlock()
	if re, ok := ruleREs.m[pattern]; ok {
		return re
	}
	if ruleREs.m == nil || len(ruleREs.m) > 2000 {
		ruleREs.m = map[string]*regexp.Regexp{}
	}
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		re = nil
	} // validated on save; a stored bad pattern never matches
	ruleREs.m[pattern] = re
	return re
}

// ruleMatch reports whether any of values matches the rule.
func ruleMatch(r scanRule, values ...string) bool {
	for _, v := range values {
		if v == "" {
			continue
		}
		if r.Match == "regex" {
			if re := ruleRE(r.Pattern); re != nil && re.MatchString(v) {
				return true
			}
		} else if strings.Contains(strings.ToLower(v), strings.ToLower(r.Pattern)) {
			return true
		}
	}
	return false
}

// ruleLabel is what the log shows for a matched rule.
func ruleLabel(r scanRule) string {
	if r.Name != "" {
		return r.Name
	}
	return r.Field + " " + r.Match + " " + r.Pattern
}

// capText cuts s to n bytes without splitting a character.
func capText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// scanContent applies the rules, then attachment blocking. verdict "" means no match.
// The body is decoded only when a rule or the attachment check needs it. Server rules give
// the reason "server rule: ...", which accounts see as "server rule" (listReason).
func scanContent(p scanEffective, sender, message string) (verdict, action, reason string) {
	attach := p.AttachAction != "off" && len(p.BlockExt) > 0
	if len(p.Rules) == 0 && !attach {
		return "", "", ""
	}
	h, _ := scanHeaders(message)
	var view map[string]any
	parsed := func() map[string]any {
		if view == nil {
			view = messageView(message)
		}
		return view
	}
	start := time.Now()
	for _, r := range p.Rules {
		if time.Since(start) > ruleBudget {
			log.Printf("mail filtering: rules took over %s; the rest skipped", ruleBudget)
			break
		}
		var values []string
		switch r.Field {
		case "subject":
			values = []string{decodeHeader(h["subject"])}
		case "from":
			values = []string{decodeHeader(h["from"])}
		case "to":
			values = []string{decodeHeader(h["to"]), decodeHeader(h["cc"])}
		case "sender":
			values = []string{sender}
		case "body":
			v := parsed()
			values = []string{capText(v["text"].(string), ruleBodyMax), capText(v["html"].(string), ruleBodyMax)}
		default:
			values = []string{decodeHeader(h[strings.ToLower(strings.TrimPrefix(r.Field, "header:"))])}
		}
		if ruleMatch(r, values...) {
			kind := "rule: "
			if r.Origin == "server" {
				kind = "server rule: "
			}
			return "rule", r.Action, kind + truncate(ruleLabel(r), 120)
		}
	}
	if attach {
		v := parsed()
		for _, a := range v["attachments"].([]map[string]any) {
			exts, _ := a["exts"].([]string)
			if slices.ContainsFunc(exts, func(e string) bool { return slices.Contains(p.BlockExt, e) }) {
				name, _ := a["name"].(string)
				return "attachment", p.AttachAction, "attachment: " + truncate(strings.ToLower(name), 120)
			}
		}
		// Parts past the caps were not looked at: fail closed rather than let a payload through.
		if v["incomplete"] == true {
			return "attachment", p.AttachAction, "attachment: too many or too deeply nested parts to check"
		}
	}
	return "", "", ""
}

// truncate is capText with an ellipsis when something was cut.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

// ---- outbound bursts ----

// outbound counts mail sent from here (logged-in clients, local programs) to other servers,
// per envelope sender and per sender domain ("*@domain"), in hourly buckets.
var outbound struct {
	sync.Mutex
	hour      int64
	cur, prev map[string]int
}

// outboundCount adds one message for key in the current hour. At most 100000 keys an hour.
func outboundCount(key string) {
	if key == "" {
		key = "<>"
	}
	outbound.Lock()
	defer outbound.Unlock()
	if h := time.Now().Unix() / 3600; h != outbound.hour {
		if h == outbound.hour+1 {
			outbound.prev = outbound.cur
		} else {
			outbound.prev = nil
		}
		outbound.hour, outbound.cur = h, map[string]int{}
	}
	if len(outbound.cur) < 100000 || outbound.cur[key] > 0 {
		outbound.cur[key]++
	}
}

// localOrigin: the message was handed over here: local pickup (no client address), loopback
// or one of this server's addresses.
func localOrigin(ip string) bool {
	if ip == "" {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || localAddress(addr)
}

// outboundOver: keys at or over limit in the last hour (a sliding estimate: this hour's count
// plus the share of the last hour that still falls in the window), most first.
func outboundOver(limit int) []string {
	outbound.Lock()
	defer outbound.Unlock()
	now := time.Now().Unix()
	left := 1 - float64(now%3600)/3600 // share of the previous bucket still inside the window
	est := map[string]float64{}
	switch now/3600 - outbound.hour {
	case 0:
		for k, n := range outbound.prev {
			est[k] += float64(n) * left
		}
		for k, n := range outbound.cur {
			est[k] += float64(n)
		}
	case 1:
		for k, n := range outbound.cur {
			est[k] += float64(n) * left
		}
	default:
		return nil
	}
	keys := []string{}
	for k, n := range est {
		if n+0.5 >= float64(limit) {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		return est[keys[i]] > est[keys[j]] || (est[keys[i]] == est[keys[j]] && keys[i] < keys[j])
	})
	out := []string{}
	for _, k := range keys {
		out = append(out, fmt.Sprintf("%s (%d)", k, int(est[k]+0.5)))
	}
	return out
}

// mailAlerts: the conditions to report now (metricssched polls this and notifies the admin).
func mailAlerts(cfg scanConfig) []map[string]any {
	alerts := []map[string]any{}
	if cfg.AlertQueue > 0 {
		if n, err := queueCountCached(); err == nil && n >= cfg.AlertQueue {
			alerts = append(alerts, map[string]any{"kind": "mail_queue", "message": fmt.Sprintf("%d messages in the mail queue (alert at %d)", n, cfg.AlertQueue)})
		}
	}
	if cfg.AlertOutbound > 0 && cfg.Enabled {
		if over := outboundOver(cfg.AlertOutbound); len(over) > 0 {
			alerts = append(alerts, map[string]any{"kind": "mail_outbound", "message": truncate(fmt.Sprintf("Outbound burst, messages in an hour (alert at %d): %s", cfg.AlertOutbound, strings.Join(over, ", ")), 480)})
		}
	}
	alerts = append(alerts, msAlert()...)
	alerts = append(alerts, sendAlerts()...)
	alerts = append(alerts, outspamAlerts()...)
	alerts = append(alerts, autoholdAlerts()...)
	return append(alerts, monitorAlerts()...)
}

// ---- firewall auto-ban ----

var mailBans struct {
	sync.Mutex
	hits   map[string][]time.Time // client -> spam messages in the last hour
	seen   map[string]time.Time   // client + Message-ID: one message to many recipients counts once
	banned map[string]time.Time
}

// mailBanFirewall adds a temporary ban; a variable so tests can replace it.
var mailBanFirewall = banFirewall

// banHit counts a spam message from a client and bans it at cfg.BanHits within an hour.
// Never banned: authenticated senders (a customer whose mail scored high), local, private and
// loopback addresses, this server's own addresses and the exempt list. Returns whether it banned.
func banHit(cfg scanConfig, ip string, authenticated bool, messageID string) bool {
	if cfg.BanHits <= 0 || authenticated || ip == "" {
		return false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || addr.IsMulticast() || localAddress(addr) || banExempt(cfg.BanExempt, addr) {
		return false
	}
	key, now := addr.String(), time.Now()
	mailBans.Lock()
	if mailBans.hits == nil {
		mailBans.hits, mailBans.seen, mailBans.banned = map[string][]time.Time{}, map[string]time.Time{}, map[string]time.Time{}
	}
	if until, ok := mailBans.banned[key]; ok {
		if now.Before(until) {
			mailBans.Unlock()
			return false
		}
		delete(mailBans.banned, key)
	}
	if messageID != "" {
		k := key + " " + messageID
		if t, ok := mailBans.seen[k]; ok && now.Sub(t) < time.Hour {
			mailBans.Unlock()
			return false
		}
		if len(mailBans.seen) >= 100000 {
			for s, t := range mailBans.seen {
				if now.Sub(t) >= time.Hour {
					delete(mailBans.seen, s)
				}
			}
		}
		if len(mailBans.seen) < 100000 {
			mailBans.seen[k] = now
		}
	}
	recent := []time.Time{}
	for _, t := range mailBans.hits[key] {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	if _, known := mailBans.hits[key]; !known && len(mailBans.hits) >= 50000 {
		// Many distinct clients: drop the expired ones; while still full, new clients wait.
		for k, ts := range mailBans.hits {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= time.Hour {
				delete(mailBans.hits, k)
			}
		}
		if len(mailBans.hits) >= 50000 {
			mailBans.Unlock()
			return false
		}
	}
	recent = append(recent, now)
	ban := len(recent) >= cfg.BanHits
	if ban {
		delete(mailBans.hits, key)
		mailBans.banned[key] = now.Add(time.Duration(cfg.BanHours) * time.Hour)
	} else {
		mailBans.hits[key] = recent
	}
	mailBans.Unlock()
	if ban {
		hours, hits := cfg.BanHours, len(recent)
		go func() {
			backend, err := mailBanFirewall(addr, hours, hits)
			entry := map[string]any{"time": time.Now().UTC().Format(time.RFC3339), "ip": key, "hits": hits, "hours": hours, "backend": backend}
			if err != nil {
				entry["error"] = err.Error()
				log.Printf("mail filtering: ban %s: %v", key, err)
				mailBans.Lock()
				delete(mailBans.banned, key)
				mailBans.Unlock() // not banned: keep counting
			}
			banLog(entry)
		}()
	}
	return ban
}

// banExempt reports whether addr is in the admin's list of addresses and ranges never banned.
func banExempt(list []string, addr netip.Addr) bool {
	for _, e := range list {
		if p, err := netip.ParsePrefix(e); err == nil && p.Contains(addr) {
			return true
		}
		if a, err := netip.ParseAddr(e); err == nil && a.Unmap() == addr {
			return true
		}
	}
	return false
}

// validBanExempt checks that list as saved.
func validBanExempt(list []string) error {
	if len(list) > 200 {
		return errors.New("at most 200 exempt addresses")
	}
	for _, e := range list {
		if _, err := netip.ParsePrefix(e); err == nil {
			continue
		}
		if a, err := netip.ParseAddr(e); err != nil || a.Zone() != "" {
			return fmt.Errorf("invalid exempt address %q (an IP or CIDR range)", e)
		}
	}
	return nil
}

var localAddrs struct {
	sync.Mutex
	at  time.Time
	set map[netip.Addr]bool
}

// localAddress reports whether addr is on one of this server's interfaces (the list is
// cached for 10 minutes).
func localAddress(addr netip.Addr) bool {
	localAddrs.Lock()
	defer localAddrs.Unlock()
	if time.Since(localAddrs.at) > 10*time.Minute {
		set := map[netip.Addr]bool{}
		if list, err := net.InterfaceAddrs(); err == nil {
			for _, a := range list {
				if p, err := netip.ParsePrefix(a.String()); err == nil {
					set[p.Addr().Unmap()] = true
				}
			}
		}
		localAddrs.at, localAddrs.set = time.Now(), set
	}
	return localAddrs.set[addr]
}

// banFirewall: a temporary deny of the mail ports that the firewall lifts by itself
// (csf -td, firewalld --timeout).
func banFirewall(addr netip.Addr, hours, hits int) (string, error) {
	backend := firewallBackend()
	switch backend {
	case "csf":
		out, err := exec.Command("/usr/sbin/csf", "-td", addr.String(), fmt.Sprint(hours*3600), "-p", mailBanPorts, fmt.Sprintf("mail filtering: %d spam messages in an hour", hits)).CombinedOutput()
		if err != nil {
			return backend, errors.New(lastLines(string(out), 2))
		}
	case "firewalld":
		for _, rule := range banRules(addr) {
			if out, err := exec.Command("firewall-cmd", "--add-rich-rule="+rule, fmt.Sprintf("--timeout=%dh", hours)).CombinedOutput(); err != nil {
				return backend, errors.New(lastLines(string(out), 2))
			}
		}
	default:
		return backend, errors.New("no firewall: not banned")
	}
	return backend, nil
}

// banRules: one firewalld rich rule per mail port.
func banRules(addr netip.Addr) []string {
	family := "ipv4"
	if addr.Is6() {
		family = "ipv6"
	}
	rules := []string{}
	for _, port := range strings.Split(mailBanPorts, ",") {
		rules = append(rules, fmt.Sprintf("rule family=%q source address=%q port port=%q protocol=\"tcp\" drop", family, addr.String(), port))
	}
	return rules
}

// mailBansReapply puts active bans back after a firewalld reload, which drops runtime rules.
// csf keeps its temporary bans across restarts itself.
func mailBansReapply() {
	if firewallBackend() != "firewalld" {
		return
	}
	for _, b := range banList() {
		if b["active"] != true {
			continue
		}
		addr, err := netip.ParseAddr(fmt.Sprint(b["ip"]))
		until, err2 := time.Parse(time.RFC3339, fmt.Sprint(b["until"]))
		left := time.Until(until)
		if err != nil || err2 != nil || left < time.Minute {
			continue
		}
		for _, rule := range banRules(addr) {
			_ = exec.Command("firewall-cmd", "--add-rich-rule="+rule, fmt.Sprintf("--timeout=%ds", int(left.Seconds()))).Run()
		}
	}
}

// mailUnban lifts a ban in the firewall and in memory, and logs it.
func mailUnban(ip string) error {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return errors.New("invalid IP")
	}
	addr = addr.Unmap()
	switch firewallBackend() {
	case "csf":
		if out, err := exec.Command("/usr/sbin/csf", "-tr", addr.String()).CombinedOutput(); err != nil {
			return errors.New(lastLines(string(out), 2))
		}
	case "firewalld":
		removed := false
		// --remove-rich-rule exits 0 for a rule that is not there: query first.
		for _, rule := range banRules(addr) {
			if exec.Command("firewall-cmd", "--query-rich-rule="+rule).Run() == nil && exec.Command("firewall-cmd", "--remove-rich-rule="+rule).Run() == nil {
				removed = true
			}
		}
		mailBans.Lock()
		_, known := mailBans.banned[addr.String()]
		mailBans.Unlock()
		// Rules already gone (firewalld reloaded): still forget the ban, or it comes back on reapply.
		if !removed && !known {
			return errors.New("no ban for this address in the firewall")
		}
	default:
		return errors.New("no firewall")
	}
	mailBans.Lock()
	delete(mailBans.banned, addr.String())
	mailBans.Unlock()
	banLog(map[string]any{"time": time.Now().UTC().Format(time.RFC3339), "ip": addr.String(), "unbanned": true})
	return nil
}

// banLog appends to the ban log, which banList and mailBansReapply read back.
func banLog(entry map[string]any) {
	mailScanMu.Lock()
	defer mailScanMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(mailScanBanLog), 0700); err != nil {
		return
	}
	if info, err := os.Stat(mailScanBanLog); err == nil && info.Size() > 20<<20 {
		_ = os.Rename(mailScanBanLog, mailScanBanLog+".1")
	}
	f, err := os.OpenFile(mailScanBanLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	raw, _ := json.Marshal(entry)
	_, _ = f.Write(append(raw, '\n'))
}

// readTail: the last max bytes of a file, from the first whole line.
func readTail(path string, max int64) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil
	}
	skip := info.Size() > max
	if skip {
		_, _ = f.Seek(info.Size()-max, io.SeekStart)
	}
	raw, _ := io.ReadAll(io.LimitReader(f, max))
	if skip {
		if i := strings.IndexByte(string(raw), '\n'); i >= 0 {
			raw = raw[i+1:]
		}
	}
	return raw
}

// banList: the last 200 bans, newest first, each marked active while it runs.
func banList() []map[string]any {
	items := []map[string]any{}
	for _, path := range []string{mailScanBanLog + ".1", mailScanBanLog} {
		for _, line := range strings.Split(string(readTail(path, 1<<20)), "\n") {
			var m map[string]any
			if line != "" && json.Unmarshal([]byte(line), &m) == nil {
				items = append(items, m)
			}
		}
	}
	lifted := map[string]time.Time{} // newest unban per address
	out := []map[string]any{}
	for i := len(items) - 1; i >= 0 && len(out) < 200; i-- {
		m := items[i]
		ip, _ := m["ip"].(string)
		at, _ := time.Parse(time.RFC3339, fmt.Sprint(m["time"]))
		if m["unbanned"] == true {
			if _, seen := lifted[ip]; !seen {
				lifted[ip] = at
			}
			continue
		}
		hours, _ := m["hours"].(float64)
		until := at.Add(time.Duration(hours) * time.Hour)
		l, ok := lifted[ip]
		m["until"] = until.UTC().Format(time.RFC3339)
		m["active"] = m["error"] == nil && time.Now().Before(until) && !(ok && !l.Before(at))
		out = append(out, m)
	}
	return out
}

// ---- queue auto-clean ----

// queueAutoClean deletes queued bounces (null sender) and deferred mail past their age limits.
func queueAutoClean(cfg scanConfig) {
	for _, c := range []struct {
		hours   int
		bounces bool
	}{{cfg.CleanBounceHours, true}, {cfg.CleanDeferredHours, false}} {
		if c.hours <= 0 {
			continue
		}
		n, err := queueApply("-d", queueFilter{Queue: "deferred", OlderHours: c.hours, BouncesOnly: c.bounces})
		if err != nil {
			log.Printf("mail queue clean-up: %v", err)
			continue
		}
		if n > 0 {
			what := "deferred messages"
			if c.bounces {
				what = "bounces"
			}
			log.Printf("mail queue clean-up: deleted %d %s older than %d hours", n, what, c.hours)
		}
	}
}
