package main

// The CSF page (Security > CSF): addresses, temporary blocks, lists, settings and logs. CSF's own
// pages need another control panel; this one calls the csf command and edits its files.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// csfFiles are the lists the page can edit. csf.cloudflare is left out: it holds account keys.
var csfFiles = map[string]string{
	"csf.allow": "Addresses that are always let in", "csf.deny": "Addresses that are blocked for good",
	"csf.ignore": "Addresses lfd never blocks", "csf.blocklists": "Public block lists to load",
	"csf.dyndns": "Host names with a changing address to let in", "csf.redirect": "Port and address redirects",
	"csf.pignore": "Processes that process tracking leaves alone", "csf.fignore": "Files that directory watching leaves alone",
	"csf.dirwatch": "Files and folders to watch for changes", "csf.signore": "Files that the integrity check leaves alone",
	"csf.rignore": "Domains and hosts lfd never blocks (by reverse name)", "csf.mignore": "Users and addresses that relay tracking leaves alone",
	"csf.suignore": "Users that the superuser check leaves alone", "csf.uidignore": "User numbers that user tracking leaves alone",
	"csf.logfiles": "Logs of the log scanner", "csf.logignore": "Lines the log scanner leaves out",
	"csf.syslogs": "Logs the page of CSF may show", "csf.syslogusers": "Users that may write to syslog",
	"csf.smtpauth": "Addresses that may sign in to send mail", "csf.sips": "Own addresses to close completely",
	"csf.rblconf": "Block lists the own addresses are looked up in",
}

// csfLocked settings belong to the panel, with the reason the page shows.
var csfLocked = map[string]string{
	"TESTING":      "The panel sets it when you switch to CSF and confirm",
	"AUTO_UPDATES": "The panel updates CSF, after checking the signature",
	"UI":           "CSF's own web page has a sign-in of its own with a default password; this page replaces it",
	// lfd adds the users of csf.syslogusers to this group: "disk" or "wheel" would give away root.
	"RESTRICT_SYSLOG_GROUP": "A group with more rights would hand them to the users of csf.syslogusers",
	"MESSENGER_USER":        "CSF works as root in the home of this user",
}

var (
	csfConfLineRE = regexp.MustCompile(`^([A-Za-z0-9_]+)\s*=\s*"(.*)"\s*$`)
	csfSectionRE  = regexp.MustCompile(`^#\s*SECTION:\s*(.+?)\s*$`)
	// csf puts many values into a command line that root's shell runs, some of them unchecked. So a
	// value is plain text without spaces, quotes or shell characters, and no option of iptables.
	csfValueRE = regexp.MustCompile(`^([A-Za-z0-9_.,:/@%?=+][A-Za-z0-9_.,:/@%?=+-]*)?$`)
	// Settings with a format of their own.
	csfValueREs = map[string]*regexp.Regexp{
		"DROP": csfTargetRE, "DROP_OUT": csfTargetRE,
		"PORTFLOOD": csfTriplesRE, "CONNLIMIT": csfTriplesRE, "PORTKNOCKING": csfTriplesRE,
	}
	csfTargetRE  = regexp.MustCompile(`^(DROP|REJECT|TARPIT)$`)
	csfTriplesRE = regexp.MustCompile(`^[a-z0-9;,]*$`)
	// csf does not check the ports of a redirect before the shell sees them.
	csfRedirectRE = regexp.MustCompile(`^(\*|[0-9A-Fa-f.:]+)\|(\*|\d{1,5})\|(\*|[0-9A-Fa-f.:]+)\|(\*|\d{1,5})\|(tcp|udp)(\s+#.*)?$`)
	// A rule with ports: tcp|in|d=22|s=192.0.2.1. Older CSF releases put the parts into a command line.
	csfAdvancedRE = regexp.MustCompile(`(?i)^(tcp|udp|icmp|in|out|[sd]=[a-z0-9._:,/-]+|[ug]=[a-z0-9._-]+)?(\|(tcp|udp|icmp|in|out|[sd]=[a-z0-9._:,/-]+|[ug]=[a-z0-9._-]+)?)+(\s.*)?$`)
	csfIncludeRE  = regexp.MustCompile(`^Include\s+/etc/csf/csf\.[a-z]+$`)
	csfSecretRE   = regexp.MustCompile(`SECRET|PASS|KEY$|^URLPROXY$`)
	csfPortsRE    = regexp.MustCompile(`^\d{1,5}(,\d{1,5}){0,14}$`)
	csfCommentRE  = regexp.MustCompile(`[^\pL\pN .,:@/()_]+`)
	csfSearchRE   = regexp.MustCompile(`^[0-9A-Fa-f.:/]{1,64}$`)
	csfTagRE      = regexp.MustCompile(`</?[a-z][^>]{0,200}>`)
	csfBlockRE    = regexp.MustCompile(`^(\S+(?:\s+\d+ [\d:]+)?) .*Firewall: \*?(.+?)\*? IN=.*\bSRC=(\S+) DST=(\S+)`)
	csfPortRE     = regexp.MustCompile(`\bPROTO=(\S+)(?:.*\bDPT=(\d+))?`)
)

// csfManage: {view: overview|settings|file|log|blocked|search, ...} reads, {action: ...} changes.
func csfManage(payload map[string]any) (map[string]any, error) {
	if csfInstalledVersion() == "" {
		return nil, errors.New("CSF is not installed")
	}
	if action := str(payload, "action"); action != "" {
		return csfChange(action, payload)
	}
	switch str(payload, "view") {
	case "", "overview":
		out := csfStatus()
		out["temporary"] = append(csfTemporary("/var/lib/csf/csf.tempban", "block"), csfTemporary("/var/lib/csf/csf.tempallow", "allow")...)
		counts := map[string]int{}
		for _, name := range []string{"csf.allow", "csf.deny", "csf.ignore"} {
			raw, _ := os.ReadFile("/etc/csf/" + name)
			counts[name] = len(csfEntries(string(raw)))
		}
		out["counts"] = counts
		return out, nil
	case "settings":
		raw, err := os.ReadFile(csfConf)
		if err != nil {
			return nil, err
		}
		locked, err := csfRestricted()
		if err != nil {
			return nil, err
		}
		return map[string]any{"sections": csfParseConf(string(raw), locked), "hash": csfHash(raw)}, nil
	case "file":
		name := str(payload, "file")
		if csfFiles[name] == "" {
			return nil, errors.New("unknown list")
		}
		raw, err := os.ReadFile("/etc/csf/" + name)
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		names := make([]string, 0, len(csfFiles))
		for n := range csfFiles {
			names = append(names, n)
		}
		sort.Strings(names)
		files := []map[string]string{}
		for _, n := range names {
			files = append(files, map[string]string{"name": n, "about": csfFiles[n]})
		}
		return map[string]any{"file": name, "content": string(raw), "hash": csfHash(raw), "files": files}, nil
	case "log":
		return map[string]any{"lines": csfLogLines(readTail("/var/log/lfd.log", 1<<20), str(payload, "q"), 300)}, nil
	case "blocked":
		return map[string]any{"items": csfBlocked(readTail("/var/log/messages", 4<<20), str(payload, "q"), 300)}, nil
	case "search":
		q := strings.TrimSpace(str(payload, "q"))
		if !csfSearchRE.MatchString(q) {
			return nil, errors.New("enter an address, a network or a port")
		}
		out, err := runFor(time.Minute, csfBin, "-g", q)
		if err != nil && out == "" {
			return nil, err
		}
		if len(out) > 64<<10 {
			out = out[:64<<10] + "\n..."
		}
		return map[string]any{"text": out}, nil
	}
	return nil, errors.New("unknown view")
}

// csfAddress accepts one address or a network, in the spelling CSF gets.
func csfAddress(text string) (netip.Prefix, string, error) {
	text = strings.TrimSpace(text)
	if addr, err := netip.ParseAddr(text); err == nil && addr.Zone() == "" {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), addr.String(), nil
	}
	p, err := netip.ParsePrefix(text)
	if err != nil {
		return p, "", errors.New("enter an IP address or a network such as 203.0.113.0/24")
	}
	if p = p.Masked(); p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 16 {
		return p, "", errors.New("this network is too large")
	}
	return p, p.String(), nil
}

// csfHits reports whether the network holds the administrator's own address.
func csfHits(p netip.Prefix, admin string) bool {
	addr, err := netip.ParseAddr(admin)
	return err == nil && p.Contains(addr.Unmap())
}

func csfChange(action string, payload map[string]any) (map[string]any, error) {
	switch action {
	case "settings":
		return csfSaveSettings(payload)
	case "file":
		return csfSaveFile(payload)
	case "restart":
		if !csfActive() {
			return nil, errors.New("CSF is not the firewall")
		}
		return map[string]any{"started": true}, csfBackground(action, func() ([]string, error) { return []string{"Rules loaded again"}, csfReload() })
	}
	net, ip, err := csfAddress(str(payload, "ip"))
	if err != nil {
		return nil, err
	}
	note := csfComment(str(payload, "comment"))
	if note == "" {
		note = "from the panel"
	}
	// A temporary rule: for how long, on which ports, in which direction.
	temp := func(flag string) []string {
		args := []string{flag, ip, strconv.Itoa(intValue(payload, "seconds", 0))}
		if ports := str(payload, "ports"); ports != "" {
			args = append(args, "-p", ports)
		}
		if d := str(payload, "direction"); d == "in" || d == "out" || d == "inout" {
			args = append(args, "-d", d)
		}
		return append(args, note)
	}
	if strings.HasPrefix(action, "temp-") {
		if s := intValue(payload, "seconds", 0); s < 60 || s > 365*86400 {
			return nil, errors.New("the time must be between a minute and a year")
		}
		if ports := str(payload, "ports"); ports != "" && !csfPortsRE.MatchString(ports) {
			return nil, errors.New("ports are numbers with a comma between them")
		}
	}
	if (action == "deny" || action == "temp-deny") && csfHits(net, str(payload, "adminIp")) {
		return nil, errors.New("this holds the address you are connected from: blocking it would lock you out")
	}
	var runs [][]string
	switch action {
	case "allow":
		runs = [][]string{{"-a", ip, note}}
	case "deny":
		runs = [][]string{{"-d", ip, note}}
	case "temp-allow":
		runs = [][]string{temp("-ta")}
	case "temp-deny":
		runs = [][]string{temp("-td")}
	case "unblock": // the permanent and the temporary block
		runs = [][]string{{"-dr", ip}, {"-trd", ip}}
	case "unallow":
		runs = [][]string{{"-ar", ip}, {"-tra", ip}}
	case "ignore":
		return csfIgnore(ip, note)
	default:
		return nil, errors.New("unknown action")
	}
	csfMu.Lock()
	defer csfMu.Unlock()
	var said []string
	for _, args := range runs {
		out, err := runFor(time.Minute, csfBin, args...)
		// csf ends with code 0 also when it refused.
		if low := strings.ToLower(out); err != nil || strings.Contains(low, "failed:") || strings.Contains(low, "is not a valid") || strings.Contains(low, "is one of this server") {
			return nil, errors.New("csf: " + lastLines(out, 2))
		}
		said = append(said, lastLines(out, 3))
	}
	return map[string]any{"text": strings.Join(said, "\n")}, nil
}

// csfComment keeps a comment plain: no dash, which csf would read as an option, no "#" or "|",
// which end a field in its files.
func csfComment(text string) string {
	text = strings.Join(strings.Fields(csfCommentRE.ReplaceAllString(text, " ")), " ")
	if r := []rune(text); len(r) > 100 {
		text = string(r[:100])
	}
	return text
}

// csfIgnore adds an address to csf.ignore: lfd never blocks it.
func csfIgnore(ip, note string) (map[string]any, error) {
	csfMu.Lock()
	defer csfMu.Unlock()
	raw, err := os.ReadFile("/etc/csf/csf.ignore")
	if err != nil {
		return nil, err
	}
	for _, line := range csfEntries(string(raw)) {
		if strings.Fields(line)[0] == ip {
			return map[string]any{"text": ip + " is in the list already"}, nil
		}
	}
	if err := writeKeepingOwner("/etc/csf/csf.ignore", []byte(strings.TrimRight(string(raw), "\n")+"\n"+ip+" # "+note+"\n")); err != nil {
		return nil, err
	}
	if csfActive() {
		if out, err := runFor(time.Minute, csfBin, "--lfd", "restart"); err != nil {
			return nil, errors.New("lfd: " + lastLines(out, 2))
		}
	}
	return map[string]any{"text": "lfd no longer blocks " + ip}, nil
}

// csfEntries are the lines of a list that count.
func csfEntries(text string) []string {
	out := []string{}
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

func csfHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// csfTemporary reads csf's own list: time|address|ports|direction|seconds|comment.
func csfTemporary(path, kind string) []map[string]any {
	raw, _ := os.ReadFile(path)
	out := []map[string]any{}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.SplitN(line, "|", 6)
		if len(f) < 6 {
			continue
		}
		start, _ := strconv.ParseInt(f[0], 10, 64)
		length, _ := strconv.ParseInt(f[4], 10, 64)
		out = append(out, map[string]any{"kind": kind, "ip": f[1], "ports": f[2], "direction": f[3],
			"until": time.Unix(start+length, 0).UTC().Format(time.RFC3339), "comment": f[5]})
		if len(out) == 500 {
			break
		}
	}
	return out
}

// csfRestricted are the settings the page shows but does not change: the ones CSF itself keeps
// off its pages (programs it runs as root, log files), and the panel's own.
func csfRestricted() (map[string]string, error) {
	raw, err := os.ReadFile("/usr/local/csf/lib/restricted.txt")
	if err != nil {
		return nil, fmt.Errorf("CSF's list of protected settings: %w", err)
	}
	out := map[string]string{}
	for _, key := range strings.Fields(string(raw)) {
		out[key] = "CSF allows a change only in /etc/csf/csf.conf itself"
	}
	for key, why := range csfLocked {
		out[key] = why
	}
	return out, nil
}

type csfSetting struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Help   string `json:"help"`
	Locked string `json:"locked,omitempty"`
}

type csfSection struct {
	Name     string       `json:"name"`
	Settings []csfSetting `json:"settings"`
}

// csfParseConf reads csf.conf: sections, settings and the comment above each one.
func csfParseConf(conf string, locked map[string]string) []csfSection {
	sections := []csfSection{{Name: "Settings"}}
	var help []string
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimRight(line, "\r")
		if m := csfSectionRE.FindStringSubmatch(line); m != nil {
			sections, help = append(sections, csfSection{Name: m[1]}), nil
			continue
		}
		if strings.HasPrefix(line, "#") {
			help = append(help, strings.TrimRight(csfTagRE.ReplaceAllString(strings.TrimPrefix(strings.TrimPrefix(line, "#"), "   "), ""), " "))
			continue
		}
		m := csfConfLineRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		s := csfSetting{Key: m[1], Value: m[2], Help: strings.Trim(strings.ReplaceAll(strings.Join(help, "\n"), " #\n", "\n"), " #\n"), Locked: csfLockedWhy(m[1], m[2], locked)}
		if csfSecretRE.MatchString(s.Key) && s.Value != "" {
			s.Value = "(hidden)"
		}
		last := &sections[len(sections)-1]
		last.Settings, help = append(last.Settings, s), nil
	}
	out := []csfSection{}
	for _, s := range sections {
		if len(s.Settings) > 0 {
			out = append(out, s)
		}
	}
	return out
}

// csfLockedWhy: a path is locked too, also one a later CSF forgets in its own list.
func csfLockedWhy(key, value string, locked map[string]string) string {
	if why := locked[key]; why != "" {
		return why
	}
	if strings.HasPrefix(key, "UI_") {
		return csfLocked["UI"]
	}
	if strings.HasPrefix(value, "/") {
		return "A path or program: change it in /etc/csf/csf.conf itself"
	}
	return ""
}

// csfApplySettings puts values into the text of csf.conf.
func csfApplySettings(conf string, values map[string]any, locked map[string]string, mustStayOpen []int) (string, error) {
	lines := strings.Split(conf, "\n")
	left := map[string]string{}
	for key, v := range values {
		value, ok := v.(string)
		if !ok || len(value) > 8000 {
			return "", fmt.Errorf("%s: the value is too long", key)
		}
		left[key] = strings.TrimSpace(value)
	}
	for i, line := range lines {
		m := csfConfLineRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		value, ok := left[m[1]]
		if !ok {
			continue
		}
		delete(left, m[1])
		if value == m[2] {
			continue
		}
		if why := csfLockedWhy(m[1], m[2], locked); why != "" {
			return "", fmt.Errorf("%s: %s", m[1], why)
		}
		format := csfValueREs[m[1]]
		if format == nil {
			format = csfValueRE
		}
		if !format.MatchString(value) {
			return "", fmt.Errorf("%s: this value is not allowed here. Use letters, digits and . , : / @ - _ only, without spaces", m[1])
		}
		if (m[1] == "ETH_DEVICE" || m[1] == "ETH6_DEVICE") && value != "" && value != csfNetDevice() {
			return "", fmt.Errorf("%s: leave it empty or use %s, the card with the default route; with another one nobody reaches the server", m[1], csfNetDevice())
		}
		if strings.HasPrefix(value, "/") {
			return "", fmt.Errorf("%s: a path can be set only in /etc/csf/csf.conf itself", m[1])
		}
		if m[1] == "TCP_IN" || m[1] == "TCP6_IN" {
			for _, port := range mustStayOpen {
				if !csfPortOpen(value, port) {
					return "", fmt.Errorf("%s: port %d carries SSH or the panel; without it you would be locked out", m[1], port)
				}
			}
		}
		lines[i] = m[1] + ` = "` + value + `"`
	}
	for key := range left {
		return "", fmt.Errorf("csf.conf has no setting %s", key)
	}
	return strings.Join(lines, "\n"), nil
}

// csfNetDevice is the network card with the default route.
func csfNetDevice() string {
	out, _ := runFor(30*time.Second, "ip", "-o", "route", "show", "default")
	f := strings.Fields(out)
	for i := range f {
		if f[i] == "dev" && i+1 < len(f) {
			return f[i+1]
		}
	}
	return ""
}

// csfPortOpen reports whether a list such as "22,80,30000:35000" holds port.
func csfPortOpen(list string, port int) bool {
	for _, p := range strings.Split(list, ",") {
		if firewallCovers(strings.ReplaceAll(strings.TrimSpace(p), ":", "-"), []int{port}) {
			return true
		}
	}
	return false
}

// csfSaveSettings writes changed settings and loads them; when CSF does not load, the old file
// comes back.
func csfSaveSettings(payload map[string]any) (map[string]any, error) {
	values, _ := payload["values"].(map[string]any)
	if len(values) == 0 {
		return nil, errors.New("nothing was changed")
	}
	locked, err := csfRestricted()
	if err != nil {
		return nil, err
	}
	return csfWriteAndLoad(csfConf, str(payload, "hash"), str(payload, "adminIp"), "settings", func(old string) (string, error) {
		return csfApplySettings(old, values, locked, append(sshPorts(), panelPortEnv()))
	})
}

// csfSaveFile replaces one of the lists.
func csfSaveFile(payload map[string]any) (map[string]any, error) {
	name, content := str(payload, "file"), strings.ReplaceAll(str(payload, "content"), "\r\n", "\n")
	if csfFiles[name] == "" {
		return nil, errors.New("unknown list")
	}
	if err := csfCheckList(name, content, str(payload, "adminIp")); err != nil {
		return nil, err
	}
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	return csfWriteAndLoad("/etc/csf/"+name, str(payload, "hash"), str(payload, "adminIp"), name, func(string) (string, error) { return content, nil })
}

func csfCheckList(name, content, admin string) error {
	if len(content) > 1<<20 || strings.ContainsRune(content, 0) {
		return errors.New("the list is too large")
	}
	// Perl ends a line at more characters than Go does: a comment could hide a second line.
	if strings.ContainsFunc(content, func(r rune) bool {
		return r < ' ' && r != '\n' && r != '\t' || r >= 0x7f && r < 0xa0 || r == 0x2028 || r == 0x2029 || r == utf8.RuneError
	}) {
		return errors.New("the list has control characters or is not plain UTF-8 text")
	}
	rules := []string{"csf.allow", "csf.deny", "csf.dyndns"} // csf makes firewall rules of their lines
	for _, line := range csfEntries(content) {
		first := strings.Fields(line)[0]
		// "Include <file>" reads the file as root, and csf shows lines it does not understand.
		if strings.HasPrefix(strings.ToLower(line), "include") && (!csfIncludeRE.MatchString(line) || strings.HasSuffix(line, ".conf") || strings.HasSuffix(line, ".cloudflare")) {
			return errors.New("Include only takes another list in /etc/csf, such as Include /etc/csf/csf.more")
		}
		if name == "csf.redirect" && !csfRedirectRE.MatchString(line) {
			return fmt.Errorf("%q is not a redirect: use address|port|address|port|tcp", line)
		}
		// The lines of the other lists are not checked as rules.
		if other := filepath.Base(line); strings.HasPrefix(line, "Include") && slices.Contains(rules, name) && csfFiles[other] != "" && !slices.Contains(rules, other) {
			return fmt.Errorf("%s cannot include %s: it holds no firewall rules", name, other)
		}
		before, _, _ := strings.Cut(line, "#")
		if slices.Contains(rules, name) && strings.Contains(first+before, "|") && !csfAdvancedRE.MatchString(line) {
			return fmt.Errorf("%q is not a rule: use for example tcp|in|d=22|s=192.0.2.1", line)
		}
		if name == "csf.deny" {
			if p, err := netip.ParsePrefix(first); err == nil && csfHits(p.Masked(), admin) {
				return fmt.Errorf("%s holds the address you are connected from: blocking it would lock you out", first)
			}
			if a, err := netip.ParseAddr(first); err == nil && csfHits(netip.PrefixFrom(a, a.BitLen()), admin) {
				return errors.New("the list has the address you are connected from: blocking it would lock you out")
			}
		}
	}
	return nil
}

// csfWriteAndLoad changes one file and loads it in the background. lfd writes to these files as
// well: hash is what the page read, and a file that changed since then is not overwritten.
func csfWriteAndLoad(path, hash, admin, what string, change func(old string) (string, error)) (map[string]any, error) {
	if !csfMu.TryLock() {
		return nil, errors.New("a firewall change is already running")
	}
	defer csfMu.Unlock()
	old, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if csfHash(old) != hash {
		return nil, errors.New("the file changed since you opened it (CSF writes to it too): load the page again")
	}
	text, err := change(string(old))
	if err != nil {
		return nil, err
	}
	if text == string(old) {
		return map[string]any{"saved": true}, nil
	}
	// The running task waits for csfMu, so it starts after this write.
	undo := func() {
		back := old
		// lfd adds lines to its lists at any time: keep those that came after this save.
		if now, err := os.ReadFile(path); err == nil && len(now) > len(text) && strings.HasPrefix(string(now), text) {
			back = append(bytes.Clone(old), now[len(text):]...)
		}
		_ = writeKeepingOwner(path, back)
	}
	if err := writeKeepingOwner(path, []byte(text)); err != nil {
		return nil, err
	}
	if !csfActive() {
		return map[string]any{"saved": true}, nil
	}
	err = csfBackground("save", func() ([]string, error) {
		notes := []string{"Saved and loaded: " + what}
		if _, ip, err := csfAddress(admin); err == nil && path == csfConf {
			// A country filter or a limit can shut out the administrator too: an hour to undo it.
			if until := csfLetInHour(ip); until != "" {
				notes = append(notes, "Your address "+ip+" stays let in until "+until+" UTC, so that you can undo a setting that locks you out")
			}
		}
		if err := csfReload(); err != nil {
			undo()
			if e := csfReload(); e != nil {
				return nil, fmt.Errorf("CSF did not load this (%v), and not the old file either: %v", err, e)
			}
			return nil, fmt.Errorf("CSF did not load this, the old file is back: %w", err)
		}
		return notes, nil
	})
	if err != nil {
		undo()
		return nil, err
	}
	return map[string]any{"saved": true, "started": true}, nil
}

// csfLetInHour lets ip in on all ports for an hour or more and returns until when. csf does not
// make a rule longer that is there already, so a shorter one goes first.
func csfLetInHour(ip string) string {
	end := func() time.Time {
		var last time.Time
		for _, rule := range csfTemporary("/var/lib/csf/csf.tempallow", "allow") {
			until, _ := time.Parse(time.RFC3339, fmt.Sprint(rule["until"]))
			if rule["ip"] == ip && rule["ports"] == "" && until.After(last) {
				last = until
			}
		}
		return last
	}
	if time.Until(end()) < 55*time.Minute {
		_, _ = runFor(time.Minute, csfBin, "-tra", ip)
		_, _ = runFor(time.Minute, csfBin, "-ta", ip, "3600", "otono settings changed")
	}
	if until := end(); time.Until(until) > 0 {
		return until.UTC().Format("15:04")
	}
	return ""
}

// csfLogLines are the newest lines first.
func csfLogLines(raw []byte, q string, limit int) []string {
	q = strings.ToLower(strings.TrimSpace(q))
	out := []string{}
	lines := strings.Split(string(raw), "\n")
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		if lines[i] != "" && strings.Contains(strings.ToLower(lines[i]), q) {
			out = append(out, lines[i])
		}
	}
	return out
}

// csfBlocked are the packets the rules dropped, from the kernel's lines in the system log.
func csfBlocked(raw []byte, q string, limit int) []map[string]string {
	out := []map[string]string{}
	for _, line := range csfLogLines(raw, "Firewall: ", 20000) {
		m := csfBlockRE.FindStringSubmatch(line)
		if m == nil || q != "" && !strings.Contains(line, strings.TrimSpace(q)) {
			continue
		}
		item := map[string]string{"time": m[1], "reason": strings.TrimSpace(m[2]), "ip": m[3], "to": m[4]}
		if p := csfPortRE.FindStringSubmatch(line); p != nil {
			item["protocol"], item["port"] = p[1], p[2]
		}
		if out = append(out, item); len(out) == limit {
			break
		}
	}
	return out
}
