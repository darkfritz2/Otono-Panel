package main

// Mail filtering diagnostics: statistics from the filter log, a health check of the filter's
// wiring ("doctor") and a configuration test with a simulated message.

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ---- statistics ----

// statDay is one day (one bar) of the statistics.
type statDay struct {
	Date        string `json:"date"`
	Clean       int    `json:"clean"`
	Spam        int    `json:"spam"`
	High        int    `json:"high"`
	Blocked     int    `json:"blocked"`
	Relayed     int    `json:"relayed"`
	Quarantined int    `json:"quarantined"`
	Deleted     int    `json:"deleted"`
	Junk        int    `json:"junk"`
	Released    int    `json:"released"`
}

var mailStatsCache = struct {
	sync.Mutex
	m map[string]statsCached
}{m: map[string]statsCached{}}

// statsCached is a computed answer, reused for a minute.
type statsCached struct {
	at  time.Time
	out map[string]any
}

// statCategory sorts a logged message into one bar segment. A rule or attachment match that
// delivers counts as clean.
func statCategory(m scanMeta) string {
	switch {
	case m.Action == "relayed":
		return "relayed"
	case m.Verdict == "low":
		return "spam"
	case m.Verdict == "high":
		return "high"
	case m.Verdict == "blocked", m.Verdict == "virus", (m.Verdict == "rule" || m.Verdict == "attachment" || m.Verdict == "unauthenticated") && m.Action != "delivered":
		return "blocked"
	}
	return "clean"
}

// addrDomain: the part after the last @ in lower case, or "".
func addrDomain(a string) string {
	if at := strings.LastIndex(a, "@"); at >= 0 && at < len(a)-1 {
		return strings.ToLower(a[at+1:])
	}
	return ""
}

// mailStats: per-day counts and top lists for the last days (at most 90 and the log's age).
// An account sees its domains' inbound mail only (scope); client IPs and outbound senders are
// the admin's.
func mailStats(payload map[string]any, scope map[string]bool) (map[string]any, error) {
	cfg := loadScanConfig()
	days := intValue(payload, "days", 7)
	if days != 30 && days != 90 {
		days = 7
	} // three periods only: each is one cache entry
	if days > cfg.LogDays {
		days = cfg.LogDays
	}
	keys := []string{}
	for d := range scope {
		keys = append(keys, d)
	}
	sort.Strings(keys)
	key := fmt.Sprintf("%d|%v|%s", days, scope == nil, strings.Join(keys, ","))
	cached := func() map[string]any {
		mailStatsCache.Lock()
		defer mailStatsCache.Unlock()
		if c, ok := mailStatsCache.m[key]; ok && time.Since(c.at) < time.Minute {
			return c.out
		}
		return nil
	}
	if out := cached(); out != nil {
		return out, nil
	}

	mailScanLogQMu.Lock() // whole day files: one reader at a time, like the log view
	defer mailScanLogQMu.Unlock()
	if out := cached(); out != nil {
		return out, nil
	} // computed while this call waited
	series := make([]statDay, days)
	senders, rcptDomains, clients, outbound := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	bump := func(m map[string]int, k string) {
		if k != "" && (len(m) < 20000 || m[k] > 0) {
			m[k]++
		}
	}
	for i := 0; i < days; i++ {
		day := time.Now().UTC().AddDate(0, 0, -(days - 1 - i)).Format("2006-01-02")
		s := &series[i]
		s.Date = day
		_ = eachLogLine(mailScanLogDir+"/"+day+".jsonl", scope, func(m scanMeta) {
			if m.Action == "released" {
				s.Released++
				return
			} // a second line for a message already counted
			switch statCategory(m) {
			case "relayed":
				s.Relayed++
				bump(outbound, strings.ToLower(m.Sender))
				return
			case "spam":
				s.Spam++
			case "high":
				s.High++
			case "blocked":
				s.Blocked++
			default:
				s.Clean++
			}
			switch m.Action {
			case "quarantined":
				s.Quarantined++
			case "deleted":
				s.Deleted++
			case "junk":
				s.Junk++
			}
			sd := addrDomain(m.Sender)
			if sd == "" {
				sd = addrDomain(m.From)
			}
			bump(senders, sd)
			bump(rcptDomains, m.Domain)
			bump(clients, m.ClientIP)
		})
	}
	totals := statDay{Date: "total"}
	for _, s := range series {
		totals.Clean += s.Clean
		totals.Spam += s.Spam
		totals.High += s.High
		totals.Blocked += s.Blocked
		totals.Relayed += s.Relayed
		totals.Quarantined += s.Quarantined
		totals.Deleted += s.Deleted
		totals.Junk += s.Junk
		totals.Released += s.Released
	}
	out := map[string]any{"days": days, "series": series, "totals": totals, "topSenderDomains": queueTop(senders, 8),
		"generated": time.Now().UTC().Format(time.RFC3339), "enabled": cfg.Enabled}
	if scope == nil {
		out["topRecipientDomains"] = queueTop(rcptDomains, 8)
		out["topClients"] = queueTop(clients, 10)
		out["topOutbound"] = queueTop(outbound, 8)
	}
	mailStatsCache.Lock()
	for k, c := range mailStatsCache.m {
		if time.Since(c.at) > time.Minute {
			delete(mailStatsCache.m, k)
		}
	}
	if len(mailStatsCache.m) < 200 {
		mailStatsCache.m[key] = statsCached{time.Now(), out}
	}
	mailStatsCache.Unlock()
	return out, nil
}

// ---- doctor ----

// doctorCheck is one line of the health check.
type doctorCheck struct {
	ID      string `json:"id"`
	Status  string `json:"status"` // ok, info, warn, fail
	Title   string `json:"title"`
	Detail  string `json:"detail,omitempty"`
	Fix     string `json:"fix,omitempty"`     // what to do, in words or a command
	Fixable bool   `json:"fixable,omitempty"` // the panel can repair it (doctor.fix)
}

const mailShim = "/usr/local/bin/otono-mailfilter"

// doctorFixes repair the panel's own wiring only; system services are named, never touched.
var doctorFixes = map[string]func() error{
	"transport": func() error {
		if err := ensureBoxtrapperTransport(); err != nil {
			return err
		}
		if err := mailReload(); err != nil {
			log.Printf("mail doctor: reload after repair: %v", err)
		} // master.cf is fixed either way
		return nil
	},
	"header_checks": func() error { return headerChecksSetup(true) },
	"junk_folder":   func() error { return junkFolderSetup(true) },
	"junk_learn":    func() error { return learnSetup(true) },
}

// mailDoctorFix runs the repair for a check, only while that check is failing.
func mailDoctorFix(id string) error {
	fix, ok := doctorFixes[id]
	if !ok {
		return errors.New("nothing to repair for this check")
	}
	if id != "transport" { // the transport also serves BoxTrapper and mailing lists; it takes masterCfMu, which a snapshot restore holds before mailScanCfgMu
		mailScanCfgMu.Lock()
		defer mailScanCfgMu.Unlock() // not while filtering is being turned off
		if cfg := loadScanConfig(); !cfg.Enabled || cfg.Broken {
			return errors.New("mail filtering is off")
		}
	}
	if !slices.ContainsFunc(mailDoctor(), func(c doctorCheck) bool { return c.ID == id && c.Fixable }) {
		return errors.New("this check is not failing")
	}
	return fix()
}

// mailDoctor checks every part of the filter's wiring. It changes nothing.
func mailDoctor() []doctorCheck {
	cfg := loadScanConfig()
	on := cfg.Enabled && !cfg.Broken
	checks := []doctorCheck{}
	add := func(c doctorCheck) { checks = append(checks, c) }
	// needed: a problem only while filtering is on.
	needed := func(c doctorCheck) {
		if !on && (c.Status == "fail" || c.Status == "warn") {
			c.Status, c.Fixable = "info", false
		}
		add(c)
	}

	switch {
	case cfg.Broken:
		add(doctorCheck{ID: "config", Status: "fail", Title: "Filter settings unreadable", Detail: mailScanConfPath + " does not parse; filtering is suspended.", Fix: "Save the settings again in Mail filtering › Settings, or restore the file from a backup."})
	case !cfg.Enabled:
		add(doctorCheck{ID: "config", Status: "info", Title: "Mail filtering is off", Detail: "Checks below that only matter while filtering is on are shown as information."})
	default:
		add(doctorCheck{ID: "config", Status: "ok", Title: "Mail filtering is on"})
	}
	if unitActive("postfix") {
		add(doctorCheck{ID: "postfix", Status: "ok", Title: "Postfix running"})
	} else {
		add(doctorCheck{ID: "postfix", Status: "fail", Title: "Postfix is not running", Fix: "systemctl start postfix; journalctl -u postfix -n 50"})
	}
	if cf, _ := postconfValue("content_filter"); strings.TrimSpace(cf) == "otono-boxtrapper" {
		add(doctorCheck{ID: "transport", Status: "ok", Title: "Postfix hands mail to the filter (content_filter)"})
	} else {
		add(doctorCheck{ID: "transport", Status: "fail", Title: "Postfix does not hand mail to the filter", Detail: "content_filter is " + strconv.Quote(strings.TrimSpace(cf)) + ".", Fix: "Repair sets content_filter and the filter transports in master.cf, then reloads Postfix.", Fixable: true})
	}
	if out, err := outFor(10*time.Second, "postconf", "-M", "otono-boxtrapper/unix"); err != nil || !bytes.Contains(out, []byte(mailShim)) {
		add(doctorCheck{ID: "transport", Status: "fail", Title: "Filter transport missing from master.cf", Fix: "Repair adds it back.", Fixable: true})
	}
	if out, err := outFor(10*time.Second, "postconf", "-M", "otono-reinject/unix"); err != nil || len(bytes.TrimSpace(out)) == 0 {
		add(doctorCheck{ID: "transport", Status: "fail", Title: "Reinjection listener (private/otono-reinject) missing from master.cf", Detail: "Released and filtered mail cannot go back to Postfix.", Fix: "Repair adds it back.", Fixable: true})
	}
	if info, err := os.Lstat(mailShim); err != nil {
		needed(doctorCheck{ID: "shim", Status: "fail", Title: "Filter program missing", Detail: mailShim + ": " + err.Error(), Fix: "Reinstall the panel agent (it installs the filter program)."})
	} else if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 || info.Mode()&0022 != 0 || info.Mode()&0111 == 0 || !info.Mode().IsRegular() {
		needed(doctorCheck{ID: "shim", Status: "fail", Title: "Filter program has unsafe permissions", Detail: mailShim + " " + info.Mode().String(), Fix: "chown root:root " + mailShim + "; chmod 755 " + mailShim})
	} else {
		add(doctorCheck{ID: "shim", Status: "ok", Title: "Filter program installed"})
	}
	if c, err := net.DialTimeout("tcp", "127.0.0.1:10024", 3*time.Second); err == nil {
		c.Close()
		add(doctorCheck{ID: "listener", Status: "ok", Title: "Agent accepts filter connections"})
	} else {
		needed(doctorCheck{ID: "listener", Status: "fail", Title: "Agent is not accepting filter connections", Detail: err.Error(), Fix: "systemctl restart otono-agent"})
	}
	if v, _ := postconfValue("header_checks"); strings.Contains(v, mailScanHChecks) {
		add(doctorCheck{ID: "header_checks", Status: "ok", Title: "Forged spam headers are removed"})
	} else {
		needed(doctorCheck{ID: "header_checks", Status: "fail", Title: "Incoming X-Spam headers are not removed", Detail: "A sender could set its own score.", Fix: "Repair adds the header_checks table.", Fixable: true})
	}
	if _, err := os.Stat(mailScanDovecot); err == nil {
		add(doctorCheck{ID: "junk_folder", Status: "ok", Title: "Junk folder filing set up in Dovecot"})
	} else {
		needed(doctorCheck{ID: "junk_folder", Status: "warn", Title: "Junk folder filing not set up", Detail: "Mail marked for Junk lands in the inbox.", Fix: "Repair writes the Dovecot Sieve setting.", Fixable: true})
	}
	if _, err := os.Stat(learnDovecot); err == nil {
		add(doctorCheck{ID: "junk_learn", Status: "ok", Title: "Moving mail into or out of Junk trains the spam filter"})
	} else {
		needed(doctorCheck{ID: "junk_learn", Status: "warn", Title: "Junk folder training not set up", Detail: "Moving mail to Junk in webmail or a mail app does not teach the spam filter.", Fix: "Repair writes the Dovecot IMAPSieve setting (needs dovecot-pigeonhole).", Fixable: true})
	}
	switch milter := hasMilter(spamMilter) || hasMilter(spamLegacyMilter); {
	case !milter:
		add(doctorCheck{ID: "spam", Status: "info", Title: "SpamAssassin is off", Detail: "Scores are not used; lists, rules and attachments still apply.", Fix: "Turn it on in Email › Spam and virus scanners."})
	case !unitActive("spamassassin"):
		add(doctorCheck{ID: "spam", Status: "fail", Title: "SpamAssassin is configured but spamd is not running", Detail: "Mail is delivered unscored.", Fix: "systemctl restart spamassassin spamass-milter"})
	case !unitActive("spamass-milter") && !unitActive("spamass-milter-root"):
		add(doctorCheck{ID: "spam", Status: "fail", Title: "The SpamAssassin milter is not running", Fix: "systemctl restart spamass-milter"})
	default:
		add(doctorCheck{ID: "spam", Status: "ok", Title: "SpamAssassin scoring"})
	}
	if fw := firewallBackend(); on && cfg.BanHits > 0 && (fw == "none" || (fw == "firewalld" && exec.Command("firewall-cmd", "--state").Run() != nil)) {
		add(doctorCheck{ID: "firewall", Status: "fail", Title: "Auto-ban is on but no firewall is running", Fix: "Start firewalld or csf, or set auto-ban to 0."})
	}
	add(relayCheck())
	quarantineUsage.Lock()
	quarantineRecount()
	used := quarantineUsage.total
	quarantineUsage.Unlock()
	limit := int64(cfg.QuarantineMB) << 20
	if pct := used * 100 / max(limit, 1); pct >= 90 {
		add(doctorCheck{ID: "quarantine", Status: "warn", Title: fmt.Sprintf("Quarantine %d%% full", pct), Detail: "When full, messages go to Junk instead.", Fix: "Raise the quarantine size or shorten how long messages are kept."})
	} else {
		add(doctorCheck{ID: "quarantine", Status: "ok", Title: fmt.Sprintf("Quarantine %d MB of %d MB", used>>20, cfg.QuarantineMB)})
	}
	if cfg.Archive {
		archiveUsage.Lock()
		aused := archiveUsage.total
		archiveUsage.Unlock() // counted by housekeeping
		alimit := int64(cfg.ArchiveMB) << 20
		if pct := aused * 100 / max(alimit, 1); pct >= 90 {
			add(doctorCheck{ID: "archive", Status: "warn", Title: fmt.Sprintf("Archive %d%% full", pct), Detail: "When full, new messages are not archived.", Fix: "Raise the archive size or keep archived mail fewer days."})
		} else {
			add(doctorCheck{ID: "archive", Status: "ok", Title: fmt.Sprintf("Archive %d MB of %d MB", aused>>20, cfg.ArchiveMB)})
		}
	}
	var fs syscall.Statfs_t
	if (syscall.Statfs(mailScanDir, &fs) == nil || syscall.Statfs(filepath.Dir(mailScanDir), &fs) == nil) && fs.Blocks > 0 {
		free := fs.Bavail * 100 / fs.Blocks
		st := "ok"
		if free < 5 {
			st = "fail"
		} else if free < 15 {
			st = "warn"
		}
		c := doctorCheck{ID: "disk", Status: st, Title: fmt.Sprintf("%d%% disk space free for the quarantine and log", free)}
		if fs.Files > 0 && fs.Ffree*100/fs.Files < 5 {
			c.Status, c.Title = "fail", "Almost no inodes free for the quarantine and log"
		}
		if c.Status != "ok" {
			c.Fix = "Free space on the file system of " + mailScanDir + ": past it, held mail and the log are not written."
		}
		add(c)
	}
	last := ""
	for d := 0; d < 2 && last == ""; d++ {
		if info, err := os.Stat(mailScanLogDir + "/" + time.Now().UTC().AddDate(0, 0, -d).Format("2006-01-02") + ".jsonl"); err == nil && info.Size() > 0 {
			last = info.ModTime().UTC().Format(time.RFC3339)
		}
	}
	if last != "" {
		add(doctorCheck{ID: "log", Status: "ok", Title: "Last message filtered " + last})
	} else {
		needed(doctorCheck{ID: "log", Status: "warn", Title: "No message filtered in the last two days", Detail: "Normal on a server with no mail; otherwise mail is not reaching the filter.", Fix: "Send a test message and check Email › Mail queue."})
	}
	add(resolverCheck())
	if c, ok := maillogCheck(); ok {
		add(c)
	}
	avc, _ := outFor(15*time.Second, "ausearch", "-m", "AVC", "-ts", "today")
	if slices.ContainsFunc(strings.Split(string(avc), "\n"), func(l string) bool {
		if !strings.Contains(l, "type=AVC") {
			return false
		}
		for _, k := range []string{`comm="otono`, `comm="postfix`, `comm="smtpd`, `comm="pipe`, `comm="spam`, `comm="local`, `comm="cleanup`, `comm="dovecot`} {
			if strings.Contains(l, k) {
				return true
			}
		}
		return false
	}) {
		add(doctorCheck{ID: "selinux", Status: "warn", Title: "SELinux denials today for mail programs", Fix: "ausearch -m AVC -ts today -i"})
	}
	return checks
}

// resolverCheck: Spamhaus answers nothing through public resolvers, so Postfix's and
// SpamAssassin's blocklist lookups silently find nothing. The test entry 127.0.0.2 is always listed.
func resolverCheck() doctorCheck {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, "2.0.0.127.zen.spamhaus.org")
	for _, a := range addrs {
		if a == "127.0.0.2" || a == "127.0.0.4" || a == "127.0.0.10" {
			return doctorCheck{ID: "resolver", Status: "ok", Title: "DNS blocklists answer this server"}
		}
	}
	servers := []string{}
	if raw, e := os.ReadFile("/etc/resolv.conf"); e == nil {
		for _, l := range strings.Split(string(raw), "\n") {
			if f := strings.Fields(l); len(f) == 2 && f[0] == "nameserver" {
				servers = append(servers, f[1])
			}
		}
	}
	detail := "The Spamhaus test entry did not resolve"
	if err != nil {
		detail += " (" + err.Error() + ")"
	} else if len(addrs) > 0 {
		detail += " (got " + strings.Join(addrs, ", ") + ")"
	}
	detail += "; resolvers: " + strings.Join(servers, ", ") + ". Spamhaus refuses public resolvers, so blocklist lookups find nothing."
	return doctorCheck{ID: "resolver", Status: "warn", Title: "DNS blocklists do not answer this server", Detail: detail, Fix: "Use a local caching resolver (for example unbound) in /etc/resolv.conf."}
}

// maillogCheck: rsyslog can stop writing /var/log/maillog (after a reboot, imjournal) while the
// journal still has the lines; mail tracking then shows nothing new.
func maillogCheck() (doctorCheck, bool) {
	info, err := os.Stat("/var/log/maillog")
	if err != nil {
		return doctorCheck{}, false
	}
	out, err := outFor(15*time.Second, "journalctl", "-t", "postfix/qmgr", "-n", "1", "-o", "short-unix", "--no-pager", "-q")
	if err != nil {
		return doctorCheck{}, false
	}
	f := strings.Fields(string(out))
	if len(f) == 0 {
		return doctorCheck{}, false
	}
	sec, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return doctorCheck{}, false
	}
	newest := time.Unix(int64(sec), 0)
	if newest.Sub(info.ModTime()) > time.Hour {
		return doctorCheck{ID: "maillog", Status: "warn", Title: "/var/log/maillog is not being written", Detail: "Last write " + info.ModTime().UTC().Format(time.RFC3339) + "; the journal has Postfix lines from " + newest.UTC().Format(time.RFC3339) + ". Mail tracking reads this file.", Fix: "systemctl restart rsyslog"}, true
	}
	return doctorCheck{ID: "maillog", Status: "ok", Title: "/var/log/maillog is current"}, true
}

// ---- configuration test ----

const (
	gtubeLine = "XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X"
	eicarLine = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`
)

// confResult is the outcome of one configuration checker.
type confResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Output string `json:"output,omitempty"`
}

// mailConfTest runs the configuration checkers of the mail chain. Nothing is changed.
func mailConfTest() []confResult {
	res := []confResult{}
	out, err := runFor(60*time.Second, "postfix", "check")
	res = append(res, confResult{Name: "postfix check", OK: err == nil && !strings.Contains(out, "warning:"), Output: lastLines(out, 20)})
	stderr, err := stderrFor(20*time.Second, "postconf", "-n")
	res = append(res, confResult{Name: "postconf (main.cf)", OK: err == nil && stderr == "", Output: lastLines(stderr, 20)})
	if _, e := exec.LookPath("doveconf"); e == nil {
		stderr, err = stderrFor(20*time.Second, "doveconf", "-n")
		res = append(res, confResult{Name: "doveconf (Dovecot)", OK: err == nil, Output: lastLines(stderr, 20)})
	}
	if _, e := exec.LookPath("spamassassin"); e == nil {
		out, err = runFor(2*time.Minute, "spamassassin", "--lint")
		res = append(res, confResult{Name: "spamassassin --lint", OK: err == nil, Output: lastLines(out, 20)})
	}
	return res
}

// mailSimulate predicts what the filter does with a message for a recipient: SpamAssassin
// score (spamc), antivirus (clamdscan), then the filter's own decision. Nothing is delivered,
// logged or quarantined.
func mailSimulate(payload map[string]any) (map[string]any, error) {
	recipient := strings.ToLower(strings.TrimSpace(str(payload, "recipient")))
	sender := strings.ToLower(strings.TrimSpace(str(payload, "sender")))
	if !validEnvelopeSender(recipient) {
		return nil, errors.New("invalid recipient")
	}
	if sender != "" && !validEnvelopeSender(sender) {
		return nil, errors.New("invalid sender")
	}
	domain := addrDomain(recipient)
	var message string
	switch sample := str(payload, "sample"); sample {
	case "clean", "gtube", "eicar":
		from := sender
		if from == "" {
			from = "test@example.com"
		}
		body := "This is a test message from the mail filtering configuration test.\n"
		if sample == "gtube" {
			body += "\n" + gtubeLine + "\n"
		}
		if sample == "eicar" {
			body = "--B\nContent-Type: text/plain\n\nAntivirus test.\n--B\nContent-Type: application/octet-stream; name=\"eicar.com\"\nContent-Disposition: attachment; filename=\"eicar.com\"\n\n" + eicarLine + "\n--B--\n"
		}
		head := "From: <" + from + ">\nTo: <" + recipient + ">\nSubject: Configuration test (" + sample + ")\nDate: " + time.Now().UTC().Format(time.RFC1123Z) + "\nMessage-ID: <conftest." + newToken()[:16] + "@localhost>\nMIME-Version: 1.0\n"
		if sample == "eicar" {
			head += "Content-Type: multipart/mixed; boundary=B\n"
		} else {
			head += "Content-Type: text/plain\n"
		}
		message = head + "\n" + body
	case "":
		raw, err := base64.StdEncoding.DecodeString(str(payload, "messageB64"))
		if err != nil || len(raw) == 0 {
			return nil, errors.New("give a sample or a message")
		}
		if len(raw) > 700<<10 {
			return nil, errors.New("message over 700 KB")
		} // the agent socket takes 1 MB lines, base64 included
		message = strings.ReplaceAll(string(raw), "\r\n", "\n")
	default:
		return nil, errors.New("unknown sample")
	}
	out := map[string]any{"recipient": recipient, "domain": domain}
	if mailRoutingMode(domain) != "local" || !hostedLocally(domain) {
		out["verdict"], out["action"], out["reason"] = "unscanned", "relayed", "not a domain served by this server: relayed without filtering"
		return out, nil
	}
	h, _ := scanHeaders(message)
	if sender == "" {
		sender = headerAddress(h["from"])
	}
	score, scored := 0.0, false
	switch {
	case !spamFilterOn():
		out["spam"] = "SpamAssassin is off or not running: live mail is not scored"
	default:
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		cmd := exec.CommandContext(ctx, "spamc", "-c", "-s", "5242880")
		cmd.WaitDelay = 5 * time.Second
		cmd.Stdin = strings.NewReader(message)
		res, _ := cmd.Output() // exit 1 means spam: the score is printed either way
		cancel()
		// "0/0" is spamc's answer when spamd could not be reached: no score, not a score of 0.
		if s, th, ok := strings.Cut(strings.TrimSpace(string(res)), "/"); ok && th != "0" && th != "0.0" {
			if v, err := strconv.ParseFloat(s, 64); err == nil {
				score, scored = v, true
			}
		}
		if scored {
			out["spam"] = fmt.Sprintf("score %.1f", score)
		} else if mailScannerEngine() {
			out["spam"] = "MailScanner scores live mail; spamd is not running, so it is not simulated here"
		} else {
			out["spam"] = "spamc gave no score"
		}
	}
	out["score"], out["scored"] = score, scored
	if (hasMilter(clamMilter) || mailScannerEngine()) && unitActive("clamd@scan") {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		cmd := exec.CommandContext(ctx, "clamdscan", "--no-summary", "--stream", "-")
		cmd.WaitDelay = 5 * time.Second
		cmd.Stdin = strings.NewReader(message)
		res, err := cmd.CombinedOutput()
		cancel()
		var exit *exec.ExitError
		switch {
		case err == nil:
			out["antivirus"] = "clean"
		case errors.As(err, &exit) && exit.ExitCode() == 1:
			out["antivirus"] = "infected: " + truncate(strings.TrimSpace(strings.TrimPrefix(lastLines(string(res), 1), "stream:")), 200)
			out["verdict"], out["action"], out["reason"] = "virus", "reject", "the antivirus milter refuses it before the filter"
			return out, nil
		default:
			out["antivirus"] = "error: " + truncate(lastLines(string(res), 1), 200)
		}
	} else {
		out["antivirus"] = "not running"
	}
	cfg := loadScanConfig()
	if !cfg.Enabled || cfg.Broken {
		out["verdict"], out["action"], out["reason"] = "unscanned", "deliver", "mail filtering is off"
		return out, nil
	}
	verdict, action, reason := scanVerdict(cfg, domain, sender, headerAddress(h["from"]), message, score, scored)
	out["verdict"], out["action"], out["reason"] = verdict, action, reason
	return out, nil
}

// outFor: a command's output, at most 1 MB, given up after the timeout.
func outFor(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 2 * time.Second
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	out, _ := io.ReadAll(io.LimitReader(pipe, 1<<20))
	_, _ = io.Copy(io.Discard, pipe)
	return out, cmd.Wait()
}

// stderrFor: what a command writes to stderr (64 KB kept), given up after the timeout.
func stderrFor(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 2 * time.Second
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = io.Discard, &stderr
	err := cmd.Run()
	return truncate(stderr.String(), 64<<10), err
}
