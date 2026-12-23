package main

// Mail filtering: a message log, a quarantine and per-domain spam policies on top of the
// content filter (mailFilter in boxtrapper.go). SpamAssassin scores mail before the queue
// (spamass-milter adds X-Spam-Status); this code reads the score and applies the policy of
// the recipient's domain: deliver, file into Junk, quarantine or delete.
//
// Off by default (config.json "enabled"). Only mail for domains delivered here is acted on;
// relayed and outgoing mail is logged only. A scan error never loses mail: it delivers.
// While it is on, Postfix drops X-Spam-* and X-Otono-Folder headers that arrive with a
// message (header_checks), so only the milter's own score is read.
//
//   /etc/otono/mail/scan/config.json             server settings, default and per-domain policies
//   /var/lib/otono/mailscan/log/YYYY-MM-DD.jsonl  one line per message and recipient
//   /var/lib/otono/mailscan/quarantine/<id>/      meta.json and message.eml
//   /etc/dovecot/sieve/otono-junk.sieve           files X-Otono-Folder: Junk into Junk
//
// The ops below are served on the root agent socket only (handleFilter allows mail.filter alone).
// An account's request carries "domains": the agent then refuses anything outside them, and
// the server-wide actions (settings, digests, teaching the shared Bayes database).

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	mailScanConfDir = "/etc/otono/mail/scan"
	mailScanDir     = "/var/lib/otono/mailscan"
	mailScanQDir    = mailScanDir + "/quarantine"
	mailScanFolderH = "X-Otono-Folder"
	mailScanSieve   = "/etc/dovecot/sieve/otono-junk.sieve"
	mailScanDovecot = "/etc/dovecot/conf.d/90-otono-junk.conf"
	mailScanHChecks = "/etc/postfix/otono-header-checks"
	mailScanLogMax  = 200 << 20 // per day file; past it messages are still filtered, not logged
	mailScanDigestN = 50        // items listed per digest
)

// Vars so tests can point them at a temporary directory.
var (
	mailScanConfPath = mailScanConfDir + "/config.json"
	mailScanLogDir   = mailScanDir + "/log"
)

var (
	mailScanIDRE    = regexp.MustCompile(`^[0-9a-f]{24}$`)
	mailScanEntryRE = regexp.MustCompile(`^(\*@|@|\*\.)?[a-z0-9._%+=@-]{1,254}$`)
	mailScanScoreRE = regexp.MustCompile(`(?i)\bscore=(-?[0-9]+(?:\.[0-9]+)?)`)
	mailScanIPRE    = regexp.MustCompile(`\(\S+ \[(?:IPv6:)?([0-9A-Fa-f:.]+)\]\)`) // "(rdns [ip])": the HELO name before it is the sender's
	mailScanActions = map[string]bool{"deliver": true, "junk": true, "quarantine": true, "delete": true}
	mailScanMu      sync.Mutex // config cache, log appends, hosted-domain cache
	mailScanCfgMu   sync.Mutex // held across read-modify-write of config.json
	mailScanQMu     sync.Mutex // quarantine actions (release, delete, learn): one at a time
	mailScanLogQMu  sync.Mutex // log queries: one at a time (they read whole day files)
	mailScanLearnMu sync.Mutex
	mailScanCache   struct {
		mod time.Time
		cfg scanConfig
	}
	mailScanHosted struct {
		mod time.Time
		set map[string]bool
	}
	mailScanSpam struct {
		sync.Mutex
		at time.Time
		on bool
	}
)

// scanPolicy is a policy as stored: the server default or one domain's. A nil pointer or
// "" inherits.
type scanPolicy struct {
	SpamScan     *bool      `json:"spamScan,omitempty"`
	Low          *float64   `json:"low,omitempty"`
	High         *float64   `json:"high,omitempty"`
	LowAction    string     `json:"lowAction,omitempty"` // "" inherits
	HighAction   string     `json:"highAction,omitempty"`
	Digest       *bool      `json:"digest,omitempty"`
	Allow        []string   `json:"allow,omitempty"`
	Block        []string   `json:"block,omitempty"`
	Rules        []scanRule `json:"rules,omitempty"`
	BlockExt     []string   `json:"blockExt,omitempty"`     // attachment file extensions
	AttachAction string     `json:"attachAction,omitempty"` // "" inherits, "off", or an action
	// Sender authentication (mailscan_auth.go): "" inherits, "off", or an action.
	SPFAction   string `json:"spfAction,omitempty"`
	SPFSoftfail *bool  `json:"spfSoftfail,omitempty"` // softfail (~all) counts as a failure too
	DMARCAction string `json:"dmarcAction,omitempty"`
	DMARCPolicy *bool  `json:"dmarcPolicy,omitempty"` // act only when the sender's domain asks (p=quarantine or reject)
	RDNSAction  string `json:"rdnsAction,omitempty"`
	RDNSAligned *bool  `json:"rdnsAligned,omitempty"` // the reverse name must also be in the sender's domain
}

// scanConfig is config.json.
type scanConfig struct {
	Enabled        bool                  `json:"enabled"`
	Default        scanPolicy            `json:"default"`
	Domains        map[string]scanPolicy `json:"domains,omitempty"`
	QuarantineDays int                   `json:"quarantineDays"`
	LogDays        int                   `json:"logDays"`
	QuarantineMB   int                   `json:"quarantineMb"`
	DigestHour     int                   `json:"digestHour"`
	// The Bayes database is shared by every domain: the admin may keep account users from teaching it.
	NoUserLearn bool `json:"noUserLearn"`
	// Protection (mailscan_protect.go); 0 is off.
	AlertQueue         int      `json:"alertQueue"`         // queued messages
	AlertOutbound      int      `json:"alertOutbound"`      // relayed messages per sender per hour
	CleanBounceHours   int      `json:"cleanBounceHours"`   // delete queued bounces older than
	CleanDeferredHours int      `json:"cleanDeferredHours"` // delete deferred mail older than
	BanHits            int      `json:"banHits"`            // spam messages from one client in an hour
	BanHours           int      `json:"banHours"`
	BanExempt          []string `json:"banExempt,omitempty"`
	// Archive (mailscan_archive.go): a copy of every message for a domain of this server.
	Archive     bool `json:"archive"`
	ArchiveDays int  `json:"archiveDays"`
	ArchiveMB   int  `json:"archiveMb"`
	// Lookups (mail_monitor.go): addresses and IPs in public sources; off by default.
	LookupEnabled bool   `json:"lookupEnabled"`
	GeoIPURL      string `json:"geoIpUrl"` // https://host/path/{ip}: a location service, optional
	Broken        bool   `json:"-"`        // config.json exists but cannot be read
}

// scanEffective is a policy with nothing left to inherit.
type scanEffective struct {
	SpamScan     bool       `json:"spamScan"`
	Low          float64    `json:"low"`
	High         float64    `json:"high"`
	LowAction    string     `json:"lowAction"`
	HighAction   string     `json:"highAction"`
	Digest       bool       `json:"digest"`
	Allow        []string   `json:"allow"`
	Block        []string   `json:"block"`
	Rules        []scanRule `json:"rules"`
	BlockExt     []string   `json:"blockExt"`
	AttachAction string     `json:"attachAction"`
	SPFAction    string     `json:"spfAction"`
	SPFSoftfail  bool       `json:"spfSoftfail"`
	DMARCAction  string     `json:"dmarcAction"`
	DMARCPolicy  bool       `json:"dmarcPolicy"`
	RDNSAction   string     `json:"rdnsAction"`
	RDNSAligned  bool       `json:"rdnsAligned"`
}

// scanMeta is one line of the log, and the meta.json of a quarantined or archived message.
type scanMeta struct {
	ID        string  `json:"id,omitempty"`
	Time      string  `json:"time"`
	Sender    string  `json:"sender"`
	From      string  `json:"from"`
	Recipient string  `json:"recipient"`
	Domain    string  `json:"domain"`
	Subject   string  `json:"subject"`
	Size      int     `json:"size"`
	Score     float64 `json:"score"`
	Scored    bool    `json:"scored"`
	Verdict   string  `json:"verdict"` // clean, low, high, allowed, blocked, virus (MailScanner), unscanned
	Action    string  `json:"action"`  // delivered, junk, quarantined, deleted, relayed, released
	Reason    string  `json:"reason,omitempty"`
	ClientIP  string  `json:"clientIp,omitempty"`
	MessageID string  `json:"messageId,omitempty"`
	Archive   string  `json:"archive,omitempty"` // id of the archived copy
	Auth      bool    `json:"-"`                 // the client logged in (submission): never banned
}

// scanDefaults fills in values that are missing or out of range.
func scanDefaults(c scanConfig) scanConfig {
	if c.QuarantineDays <= 0 {
		c.QuarantineDays = 14
	}
	if c.LogDays <= 0 {
		c.LogDays = 30
	}
	if c.QuarantineMB <= 0 {
		c.QuarantineMB = 2048
	}
	if c.DigestHour < 0 || c.DigestHour > 23 {
		c.DigestHour = 7
	}
	if c.Domains == nil {
		c.Domains = map[string]scanPolicy{}
	}
	if c.BanHits > 0 && c.BanHours <= 0 {
		c.BanHours = 24
	}
	if c.ArchiveDays <= 0 {
		c.ArchiveDays = 30
	}
	if c.ArchiveMB <= 0 {
		c.ArchiveMB = 4096
	}
	return c
}

// loadScanConfig returns config.json, cached until the file's modification time changes.
// A file that exists but cannot be read gives Broken: filtering and clean-up pause.
func loadScanConfig() scanConfig {
	mailScanMu.Lock()
	defer mailScanMu.Unlock()
	info, err := os.Stat(mailScanConfPath)
	if err != nil {
		return scanDefaults(scanConfig{DigestHour: 7})
	}
	if info.ModTime().Equal(mailScanCache.mod) {
		return mailScanCache.cfg
	}
	var cfg scanConfig
	raw, err := os.ReadFile(mailScanConfPath)
	if err != nil || json.Unmarshal(raw, &cfg) != nil {
		// Never guess: a damaged file must not shorten retention or drop domain policies.
		log.Printf("mail filtering: %s cannot be read; filtering and clean-up are paused", mailScanConfPath)
		cfg = scanConfig{DigestHour: 7, Broken: true}
	}
	cfg = scanDefaults(cfg)
	mailScanCache.mod, mailScanCache.cfg = info.ModTime(), cfg
	return cfg
}

var errScanConfigBroken = errors.New("the mail filtering settings file (" + mailScanConfPath + ") is damaged; fix or remove it first")

// saveScanConfig writes config.json. The caller holds mailScanCfgMu.
func saveScanConfig(cfg scanConfig) error {
	mailScanMu.Lock()
	defer mailScanMu.Unlock()
	if err := os.MkdirAll(mailScanConfDir, 0700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(cfg, "", "  ")
	mailScanCache.mod = time.Time{} // re-read on the next load, even within the same mtime tick
	return writeFileAtomic(mailScanConfPath, raw, 0600)
}

// effectivePolicy: the domain's settings over the server default over fixed defaults.
// Allow and block lists add up (server-wide entries apply to every domain).
func effectivePolicy(cfg scanConfig, domain string) scanEffective {
	e := scanEffective{SpamScan: true, Low: 5, High: 10, LowAction: "deliver", HighAction: "deliver", Allow: []string{}, Block: []string{},
		Rules: []scanRule{}, BlockExt: []string{}, AttachAction: "off", SPFAction: "off", DMARCAction: "off", DMARCPolicy: true, RDNSAction: "off"}
	for i, p := range []scanPolicy{cfg.Default, cfg.Domains[domain]} {
		origin := "domain"
		if i == 0 {
			origin = "server"
		}
		if p.SpamScan != nil {
			e.SpamScan = *p.SpamScan
		}
		if p.Low != nil {
			e.Low = *p.Low
		}
		if p.High != nil {
			e.High = *p.High
		}
		if p.LowAction != "" {
			e.LowAction = p.LowAction
		}
		if p.HighAction != "" {
			e.HighAction = p.HighAction
		}
		if p.Digest != nil {
			e.Digest = *p.Digest
		}
		e.Allow = append(e.Allow, p.Allow...)
		e.Block = append(e.Block, p.Block...)
		for _, r := range p.Rules {
			r.Origin = origin
			e.Rules = append(e.Rules, r)
		}
		e.BlockExt = append(e.BlockExt, p.BlockExt...)
		if p.AttachAction != "" {
			e.AttachAction = p.AttachAction
		}
		for _, f := range []struct {
			set string
			to  *string
		}{{p.SPFAction, &e.SPFAction}, {p.DMARCAction, &e.DMARCAction}, {p.RDNSAction, &e.RDNSAction}} {
			if f.set != "" {
				*f.to = f.set
			}
		}
		for _, f := range []struct {
			set *bool
			to  *bool
		}{{p.SPFSoftfail, &e.SPFSoftfail}, {p.DMARCPolicy, &e.DMARCPolicy}, {p.RDNSAligned, &e.RDNSAligned}} {
			if f.set != nil {
				*f.to = *f.set
			}
		}
	}
	return e
}

// validScanPolicy checks a policy as stored (nil pointers and "" inherit).
func validScanPolicy(p scanPolicy) error {
	for _, v := range []*float64{p.Low, p.High} {
		if v != nil && (*v < -100 || *v > 1000) {
			return errors.New("scores must be between -100 and 1000")
		}
	}
	for _, a := range []string{p.LowAction, p.HighAction} {
		if a != "" && !mailScanActions[a] {
			return errors.New("action must be deliver, junk, quarantine or delete")
		}
	}
	if len(p.Allow)+len(p.Block) > 1000 {
		return errors.New("at most 1000 list entries")
	}
	for _, list := range [][]string{p.Allow, p.Block} {
		for _, entry := range list {
			if !mailScanEntryRE.MatchString(entry) {
				return fmt.Errorf("invalid list entry %q (an address, @domain, *@domain or *.domain)", entry)
			}
		}
	}
	if p.AttachAction != "" && p.AttachAction != "off" && !mailScanActions[p.AttachAction] {
		return errors.New("attachment action: off, deliver, junk, quarantine or delete")
	}
	for _, a := range []string{p.SPFAction, p.DMARCAction, p.RDNSAction} {
		if a != "" && a != "off" && !mailScanActions[a] {
			return errors.New("SPF, DMARC and reverse DNS actions: off, junk, quarantine or delete")
		}
	}
	if err := validRules(p.Rules); err != nil {
		return err
	}
	if err := validExtensions(p.BlockExt); err != nil {
		return err
	}
	return nil
}

// validEffective: the low score must not be above the high one once inherited values count.
func validEffective(e scanEffective) error {
	if e.Low > e.High {
		return fmt.Errorf("the low score (%.1f) must not be above the high score (%.1f)", e.Low, e.High)
	}
	return nil
}

// listMatch: entry is an address, @domain or *@domain (that domain), or *.domain (subdomains too).
func listMatch(list []string, addrs ...string) string {
	for _, entry := range list {
		for _, addr := range addrs {
			at := strings.LastIndex(addr, "@")
			if addr == "" || at < 0 {
				continue
			}
			dom := addr[at+1:]
			switch {
			case strings.HasPrefix(entry, "*@"), strings.HasPrefix(entry, "@"):
				if dom == strings.TrimPrefix(strings.TrimPrefix(entry, "*"), "@") {
					return entry
				}
			case strings.HasPrefix(entry, "*."):
				base := strings.TrimPrefix(entry, "*.")
				if dom == base || strings.HasSuffix(dom, "."+base) {
					return entry
				}
			default:
				if addr == entry {
					return entry
				}
			}
		}
	}
	return ""
}

// scanDecide is the policy decision, kept free of I/O (mailscan_test.go). The allow list
// matches the envelope sender only: the From header is free text a spammer writes. The
// block list matches either.
func scanDecide(p scanEffective, sender, from string, score float64, scored bool) (verdict, action, reason string) {
	if m := listMatch(p.Allow, sender); m != "" {
		return "allowed", "deliver", "allow list: " + m
	}
	if m := listMatch(p.Block, sender, from); m != "" {
		return "blocked", p.HighAction, "block list: " + m
	}
	if !p.SpamScan || !scored {
		return "unscanned", "deliver", ""
	}
	switch {
	case score >= p.High:
		return "high", p.HighAction, fmt.Sprintf("score %.1f ≥ %.1f", score, p.High)
	case score >= p.Low:
		return "low", p.LowAction, fmt.Sprintf("score %.1f ≥ %.1f", score, p.Low)
	}
	return "clean", "deliver", ""
}

// headerEnd is the length of the header block (the whole message when there is no body).
func headerEnd(message string) int {
	if i := strings.Index(message, "\n\n"); i >= 0 {
		return i
	}
	if i := strings.Index(message, "\n\r\n"); i >= 0 {
		return i
	}
	return len(message)
}

// scanHeaders reads the header block, unfolded. The first value of a name wins, except
// Received, kept in order (top first).
func scanHeaders(message string) (map[string]string, []string) {
	end := headerEnd(message)
	if end > 256<<10 {
		end = 256 << 10
	}
	headers := map[string]string{}
	received := []string{}
	var name, value string
	flush := func() {
		if name == "" {
			return
		}
		key := strings.ToLower(strings.TrimSpace(name))
		if key == "received" {
			received = append(received, value)
		} else if _, seen := headers[key]; !seen {
			headers[key] = value
		}
	}
	for _, line := range strings.Split(strings.ReplaceAll(message[:end], "\r", ""), "\n") {
		if line != "" && (line[0] == ' ' || line[0] == '\t') {
			value += " " + strings.TrimSpace(line)
			continue
		}
		flush()
		name, value = "", ""
		if i := strings.Index(line, ":"); i > 0 {
			name, value = line[:i], strings.TrimSpace(line[i+1:])
		}
	}
	flush()
	return headers, received
}

var mimeWords = mime.WordDecoder{}

// decodeHeader is decodeWords cut to 300 bytes, for lists and logs.
func decodeHeader(v string) string {
	if v = decodeWords(v); len(v) > 300 {
		v = strings.TrimSpace(strings.ToValidUTF8(v[:300], ""))
	}
	return v
}

// decodeWords decodes RFC 2047 words and drops control characters.
func decodeWords(v string) string {
	if out, err := mimeWords.DecodeHeader(v); err == nil {
		v = out
	}
	v = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, v)
	return strings.TrimSpace(strings.ToValidUTF8(v, "?"))
}

// headerAddress: the address of a From-style header in lower case, or "" when it does not parse.
func headerAddress(v string) string {
	if a, err := mail.ParseAddress(decodeHeader(v)); err == nil && len(a.Address) <= 320 {
		return strings.ToLower(a.Address)
	}
	return ""
}

// scanFacts builds the log record of a message (no verdict yet).
// trusted is the client line Postfix itself passed to the pipe (trustedReceived), or "".
func scanFacts(sender, recipient, domain, message, trusted string, spamOn bool) scanMeta {
	h, received := scanHeaders(message)
	if trusted != "" {
		received = append([]string{trusted}, received...)
	}
	m := scanMeta{Time: time.Now().UTC().Format(time.RFC3339), Sender: sender, From: headerAddress(h["from"]), Recipient: recipient, Domain: domain,
		Subject: decodeHeader(h["subject"]), Size: len(message), MessageID: decodeHeader(h["message-id"])}
	if spamOn {
		if s := mailScanScoreRE.FindStringSubmatch(h["x-spam-status"]); s != nil {
			m.Score, _ = strconv.ParseFloat(s[1], 64)
			m.Scored = true
		}
	}
	// The topmost Received line is this server's: the client that handed the message over.
	if len(received) > 0 {
		if ip := mailScanIPRE.FindStringSubmatch(received[0]); ip != nil {
			m.ClientIP = ip[1]
		}
		head := received[0]
		if i := strings.Index(head, " id "); i > 0 {
			head = head[:i]
		} // "with ESMTPSA" comes before the queue id; recipients after it
		m.Auth = authRE.MatchString(head)
	}
	return m
}

// spamFilterOn: SpamAssassin scores only while its milter is in Postfix; without it an
// X-Spam-Status header came from the sender and is ignored. Checked once a minute, outside
// any lock that delivery waits on.
func spamFilterOn() bool {
	if msScored() {
		return true
	} // MailScanner scores before this filter; its report is X-Spam-Status (mailscanner.go)
	mailScanSpam.Lock()
	if mailScanSpam.at.IsZero() { // first use: wait for the answer rather than guess "off"
		mailScanSpam.on, mailScanSpam.at = hasMilter(spamMilter), time.Now()
		on := mailScanSpam.on
		mailScanSpam.Unlock()
		return on
	}
	on, stale := mailScanSpam.on, time.Since(mailScanSpam.at) > time.Minute
	if stale {
		mailScanSpam.at = time.Now()
	} // one caller refreshes; the rest use the last value
	mailScanSpam.Unlock()
	if stale {
		on = hasMilter(spamMilter)
		mailScanSpam.Lock()
		mailScanSpam.on = on
		mailScanSpam.Unlock()
	}
	return on
}

// hostedLocally: the domain has mailboxes delivered here (it is in the Postfix domain map).
func hostedLocally(domain string) bool {
	const path = "/etc/postfix/otono-domains"
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	mailScanMu.Lock()
	defer mailScanMu.Unlock()
	if !info.ModTime().Equal(mailScanHosted.mod) {
		set := map[string]bool{}
		if raw, err := os.ReadFile(path); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				if f := strings.Fields(line); len(f) > 0 {
					set[strings.ToLower(f[0])] = true
				}
			}
		}
		mailScanHosted.mod, mailScanHosted.set = info.ModTime(), set
	}
	return mailScanHosted.set[domain]
}

// stripHeader removes every name: header (and its continuation lines) from the header block.
func stripHeader(message, name string) string {
	end := headerEnd(message)
	lines := strings.Split(message[:end], "\n")
	out := make([]string, 0, len(lines))
	skipping := false
	for _, line := range lines {
		if skipping && line != "" && (line[0] == ' ' || line[0] == '\t') {
			continue
		}
		i := strings.IndexByte(line, ':')
		skipping = i > 0 && strings.EqualFold(strings.TrimRight(line[:i], " \t"), name)
		if !skipping {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n") + message[end:]
}

// mailScanFilter runs for each recipient before BoxTrapper and delivery. done: the message
// was quarantined or deleted (nothing more to do). Otherwise out is what to deliver.
// list: the recipient is a mailing list, which has no Junk folder: Junk becomes quarantine.
func mailScanFilter(sender, recipient, domain, message, trusted string, list bool) (out string, result map[string]any, done bool) {
	// A sender must not choose the folder, nor skip BoxTrapper's challenge with the mark. Postfix
	// drops this header too, but only while its table is installed.
	message = stripHeader(message, mailScanFolderH)
	out = message
	cfg := loadScanConfig()
	if !cfg.Enabled || cfg.Broken {
		return out, nil, false
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("mail filtering: %v (message delivered)", r)
			out, result, done = message, nil, false
		}
	}()
	meta := scanFacts(sender, recipient, domain, message, trusted, spamFilterOn())
	if mailRoutingMode(domain) != "local" || !hostedLocally(domain) {
		meta.Verdict, meta.Action = "unscanned", "relayed"
		meta.Domain = "" // not a domain of this server: only the admin sees the line
		// Outgoing mail of this server only (logged-in clients, local programs), per sender and sender domain.
		if cfg.AlertOutbound > 0 && (meta.Auth || localOrigin(meta.ClientIP)) {
			outboundCount(sender)
			if at := strings.LastIndex(sender, "@"); at >= 0 {
				outboundCount("*" + sender[at:])
			}
		}
		if meta.Scored {
			meta.Verdict, _, _ = scanDecide(effectivePolicy(scanConfig{}, ""), "", "", meta.Score, true)
		}
		scanLog(meta)
		return message, nil, false
	}
	verdict, action, reason := scanVerdict(cfg, domain, sender, meta.From, message, meta.Score, meta.Scored)
	if msScored() && msInfected(message) {
		verdict, action, reason = "virus", "quarantine", "virus found by MailScanner (attachment removed)"
	}
	// Sender authentication: only for mail from outside (not a logged-in client, not this
	// server's own programs), and not for a sender on the domain's allow list.
	if eff := effectivePolicy(cfg, domain); verdict != "allowed" && !meta.Auth && !localOrigin(meta.ClientIP) && authChecksOn(eff) {
		if _, received := scanHeaders(message); trusted != "" || len(received) > 0 {
			if trusted != "" {
				received = append([]string{trusted}, received...)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			for _, f := range senderAuth(ctx, eff, received[0], sender, message) {
				if actionRank[f.action] > actionRank[action] {
					verdict, action = "unauthenticated", f.action
				}
				if actionRank[f.action] > 0 {
					reason = strings.TrimPrefix(reason+"; "+f.reason, "; ")
				}
			}
			cancel()
		}
	}
	server := effectivePolicy(scanConfig{Default: cfg.Default}, "")
	meta.Verdict, meta.Reason = verdict, reason
	archiveStore(cfg, &meta, message, action) // before the action: deleted mail is archived too
	// Bans follow the server policy alone: an account's scores or lists must not firewall anyone.
	if sv, _, _ := scanDecide(server, sender, meta.From, meta.Score, meta.Scored); (sv == "high" || sv == "blocked") && banHit(cfg, meta.ClientIP, meta.Auth, meta.MessageID) {
		meta.Reason += "; client banned"
	}
	if list && action == "junk" {
		action = "quarantine"
	}
	switch action {
	case "delete":
		meta.Action = "deleted"
		scanLog(meta)
		return out, map[string]any{"action": "deleted"}, true
	case "quarantine":
		if err := quarantineStore(cfg, &meta, message); err == nil {
			scanLog(meta)
			return out, map[string]any{"action": "quarantined", "id": meta.ID}, true
		} else {
			// Quarantine full or unwritable: the mail goes to Junk instead of being lost.
			meta.Reason += "; not quarantined: " + err.Error()
			action = "junk"
			if list {
				action = "deliver"
			}
		}
	}
	if action == "junk" {
		meta.Action = "junk"
		out = mailScanFolderH + ": Junk\n" + out
	} else {
		meta.Action = "delivered"
	}
	scanLog(meta)
	return out, nil, false
}

// scanVerdict: the domain's lists and score first, then match rules and attachments. Also used
// by the configuration test, so a simulated message gets the filter's own answer.
func scanVerdict(cfg scanConfig, domain, sender, from, message string, score float64, scored bool) (verdict, action, reason string) {
	eff := effectivePolicy(cfg, domain)
	verdict, action, reason = scanDecide(eff, sender, from, score, scored)
	content := eff
	if verdict == "allowed" {
		content = effectivePolicy(scanConfig{Default: cfg.Default}, "")
	} // a domain's allow list does not skip the server's rules
	if v, a, r := scanContent(content, sender, message); v != "" {
		verdict, action, reason = v, a, r
	}
	return verdict, action, reason
}

// scanLog appends one line to today's log file. Errors are dropped: logging never holds up mail.
func scanLog(meta scanMeta) {
	mailScanMu.Lock()
	defer mailScanMu.Unlock()
	if err := os.MkdirAll(mailScanLogDir, 0700); err != nil {
		return
	}
	path := filepath.Join(mailScanLogDir, time.Now().UTC().Format("2006-01-02")+".jsonl")
	if info, err := os.Stat(path); err == nil && info.Size() > mailScanLogMax {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	raw, _ := json.Marshal(meta)
	_, _ = f.Write(append(raw, '\n'))
}

// quarantineUsage: bytes held in total and per domain, re-counted every 5 minutes.
var quarantineUsage struct {
	sync.Mutex
	at       time.Time
	total    int64
	byDomain map[string]int64
}

// quarantineRecount counts the quarantine from disk. The caller holds quarantineUsage's lock.
func quarantineRecount() {
	total, byDomain := int64(0), map[string]int64{}
	for _, m := range quarantineAll() {
		var size int64
		if info, err := os.Stat(filepath.Join(mailScanQDir, m.ID, "message.eml")); err == nil {
			size = info.Size() + 4096
		} // + meta and the directory
		total += size
		byDomain[m.Domain] += size
	}
	quarantineUsage.total, quarantineUsage.byDomain, quarantineUsage.at = total, byDomain, time.Now()
}

// quarantineStore keeps the message under a new id (set in meta). It refuses past the server
// cap, and past a quarter of it for one domain, so one domain's spam cannot fill it for all.
func quarantineStore(cfg scanConfig, meta *scanMeta, message string) error {
	size := int64(len(message)) + 4096
	quarantineUsage.Lock()
	if time.Since(quarantineUsage.at) > 5*time.Minute {
		quarantineRecount()
	}
	limit := int64(cfg.QuarantineMB) << 20
	if quarantineUsage.total+size > limit || quarantineUsage.byDomain[meta.Domain]+size > limit/4 {
		quarantineUsage.Unlock()
		return errors.New("quarantine full")
	}
	quarantineUsage.total += size
	quarantineUsage.byDomain[meta.Domain] += size
	quarantineUsage.Unlock()
	secret, err := randomSecret()
	if err != nil {
		return err
	}
	id := secret[:24]
	dir := filepath.Join(mailScanQDir, id)
	if err := os.MkdirAll(mailScanQDir, 0700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	meta.ID, meta.Action = id, "quarantined"
	raw, _ := json.Marshal(meta)
	// Synced before Postfix is told the message was taken: a crash must not lose it.
	if err := writeSynced(filepath.Join(dir, "message.eml"), []byte(message)); err != nil {
		_ = os.RemoveAll(dir)
		meta.ID = ""
		return err
	}
	if err := writeSynced(filepath.Join(dir, "meta.json"), raw); err != nil {
		_ = os.RemoveAll(dir)
		meta.ID = ""
		return err
	}
	return nil
}

// quarantineChanged: something was removed; recount before the next message is held.
func quarantineChanged() {
	quarantineUsage.Lock()
	quarantineUsage.at = time.Time{}
	quarantineUsage.Unlock()
}

// writeSynced writes a new file (it must not exist) and syncs it to disk.
func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// quarantineLoad reads a held message. The id is checked first: it is a folder name.
func quarantineLoad(id string) (scanMeta, string, error) {
	var meta scanMeta
	if !mailScanIDRE.MatchString(id) {
		return meta, "", errors.New("message not found")
	}
	raw, err := readNoFollow(filepath.Join(mailScanQDir, id, "meta.json"))
	if err != nil || raw == nil || json.Unmarshal(raw, &meta) != nil {
		return meta, "", errors.New("message not found")
	}
	body, err := readNoFollow(filepath.Join(mailScanQDir, id, "message.eml"))
	if err != nil || body == nil {
		return meta, "", errors.New("message not found")
	}
	meta.ID = id
	return meta, string(body), nil
}

// ---- ops (root socket) ----

// scopeDomains: nil for the admin (everything); else the account's domains.
func scopeDomains(payload map[string]any) (map[string]bool, error) {
	raw, present := payload["domains"]
	if !present {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, errors.New("invalid domains")
	}
	set := map[string]bool{}
	for _, v := range list {
		if d, ok := v.(string); ok && domainRE.MatchString(strings.ToLower(d)) {
			set[strings.ToLower(d)] = true
		}
	}
	return set, nil
}

// validScanConfig checks the filter settings (config.set and a snapshot restore); zero archive
// values take the defaults.
func validScanConfig(next *scanConfig) error {
	if err := validScanPolicy(next.Default); err != nil {
		return err
	}
	if err := validEffective(effectivePolicy(scanConfig{Default: next.Default}, "")); err != nil {
		return err
	}
	if next.QuarantineDays < 1 || next.QuarantineDays > 365 || next.LogDays < 1 || next.LogDays > 365 {
		return errors.New("keep messages and the log 1 to 365 days")
	}
	if next.QuarantineMB < 100 || next.QuarantineMB > 1<<20 {
		return errors.New("quarantine size: 100 MB to 1 TB")
	}
	if next.DigestHour < 0 || next.DigestHour > 23 {
		return errors.New("digest hour: 0 to 23")
	}
	if next.AlertQueue < 0 || next.AlertQueue > 1000000 || next.AlertOutbound < 0 || next.AlertOutbound > 1000000 {
		return errors.New("alerts: 0 (off) to 1000000")
	}
	if next.CleanBounceHours < 0 || next.CleanBounceHours > 8760 || next.CleanDeferredHours < 0 || next.CleanDeferredHours > 8760 {
		return errors.New("queue clean-up: 0 (off) to 8760 hours")
	}
	if next.BanHits < 0 || next.BanHits > 1000 || next.BanHours < 0 || next.BanHours > 720 {
		return errors.New("auto-ban: 0 (off) to 1000 messages, for up to 720 hours")
	}
	if err := validBanExempt(next.BanExempt); err != nil {
		return err
	}
	if next.ArchiveDays == 0 {
		next.ArchiveDays = 30
	}
	if next.ArchiveMB == 0 {
		next.ArchiveMB = 4096
	}
	if next.ArchiveDays < 1 || next.ArchiveDays > 3650 {
		return errors.New("keep archived mail 1 to 3650 days")
	}
	if next.ArchiveMB < 100 || next.ArchiveMB > 1<<24 {
		return errors.New("archive size: 100 MB to 16 TB")
	}
	if next.CleanDeferredHours > 0 && next.CleanDeferredHours < 24 {
		return errors.New("deferred mail: keep at least 24 hours (greylisted mail is retried for hours)")
	}
	next.GeoIPURL = strings.TrimSpace(next.GeoIPURL)
	if next.GeoIPURL != "" && (len(next.GeoIPURL) > 300 || !geoTemplateRE.MatchString(next.GeoIPURL)) {
		return errors.New("location service: an https URL with {ip} in it, for example https://example.net/json/{ip}")
	}
	return nil
}

// applyScanConfig saves the settings with the Postfix and Dovecot parts in a safe order. The
// caller holds mailScanCfgMu.
func applyScanConfig(next scanConfig) error {
	if next.Enabled {
		// Postfix first: incoming X-Spam-* headers must be gone before any score is trusted.
		if err := headerChecksSetup(true); err != nil {
			return fmt.Errorf("postfix header checks: %w", err)
		}
		if err := junkFolderSetup(true); err != nil {
			return fmt.Errorf("junk folder: %w", err)
		}
		// Training from the Junk folder is optional: mail filtering works without it.
		if err := learnSetup(true); err != nil {
			log.Printf("mail filtering: junk training: %v", err)
		}
		return saveScanConfig(next)
	}
	// Off: stop filtering first, then take the Postfix and Dovecot parts away.
	if err := saveScanConfig(next); err != nil {
		return err
	}
	if err := junkFolderSetup(false); err != nil {
		log.Printf("mail filtering: junk folder: %v", err)
	}
	if err := learnSetup(false); err != nil {
		log.Printf("mail filtering: junk training: %v", err)
	}
	if err := headerChecksSetup(false); err != nil {
		log.Printf("mail filtering: header checks: %v", err)
	}
	return nil
}

// inScope: the caller may see domain (the admin sees every domain).
func inScope(scope map[string]bool, domain string) bool { return scope == nil || scope[domain] }

// mail.scan {action, domains?, ...}
func mailScan(payload map[string]any) (map[string]any, error) {
	scope, err := scopeDomains(payload)
	if err != nil {
		return nil, err
	}
	action := str(payload, "action")
	if action == "state" {
		return map[string]any{"on": mailFilterOn()}, nil
	}
	if scope != nil && !mailFilterOn() {
		return nil, errors.New("mail filtering is off on this server")
	}
	switch action {
	case "config.get", "config.set", "digest.run", "domain.forget", "alerts", "bans", "unban", "doctor", "doctor.fix", "conftest", "simulate", "sa.get", "sa.set", "sa.restore",
		"analyse", "diag.create", "diag.get", "diag.list", "testsend", "testsend.status",
		"snap.list", "snap.take", "snap.export", "snap.compare", "snap.restore", "snap.delete",
		"mon.list", "mon.save", "mon.delete", "mon.run", "mon.history", "mon.accept", "lookup.email", "lookup.ip":
		if scope != nil {
			return nil, errors.New("not allowed for an account")
		}
	}
	switch action {
	case "config.get":
		cfg := loadScanConfig()
		quarantineUsage.Lock()
		quarantineRecount()
		used := quarantineUsage.total
		quarantineUsage.Unlock()
		_, sieveErr := os.Stat(mailScanDovecot)
		return map[string]any{"config": cfg, "on": mailFilterOn(), "broken": cfg.Broken, "spamFilter": spamFilterOn(), "junkFolder": sieveErr == nil, "junkLearn": fileExists(learnDovecot), "quarantineBytes": used}, nil
	case "config.set":
		raw, _ := json.Marshal(payload["config"])
		var next scanConfig
		if err := json.Unmarshal(raw, &next); err != nil {
			return nil, errors.New("invalid settings")
		}
		if err := validScanConfig(&next); err != nil {
			return nil, err
		}
		mailScanCfgMu.Lock()
		defer mailScanCfgMu.Unlock()
		cur := loadScanConfig()
		if cur.Broken {
			return nil, errScanConfigBroken
		}
		for d := range cur.Domains {
			if err := validEffective(effectivePolicy(scanConfig{Default: next.Default, Domains: cur.Domains}, d)); err != nil {
				return nil, fmt.Errorf("%s: %w", d, err)
			}
		}
		next.Domains = cur.Domains // domain policies change through domain.set only
		next.Enabled = cur.Enabled // on and off with MailScanner only (msFilter)
		if c, _ := payload["config"].(map[string]any); c != nil {
			if _, given := c["noUserLearn"]; !given {
				next.NoUserLearn = cur.NoUserLearn
			}
		}
		snapshotBefore("filter")
		if err := applyScanConfig(next); err != nil {
			return nil, err
		}
		return map[string]any{"config": scanDefaults(next)}, nil
	case "snap.list":
		return mailSnapList(), nil
	case "snap.take":
		id, err := mailSnapshot("manual")
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": id}, nil
	case "snap.export":
		if str(payload, "id") == "" {
			return nil, errors.New("snapshot not found")
		}
		files, _, err := mailSnapRead(map[string]any{"id": str(payload, "id")})
		if err != nil {
			return nil, err
		}
		raw, _ := readNoFollow(filepath.Join(mailSnapDir, str(payload, "id")+".tar.gz"))
		return map[string]any{"id": str(payload, "id"), "dataB64": base64.StdEncoding.EncodeToString(raw), "files": len(files)}, nil
	case "snap.compare":
		return mailSnapCompare(payload)
	case "snap.restore":
		return mailSnapRestore(payload)
	case "snap.delete":
		id := str(payload, "id")
		if !mailSnapIDRE.MatchString(id) {
			return nil, errors.New("snapshot not found")
		}
		if err := os.Remove(filepath.Join(mailSnapDir, id+".tar.gz")); err != nil {
			return nil, errors.New("snapshot not found")
		}
		return map[string]any{"deleted": id}, nil
	case "domain.get":
		cfg := loadScanConfig()
		items := []map[string]any{}
		if list, ok := payload["names"].([]any); ok {
			for _, v := range list {
				d, _ := v.(string)
				if d = strings.ToLower(d); !domainRE.MatchString(d) || !inScope(scope, d) {
					continue
				}
				e := effectivePolicy(cfg, d)
				if scope != nil { // not the server-wide lists and rules
					e.Allow, e.Block, e.Rules = cfg.Domains[d].Allow, cfg.Domains[d].Block, append([]scanRule{}, cfg.Domains[d].Rules...)
				}
				items = append(items, map[string]any{"domain": d, "policy": cfg.Domains[d], "effective": e})
			}
		}
		def := effectivePolicy(scanConfig{Default: cfg.Default}, "")
		if scope != nil {
			def.Allow, def.Block, def.Rules = []string{}, []string{}, []scanRule{}
		}
		return map[string]any{"items": items, "default": def, "enabled": cfg.Enabled}, nil
	case "domain.set":
		domain := strings.ToLower(str(payload, "domain"))
		if !domainRE.MatchString(domain) || !inScope(scope, domain) {
			return nil, errors.New("unknown domain")
		}
		raw, _ := json.Marshal(payload["policy"])
		var p scanPolicy
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, errors.New("invalid policy")
		}
		if err := validScanPolicy(p); err != nil {
			return nil, err
		}
		return map[string]any{"domain": domain, "policy": p}, setDomainPolicy(domain, &p)
	case "domain.forget":
		domain := strings.ToLower(str(payload, "domain"))
		if !domainRE.MatchString(domain) {
			return nil, errors.New("unknown domain")
		}
		return map[string]any{"domain": domain}, setDomainPolicy(domain, nil)
	case "log":
		return scanLogQuery(payload, scope)
	case "quarantine.list":
		return quarantineList(payload, scope)
	case "quarantine.view":
		meta, body, err := quarantineLoad(str(payload, "id"))
		if err != nil || !inScope(scope, meta.Domain) {
			return nil, errors.New("message not found")
		}
		return map[string]any{"meta": listReason(loadScanConfig(), scope, meta), "view": messageView(body)}, nil
	case "quarantine.release", "quarantine.delete", "quarantine.spam", "quarantine.ham":
		mailScanQMu.Lock()
		defer mailScanQMu.Unlock() // one at a time: a message is released once
		id := str(payload, "id")
		meta, body, err := quarantineLoad(id)
		if err != nil || !inScope(scope, meta.Domain) {
			return nil, errors.New("message not found")
		}
		// The Bayes database is shared by every domain: account users teach it within a daily
		// limit per domain, unless the admin turned that off ("not spam" is then a plain release).
		if action == "quarantine.spam" || action == "quarantine.ham" {
			if meta.Verdict == "virus" {
				return nil, errors.New("a virus is not spam or ham: release or delete it")
			}
			learn := true
			if scope != nil {
				switch {
				case loadScanConfig().NoUserLearn && action == "quarantine.spam":
					return nil, errors.New("the administrator has turned off spam training for accounts")
				case loadScanConfig().NoUserLearn:
					learn = false
				case !learnAllowed(meta.Domain):
					return nil, fmt.Errorf("training limit reached for %s today (%d messages)", meta.Domain, userLearnPerDay)
				}
			}
			if learn {
				if err := saLearn(strings.TrimPrefix(action, "quarantine."), body); err != nil {
					return nil, err
				}
				if scope != nil {
					learnCounted(meta.Domain)
				}
			}
		}
		if action == "quarantine.spam" {
			return map[string]any{"id": id, "done": "learned"}, nil
		} // stays held
		if action == "quarantine.release" || action == "quarantine.ham" {
			if err := redeliver(meta, body); err != nil {
				return nil, fmt.Errorf("release: %w", err)
			}
		}
		if err := os.RemoveAll(filepath.Join(mailScanQDir, id)); err != nil {
			return nil, err
		}
		quarantineChanged()
		return map[string]any{"id": id, "done": strings.TrimPrefix(action, "quarantine.")}, nil
	case "archive.view":
		meta, body, err := archiveLoad(str(payload, "id"))
		if err != nil || !inScope(scope, meta.Domain) {
			return nil, errors.New("message not found")
		}
		return map[string]any{"meta": listReason(loadScanConfig(), scope, meta), "view": messageView(body)}, nil
	case "archive.release":
		mailScanQMu.Lock()
		defer mailScanQMu.Unlock()
		meta, body, err := archiveLoad(str(payload, "id"))
		if err != nil || !inScope(scope, meta.Domain) {
			return nil, errors.New("message not found")
		}
		if scope != nil && meta.Action == "delete" {
			return nil, errors.New("the filter deleted this message: only the provider can deliver it")
		}
		if err := redeliver(meta, body); err != nil {
			return nil, fmt.Errorf("deliver again: %w", err)
		}
		return map[string]any{"id": meta.Archive, "done": "delivered"}, nil
	case "analyse":
		return mailAnalyse(payload)
	case "archive.search":
		return archiveSearch(loadScanConfig(), scope, payload)
	case "mon.list":
		return monitorList(), nil
	case "mon.save":
		return monitorSave(payload)
	case "mon.delete":
		return map[string]any{"deleted": str(payload, "id")}, monitorDelete(str(payload, "id"))
	case "mon.run":
		return map[string]any{"started": str(payload, "id")}, monitorRunNow(str(payload, "id"))
	case "mon.accept":
		return map[string]any{"accepted": str(payload, "id")}, monitorAccept(str(payload, "id"))
	case "mon.history":
		return map[string]any{"runs": monitorHistory(str(payload, "id"))}, nil
	case "lookup.email":
		return lookupEmail(loadScanConfig(), payload)
	case "lookup.ip":
		return lookupIP(loadScanConfig(), payload)
	case "diag.create":
		return diagCreate(payload)
	case "diag.get":
		return diagGet(payload)
	case "diag.list":
		return diagList(), nil
	case "testsend":
		return mailTestSend(payload)
	case "testsend.status":
		return mailTestSendStatus(payload)
	case "sa.get":
		return saRulesGet(str(payload, "version"))
	case "sa.set":
		snapshotBefore("sa-rules")
		return saRulesSet(str(payload, "content"))
	case "sa.restore":
		return saRulesRestore(str(payload, "version"))
	case "alerts":
		return map[string]any{"alerts": mailAlerts(loadScanConfig())}, nil
	case "bans":
		return map[string]any{"items": banList(), "backend": firewallBackend()}, nil
	case "unban":
		ip := str(payload, "ip")
		return map[string]any{"ip": ip}, mailUnban(ip)
	case "digest.run":
		sent, err := scanDigest(true)
		return map[string]any{"sent": sent}, err
	case "stats":
		return mailStats(payload, scope)
	case "doctor":
		return map[string]any{"checks": mailDoctor()}, nil
	case "doctor.fix":
		id := str(payload, "id")
		if err := mailDoctorFix(id); err != nil {
			return nil, err
		}
		return map[string]any{"id": id, "checks": mailDoctor()}, nil
	case "conftest":
		return map[string]any{"results": mailConfTest()}, nil
	case "simulate":
		return mailSimulate(payload)
	case "delivery":
		return mailDelivery(payload, scope)
	case "dnsaudit":
		return mailDNSAudit(payload, scope)
	}
	return nil, errors.New("unknown action")
}

// setDomainPolicy stores (p != nil, empty = inherit everything) or forgets a domain's policy.
func setDomainPolicy(domain string, p *scanPolicy) error {
	mailScanCfgMu.Lock()
	defer mailScanCfgMu.Unlock()
	cfg := loadScanConfig()
	if cfg.Broken {
		return errScanConfigBroken
	}
	domains := map[string]scanPolicy{}
	for k, v := range cfg.Domains {
		if k != domain {
			domains[k] = v
		}
	}
	if p != nil {
		if raw, _ := json.Marshal(p); string(raw) != "{}" {
			domains[domain] = *p
		}
		if err := validEffective(effectivePolicy(scanConfig{Default: cfg.Default, Domains: domains}, domain)); err != nil {
			return err
		}
	}
	cfg.Domains = domains
	return saveScanConfig(cfg)
}

// mailScanForgetDomain drops a deleted mail domain's policy, quarantined mail and log lines:
// whoever adds the domain later must see none of them. Called once Postfix no longer accepts
// mail for it.
func mailScanForgetDomain(domain string) {
	if _, ok := loadScanConfig().Domains[domain]; ok {
		_ = setDomainPolicy(domain, nil)
	}
	mailScanQMu.Lock()
	for _, m := range quarantineAll() {
		if m.Domain == domain {
			_ = os.RemoveAll(filepath.Join(mailScanQDir, m.ID))
		}
	}
	mailScanQMu.Unlock()
	quarantineChanged()
	if cfg := loadScanConfig(); !cfg.Broken {
		archiveClean(cfg.ArchiveDays, domain)
	} else {
		archiveClean(3650, domain)
	}
	diagClean(domain)
	today := time.Now().UTC().Format("2006-01-02") + ".jsonl"
	files, _ := os.ReadDir(mailScanLogDir)
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".jsonl") {
			continue
		}
		// Only today's file is appended to: the others are rewritten without holding up mail.
		if f.Name() == today {
			mailScanMu.Lock()
		}
		if err := dropLogDomain(filepath.Join(mailScanLogDir, f.Name()), domain); err != nil {
			log.Printf("mail filtering: %s: %v", f.Name(), err)
		}
		if f.Name() == today {
			mailScanMu.Unlock()
		}
	}
}

// dropLogDomain rewrites a day file without the domain's lines, streaming (files reach 200 MB).
func dropLogDomain(path, domain string) error {
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := path + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	r, w := bufio.NewReaderSize(in, 64<<10), bufio.NewWriterSize(out, 64<<10)
	changed := false
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			var m struct {
				Domain string `json:"domain"`
			}
			if json.Unmarshal(line, &m) == nil && m.Domain == domain {
				changed = true
			} else {
				_, _ = w.Write(line)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil { // a part-read log must not replace the whole one
			out.Close()
			_ = os.Remove(tmp)
			return err
		}
	}
	if err := w.Flush(); err != nil || !changed {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return renameSynced(tmp, path)
}

// listReason hides server-wide list entries from an account: only its domain's own are named.
func listReason(cfg scanConfig, scope map[string]bool, m scanMeta) scanMeta {
	if scope == nil {
		return m
	}
	for _, kind := range []string{"allow list: ", "block list: "} {
		entry, ok := strings.CutPrefix(m.Reason, kind)
		if !ok {
			continue
		}
		entry, rest, _ := strings.Cut(entry, ";")
		own := cfg.Domains[m.Domain]
		if !slices.Contains(own.Allow, entry) && !slices.Contains(own.Block, entry) {
			m.Reason = kind + "server-wide entry"
			if rest != "" {
				m.Reason += ";" + rest
			}
		}
	}
	if strings.HasPrefix(m.Reason, "server rule: ") {
		m.Reason = "server rule"
	}
	return m
}

// userLearnPerDay caps what one domain's users teach the shared Bayes database (quarantine and
// Junk folder). Counted after sa-learn succeeds; kept in a file so a restart does not reset it.
const userLearnPerDay = 100

const learnCountPath = "/var/lib/otono/mail-learn-count.json"

var learnCount struct {
	sync.Mutex
	Day string
	N   map[string]int
}

// learnToday loads the saved counter on first use and starts a new count each day. The
// caller holds learnCount's lock.
func learnToday() {
	day := time.Now().UTC().Format("2006-01-02")
	if learnCount.N == nil {
		if raw, err := os.ReadFile(learnCountPath); err == nil {
			_ = json.Unmarshal(raw, &learnCount)
		}
	}
	if learnCount.Day != day || learnCount.N == nil {
		learnCount.Day, learnCount.N = day, map[string]int{}
	}
}

// learnAllowed: domain's users are under today's limit.
func learnAllowed(domain string) bool {
	learnCount.Lock()
	defer learnCount.Unlock()
	learnToday()
	return learnCount.N[domain] < userLearnPerDay
}

// learnCounted records one message learned for domain's users.
func learnCounted(domain string) {
	learnCount.Lock()
	defer learnCount.Unlock()
	learnToday()
	learnCount.N[domain]++
	raw, _ := json.Marshal(struct {
		Day string
		N   map[string]int
	}{learnCount.Day, learnCount.N})
	if err := writeFileAtomic(learnCountPath, raw, 0600); err != nil {
		log.Printf("junk training count: %v", err)
	}
}

// saLearn teaches the Bayes database the spamd user uses (spamass-milter runs spamc as sa-milt),
// or MailScanner's (user postfix) while MailScanner scans the mail.
func saLearn(kind, message string) error {
	runAs, args := "postfix", []string{"env", "HOME=/var/spool/MailScanner/spamassassin", "sa-learn", "--dbpath", msBayesPath, "--" + kind}
	if !mailScannerEngine() {
		account, err := user.Lookup("sa-milt")
		if err != nil {
			return errors.New("the spam filter is not installed")
		}
		runAs, args = "sa-milt", []string{"env", "HOME=" + account.HomeDir, "sa-learn", "--" + kind}
	}
	mailScanLearnMu.Lock()
	defer mailScanLearnMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	// timeout inside runuser: killing runuser alone would leave sa-learn holding the output pipe.
	cmd := exec.CommandContext(ctx, "runuser", append([]string{"-u", runAs, "--", "timeout", "-k", "5", "110"}, args...)...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Stdin = strings.NewReader(message)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("sa-learn: %s", lastLines(string(out), 2))
	}
	return nil
}

// pageArgs reads limit (1 to 500, default 100) and offset from a request.
func pageArgs(payload map[string]any) (limit, offset int) {
	limit = intValue(payload, "limit", 100)
	if limit < 1 || limit > 500 {
		limit = 100
	}
	offset = intValue(payload, "offset", 0)
	if offset < 0 || offset > 1000000 {
		offset = 0
	}
	return limit, offset
}

// scanLogQuery pages through the log newest first. Each day file is read twice as a stream
// (count the matches, then keep only the page), so memory stays at one page.
func scanLogQuery(payload map[string]any, scope map[string]bool) (map[string]any, error) {
	mailScanLogQMu.Lock()
	defer mailScanLogQMu.Unlock()
	cfg := loadScanConfig()
	days := intValue(payload, "days", 1)
	if keep := cfg.LogDays; days > keep {
		days = keep
	}
	if days < 1 {
		days = 1
	}
	limit, offset := pageArgs(payload)
	q := strings.ToLower(strings.TrimSpace(str(payload, "q")))
	verdict, status := str(payload, "verdict"), str(payload, "status")
	counts := map[string]int{}
	match := func(m scanMeta) bool {
		if (verdict != "" && m.Verdict != verdict) || (status != "" && m.Action != status) {
			return false
		}
		return q == "" || strings.Contains(strings.ToLower(m.Sender+" "+m.From+" "+m.Recipient+" "+m.Subject+" "+m.ClientIP), q)
	}
	items := []scanMeta{}
	total := 0
	for d := 0; d < days; d++ {
		path := filepath.Join(mailScanLogDir, time.Now().UTC().AddDate(0, 0, -d).Format("2006-01-02")+".jsonl")
		n := 0
		_ = eachLogLine(path, scope, func(m scanMeta) {
			counts[m.Action]++
			if match(m) {
				n++
			}
		})
		// Newest first: the file's j-th match (from the top) has index total + n-1-j.
		lo, hi := offset-total, offset+limit-total // wanted window within this file, newest-first indexes
		if n > 0 && hi > 0 && lo < n {
			page := []scanMeta{}
			j := 0
			_ = eachLogLine(path, scope, func(m scanMeta) {
				if !match(m) {
					return
				}
				if idx := n - 1 - j; idx >= lo && idx < hi {
					page = append(page, listReason(cfg, scope, m))
				}
				j++
			})
			for i := len(page) - 1; i >= 0; i-- {
				items = append(items, page[i])
			}
		}
		total += n
	}
	return map[string]any{"items": items, "total": total, "counts": counts}, nil
}

// eachLogLine calls fn for each line of a day file that the caller may see.
func eachLogLine(path string, scope map[string]bool, fn func(scanMeta)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 64<<10)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 && len(line) < 1<<20 {
			var m scanMeta
			if json.Unmarshal(line, &m) == nil && inScope(scope, m.Domain) {
				fn(m)
			}
		}
		if err != nil {
			return nil
		}
	}
}

// quarantineAll reads the meta of every held message, newest first.
func quarantineAll() []scanMeta {
	entries, _ := os.ReadDir(mailScanQDir)
	items := []scanMeta{}
	for _, e := range entries {
		if !e.IsDir() || !mailScanIDRE.MatchString(e.Name()) {
			continue
		}
		raw, err := readNoFollow(filepath.Join(mailScanQDir, e.Name(), "meta.json"))
		var m scanMeta
		if err != nil || raw == nil || json.Unmarshal(raw, &m) != nil {
			continue
		}
		m.ID = e.Name()
		items = append(items, m)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Time > items[j].Time })
	return items
}

// quarantineList is one page of the held messages the caller may see.
func quarantineList(payload map[string]any, scope map[string]bool) (map[string]any, error) {
	limit, offset := pageArgs(payload)
	q := strings.ToLower(strings.TrimSpace(str(payload, "q")))
	items := []scanMeta{}
	total := 0
	cfg := loadScanConfig()
	for _, m := range quarantineAll() {
		if !inScope(scope, m.Domain) {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(m.Sender+" "+m.From+" "+m.Recipient+" "+m.Subject), q) {
			continue
		}
		if total >= offset && len(items) < limit {
			items = append(items, listReason(cfg, scope, m))
		}
		total++
	}
	return map[string]any{"items": items, "total": total}, nil
}

// messageView: headers and a plain-text rendering, never HTML. Sizes and part counts are capped.
func messageView(body string) map[string]any {
	end := headerEnd(body)
	headers := body[:end]
	if len(headers) > 64<<10 {
		headers = headers[:64<<10]
	}
	text, htmlText, attachments, plain, incomplete := "", "", []map[string]any{}, false, false
	if msg, err := mail.ReadMessage(strings.NewReader(body)); err == nil {
		parts := 0
		var walk func(ctype, encoding, disposition string, r io.Reader, depth int)
		walk = func(ctype, encoding, disposition string, r io.Reader, depth int) {
			parts++
			if parts > 50 || depth > 5 {
				incomplete = true
				return
			}
			media, params, _ := mime.ParseMediaType(ctype)
			if media == "" {
				media = "text/plain"
			}
			if strings.HasPrefix(media, "multipart/") {
				if params["boundary"] == "" {
					return
				}
				mr := multipart.NewReader(r, params["boundary"])
				for {
					p, err := mr.NextRawPart()
					if err != nil {
						return
					}
					walk(p.Header.Get("Content-Type"), p.Header.Get("Content-Transfer-Encoding"), p.Header.Get("Content-Disposition"), p, depth+1)
				}
			}
			if media == "message/rfc822" { // a forwarded message: its own parts count too
				inner, err := mail.ReadMessage(io.LimitReader(decodeTransfer(encoding, r), 25<<20))
				if err != nil {
					incomplete = true
					return
				}
				walk(inner.Header.Get("Content-Type"), inner.Header.Get("Content-Transfer-Encoding"), inner.Header.Get("Content-Disposition"), inner.Body, depth+1)
				return
			}
			// Every file name the headers carry: a header the parser refuses (duplicate or
			// broken parameters) must not hide one.
			_, dparams, _ := mime.ParseMediaType(disposition)
			names := []string{dparams["filename"], params["name"]}
			for _, m := range rawNameRE.FindAllStringSubmatch(disposition+";"+ctype, 10) {
				names = append(names, m[1])
			}
			name, exts := "", []string{}
			for _, n := range names {
				if n == "" {
					continue
				}
				if name == "" {
					name = n
				}
				if e := fileExt(n); e != "" {
					exts = append(exts, e)
				}
			}
			if name != "" || !strings.HasPrefix(media, "text/") {
				// Attachments are counted, not kept: at most 25 MiB is read to size them.
				size, _ := io.Copy(io.Discard, io.LimitReader(decodeTransfer(encoding, r), 25<<20))
				attachments = append(attachments, map[string]any{"name": decodeHeader(name), "exts": exts, "type": media, "size": size})
				return
			}
			data, _ := io.ReadAll(io.LimitReader(decodeTransfer(encoding, r), 2<<20))
			switch {
			case media == "text/html" && htmlText == "":
				htmlText = htmlToText(string(data))
			case media == "text/plain" && !plain:
				text, plain = string(data), true
			}
		}
		walk(msg.Header.Get("Content-Type"), msg.Header.Get("Content-Transfer-Encoding"), "", msg.Body, 0)
	}
	if text == "" {
		text = htmlText
	}
	text, htmlText = strings.ToValidUTF8(text, "?"), strings.ToValidUTF8(htmlText, "?")
	if len(text) > 100<<10 {
		text = strings.ToValidUTF8(text[:100<<10], "")
	}
	if len(htmlText) > 100<<10 {
		htmlText = strings.ToValidUTF8(htmlText[:100<<10], "")
	}
	// incomplete: parts past the caps were not looked at (attachment blocking fails closed).
	return map[string]any{"headers": strings.ToValidUTF8(headers, "?"), "text": text, "html": htmlText, "attachments": attachments, "incomplete": incomplete}
}

var rawNameRE = regexp.MustCompile(`(?i)(?:^|[;\s])(?:file)?name\*?(?:\d+\*?)?\s*=\s*"?([^";\r\n]+)`)

// fileExt: the last extension of an attachment name, decoded and untruncated, lower case.
func fileExt(name string) string {
	if dec, err := mimeWords.DecodeHeader(name); err == nil {
		name = dec
	}
	name = strings.ToLower(strings.TrimRight(strings.TrimSpace(name), ". "))
	if i := strings.LastIndex(name, "."); i >= 0 && len(name)-i <= 21 {
		return name[i+1:]
	}
	return ""
}

// decodeTransfer undoes base64 and quoted-printable; anything else is read as it is.
func decodeTransfer(encoding string, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, base64Clean{r})
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	}
	return r
}

// base64Clean drops spaces and tabs (the base64 decoder skips only line breaks).
type base64Clean struct{ r io.Reader }

func (b base64Clean) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	k := 0
	for _, c := range p[:n] {
		if c != ' ' && c != '\t' {
			p[k] = c
			k++
		}
	}
	return k, err
}

var (
	htmlDropRE  = regexp.MustCompile(`(?is)<(script|style|head)[^>]*>.*?</(script|style|head)>`)
	htmlTagRE   = regexp.MustCompile(`(?s)<[^>]*>`)
	htmlLinkRE  = regexp.MustCompile(`(?is)<a\s[^>]*href\s*=\s*["']?([^"' >]+)[^>]*>`)
	htmlBreakRE = regexp.MustCompile(`(?i)<br\s*/?>|</p>|</div>|</tr>`)
	blankRunRE  = regexp.MustCompile(`\n{3,}`)
)

// htmlToText keeps link targets visible ("[url] text"): a quarantined phish shows where it leads.
func htmlToText(h string) string {
	h = htmlDropRE.ReplaceAllString(h, "")
	h = htmlLinkRE.ReplaceAllString(h, "[$1] ")
	h = htmlBreakRE.ReplaceAllString(h, "\n")
	h = htmlTagRE.ReplaceAllString(h, "")
	for _, r := range [][2]string{{"&nbsp;", " "}, {"&lt;", "<"}, {"&gt;", ">"}, {"&quot;", `"`}, {"&#39;", "'"}, {"&amp;", "&"}} {
		h = strings.ReplaceAll(h, r[0], r[1])
	}
	return strings.TrimSpace(blankRunRE.ReplaceAllString(h, "\n\n"))
}

// ---- digests and housekeeping ----

// scanDigest mails each recipient a list of what was quarantined for them since the last
// run, for domains whose policy has digests on. force: now (else once a day from DigestHour).
func scanDigest(force bool) (int, error) {
	cfg := loadScanConfig()
	if !cfg.Enabled || cfg.Broken {
		return 0, nil
	}
	stamp := filepath.Join(mailScanDir, "digest.last")
	now := time.Now()
	since := now.UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	if raw, err := os.ReadFile(stamp); err == nil {
		last, err := time.Parse(time.RFC3339, strings.TrimSpace(string(raw)))
		if err == nil {
			if !force && last.Local().Format("2006-01-02") == now.Format("2006-01-02") {
				return 0, nil
			}
			if last.After(now.Add(-7 * 24 * time.Hour)) {
				since = last.UTC().Format(time.RFC3339)
			}
		}
	}
	if !force && now.Hour() < cfg.DigestHour {
		return 0, nil
	}
	byRecipient := map[string][]scanMeta{}
	for _, m := range quarantineAll() {
		if m.Time <= since || !effectivePolicy(cfg, m.Domain).Digest || !validMailAddress(m.Recipient) {
			continue
		}
		byRecipient[m.Recipient] = append(byRecipient[m.Recipient], m)
	}
	sent := 0
	for rcpt, items := range byRecipient {
		domain := rcpt[strings.LastIndex(rcpt, "@")+1:]
		var b strings.Builder
		fmt.Fprintf(&b, "From: Mail filter <postmaster@%s>\nTo: <%s>\nSubject: %d message(s) held for you\nDate: %s\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\nAuto-Submitted: auto-generated\n\n", domain, rcpt, len(items), now.Format(time.RFC1123Z))
		fmt.Fprintf(&b, "These messages to %s were held as spam. They are kept for %d days.\nTo deliver one, open Mail filtering in your hosting panel, or ask your provider.\nThe senders and subjects below were written by the senders: do not trust links or claims in them.\n\n", rcpt, cfg.QuarantineDays)
		for i, m := range items {
			if i == mailScanDigestN {
				fmt.Fprintf(&b, "... and %d more.\n", len(items)-i)
				break
			}
			from := m.From
			if from == "" {
				from = m.Sender
			}
			fmt.Fprintf(&b, "%s  score %.1f\n  From: %s\n  Subject: %s\n\n", m.Time, m.Score, from, m.Subject)
		}
		err := deliverLocal("", rcpt, b.String())
		if err != nil {
			err = reinject("", rcpt, b.String())
		} // an alias, or the mailbox is elsewhere now
		if err == nil {
			sent++
		} else {
			log.Printf("mail filtering digest %s: %v", rcpt, err)
		}
	}
	_ = os.MkdirAll(mailScanDir, 0700)
	if err := os.WriteFile(stamp, []byte(now.UTC().Format(time.RFC3339)+"\n"), 0600); err != nil {
		return sent, err
	}
	return sent, nil
}

// mailScanHousekeeping removes quarantined mail and log days past their retention, and sends
// the daily digests; BoxTrapper's unanswered mail goes too. Runs hourly.
func mailScanHousekeeping() {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("mail filtering housekeeping: %v", r)
		}
	}()
	boxtrapperMu.Lock()
	boxtrapperHeld = boxtrapperPrune(boxtrapperDir(), time.Now())
	boxtrapperMu.Unlock()
	cfg := loadScanConfig()
	if cfg.Broken {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -cfg.QuarantineDays)
	entries, _ := os.ReadDir(mailScanQDir)
	mailScanQMu.Lock()
	for _, e := range entries {
		if info, err := e.Info(); err == nil && e.IsDir() && mailScanIDRE.MatchString(e.Name()) && info.ModTime().Before(cutoff) {
			_ = os.RemoveAll(filepath.Join(mailScanQDir, e.Name()))
		}
	}
	mailScanQMu.Unlock()
	quarantineChanged()
	logCutoff := time.Now().UTC().AddDate(0, 0, -cfg.LogDays).Format("2006-01-02")
	files, _ := os.ReadDir(mailScanLogDir)
	for _, f := range files {
		if day, ok := strings.CutSuffix(f.Name(), ".jsonl"); ok && day < logCutoff {
			_ = os.Remove(filepath.Join(mailScanLogDir, f.Name()))
		}
	}
	queueAutoClean(cfg)
	archiveClean(cfg.ArchiveDays, "")
	diagClean("")
	if _, err := scanDigest(false); err != nil {
		log.Printf("mail filtering digest: %v", err)
	}
}

// junkFolderSetup installs (on) or removes (off) the Sieve script that runs before each
// mailbox's own filters and files X-Otono-Folder: Junk into Junk. It takes the first free
// sieve_before setting, so a script the admin already has stays in place.
func junkFolderSetup(on bool) error {
	on = on || junkMarkOn() // others file mail in Junk too (boxtrapper.go)
	if !on {
		if _, err := os.Stat(mailScanDovecot); err != nil {
			return nil
		}
		if err := os.Remove(mailScanDovecot); err != nil {
			return err
		}
		return exec.Command("systemctl", "reload", "dovecot").Run()
	}
	key := ""
	for _, k := range []string{"sieve_before", "sieve_before2", "sieve_before3", "sieve_before4"} {
		out, _ := exec.Command("doveconf", "-h", "plugin/"+k).Output()
		v := strings.TrimSpace(string(out))
		if v == mailScanSieve {
			key = k
			break
		}
		if v == "" && key == "" {
			key = k
		}
	}
	if key == "" {
		return errors.New("Dovecot has no free sieve_before setting")
	}
	script := "require [\"fileinto\", \"mailbox\"];\nif header :is \"" + mailScanFolderH + "\" \"Junk\" {\n  fileinto :create \"Junk\";\n  stop;\n}\n"
	dir := filepath.Dir(mailScanSieve)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	if err := writeFileAtomic(mailScanSieve, []byte(script), 0644); err != nil {
		return err
	}
	if out, err := exec.Command("sievec", mailScanSieve).CombinedOutput(); err != nil {
		return fmt.Errorf("sievec: %s", lastLines(string(out), 2))
	}
	// The agent's umask (0077) would leave these readable by root only; LMTP runs as the mail user.
	compiled := strings.TrimSuffix(mailScanSieve, ".sieve") + ".svbin"
	for path, mode := range map[string]os.FileMode{dir: 0755, mailScanSieve: 0644, compiled: 0644} {
		if err := os.Chmod(path, mode); err != nil {
			return err
		}
	}
	conf := "# Otono Panel mail filtering: messages marked for Junk go there before the mailbox's own filters.\nplugin {\n  " + key + " = " + mailScanSieve + "\n}\n"
	if err := writeFileAtomic(mailScanDovecot, []byte(conf), 0644); err != nil {
		return err
	}
	_ = os.Chmod(mailScanDovecot, 0644)
	_ = exec.Command("restorecon", "-R", dir, mailScanDovecot).Run()
	if out, err := exec.Command("doveconf", "-n").CombinedOutput(); err != nil {
		_ = os.Remove(mailScanDovecot)
		return fmt.Errorf("doveconf: %s", lastLines(string(out), 2))
	}
	if err := exec.Command("systemctl", "reload", "dovecot").Run(); err != nil {
		_ = os.Remove(mailScanDovecot)
		return fmt.Errorf("dovecot reload: %w", err)
	}
	return nil
}

// headerChecksSetup adds (on) or removes (off) the Postfix header_checks table that drops
// X-Spam-* and X-Otono-Folder headers arriving with a message. The milter adds its own
// X-Spam-Status after header_checks, so what the filter reads is SpamAssassin's verdict.
// Other header_checks tables stay as they are.
func headerChecksSetup(on bool) error {
	milterMu.Lock()
	defer milterMu.Unlock()
	hold := mailScannerEngine() // read under the lock: the table also carries MailScanner's hold line (mailscanner.go)
	on = on || hold || junkMarkOn()
	entry := "regexp:" + mailScanHChecks
	cur, err := postconfValue("header_checks")
	if err != nil {
		return err
	}
	items := []string{}
	for _, it := range milterSplit.Split(cur, -1) {
		if it != "" && it != entry {
			items = append(items, it)
		}
	}
	// nested_header_checks defaults to $header_checks: it would also edit attached messages
	// (breaking their DKIM). While on, it is pinned to the other tables; off, the default returns.
	others := strings.Join(items, ", ")
	nestedOut, _ := exec.Command("postconf", "-n", "nested_header_checks").Output()
	nested, explicit := strings.CutPrefix(strings.TrimSpace(string(nestedOut)), "nested_header_checks =")
	if on && !explicit {
		if out, err := exec.Command("postconf", "-e", "nested_header_checks="+others).CombinedOutput(); err != nil {
			return fmt.Errorf("postconf: %s", lastLines(string(out), 2))
		}
	} else if !on && explicit && strings.TrimSpace(nested) == others {
		_ = exec.Command("postconf", "-X", "nested_header_checks").Run()
	}
	if on {
		body := "# Otono Panel mail filtering: headers a sender must not set.\n/^X-Spam-[A-Za-z-]+[ \\t]*:/ IGNORE\n/^" + mailScanFolderH + "[ \\t]*:/ IGNORE\n/^X-[A-Za-z0-9-]+-MailScanner[ \\t]*:/ IGNORE\n"
		if hold {
			body += "# MailScanner takes incoming mail from the hold queue.\n" + msHoldLine + "\n"
		}
		if err := writeFileAtomic(mailScanHChecks, []byte(body), 0644); err != nil {
			return err
		}
		_ = os.Chmod(mailScanHChecks, 0644)
		_ = exec.Command("restorecon", mailScanHChecks).Run()
		items = append([]string{entry}, items...) // first: an earlier table matching Received: would skip the hold line
	}
	next := strings.Join(items, ", ")
	if next == strings.Join(milterSplit.Split(strings.TrimSpace(cur), -1), ", ") || (next == "" && strings.TrimSpace(cur) == "") {
		if on {
			return reloadPostfix()
		} // the table itself may have changed (the hold line)
		return nil
	}
	if out, err := exec.Command("postconf", "-e", "header_checks="+next).CombinedOutput(); err != nil {
		return fmt.Errorf("postconf: %s", lastLines(string(out), 2))
	}
	if out, err := exec.Command("postfix", "check").CombinedOutput(); err != nil {
		_ = exec.Command("postconf", "-e", "header_checks="+cur).Run()
		return fmt.Errorf("postfix check: %s", lastLines(string(out), 2))
	}
	return reloadPostfix()
}

// redeliver puts a held or archived message in the recipient's mailbox. Straight to the mailbox
// (LMTP): no second scan, and its own Sieve filters still run. A domain whose mail now goes
// elsewhere gets it through Postfix (reinjectSock).
func redeliver(meta scanMeta, body string) error {
	clean := stripHeader(body, mailScanFolderH)
	if list := loadMailList(meta.Recipient); list != nil {
		if _, err := handleListMessage(list, meta.Sender, clean); err != nil {
			return err
		}
	} else if mailRoutingMode(meta.Domain) == "local" && hostedLocally(meta.Domain) {
		// Kept when the mailbox refuses it (full, gone): through Postfix it would bounce to
		// the sender, most likely forged.
		if err := deliverLocal(meta.Sender, meta.Recipient, clean); err != nil {
			return err
		}
	} else if err := reinject(meta.Sender, meta.Recipient, clean); err != nil {
		return err
	}
	released := meta
	released.Action, released.Time = "released", time.Now().UTC().Format(time.RFC3339)
	scanLog(released)
	return nil
}
