package main

// SMTP checks: the server-wide part of Postfix's recipient restrictions (greylisting, DNS
// blocklists) and the copy of all mail (always_bcc). Admin only (mail.smtpchecks); per-domain
// BoxTrapper stays in mail.security. Every writer of smtpd_recipient_restrictions uses
// smtpRestrictions, so adding a mail domain no longer drops greylisting or the blocklists.

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/smtp"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const smtpRBLReply = "$rbl_code Service unavailable; $rbl_class [$rbl_what] is on a DNS blocklist"

const smtpChecksPath = "/etc/otono/mail/smtp-checks.json"

// smtpChecks is smtp-checks.json: the server-wide SMTP settings the admin chose.
type smtpChecks struct {
	Greylisting bool     `json:"greylisting"`
	RBLs        []string `json:"rbls"`    // zone or zone=127.0.0.N / zone=127.0.0.[a..b]
	Archive     string   `json:"archive"` // always_bcc; empty is off
	// Signed-in senders (SMTP AUTH): recipients per hour per sender domain before further mail is
	// deferred, and different recipients per hour per login that raise a spammer alert. 0 is off.
	SendLimitPerHour int  `json:"sendLimitPerHour"`
	SpamRcptPerHour  int  `json:"spamRcptPerHour"`
	keep             bool // the file could not be read: smtpRestrictions returns main.cf's value
	// Hardening switches (Mail server settings > SMTP checks). Off leaves Postfix's defaults.
	TLSAuthOnly    bool `json:"tlsAuthOnly"`    // smtpd_tls_auth_only: no password before STARTTLS on port 25
	HELOChecks     bool `json:"heloChecks"`     // HELO required, and a valid full hostname from outside clients
	SlowFailures   bool `json:"slowFailures"`   // dictionary attacks: slow down and drop clients after errors
	MaxRecipients  int  `json:"maxRecipients"`  // smtpd_recipient_limit; 0 is Postfix's 1000
	RejectHostname bool `json:"rejectHostname"` // outside mail to anyone@<myhostname> is refused
	SRS            bool `json:"srs"`            // forwarded mail gets an SRS sender (mail_srs.go)
	// Outgoing spam is kept for an admin (mail_outhold.go); needs the spam filter (spamd).
	OutgoingSpamScan bool `json:"outgoingSpamScan"`
	// Hold an account or mailbox that trips a limit (mail_outhold_auto.go).
	AutoHold bool `json:"autoHold"`
	// Off (the default): mail with a sender address at another account's domain does not leave
	// (mail_owners.go). On is for a server whose accounts belong to one owner.
	AllowOtherSenders bool `json:"allowOtherSenders"`
}

// srsRecipientMaps is local_recipient_maps with SRS on: Postfix's default plus the SRS map,
// so bounces to SRS addresses at the hostname are accepted (the filter checks them).
const srsRecipientMaps = "proxy:unix:passwd.byname $alias_maps regexp:" + srsMap

// The values each switch writes; off puts the keys back to Postfix's defaults (postconf -X),
// but only when the switch was on before, so a value the admin set by hand stays.
var (
	smtpHELOSettings = map[string]string{
		"smtpd_helo_required": "yes",
		// Signed-in users and local programs are exempt (Outlook greets with a bare PC name);
		// smtpd_delay_reject keeps the check at RCPT, after AUTH.
		"smtpd_helo_restrictions": "permit_mynetworks,permit_sasl_authenticated,reject_invalid_helo_hostname,reject_non_fqdn_helo_hostname",
	}
	smtpSlowSettings = map[string]string{
		// Greylisting defers count as errors too, so the limits leave room for a list sender's
		// first visit; the sleep holds an smtpd process, so it stays short.
		"smtpd_error_sleep_time": "3s", // each error after the soft limit waits this long
		"smtpd_soft_error_limit": "5",
		"smtpd_hard_error_limit": "15", // then the client is disconnected
		// Per client address and minute, on 587 and 465 too; $mynetworks is exempt (anvil's
		// default exceptions). High enough for an office behind one address.
		"smtpd_client_connection_rate_limit": "120",
	}
)

// In /etc/postfix like the panel's other maps: smtpd opens it as user postfix, and
// /etc/otono/mail is root-only.
const smtpHostnameMap = "/etc/postfix/otono-hostname-recipients"

var hostnameMapPresent = func() bool { return fileExists(smtpHostnameMap) } // a variable for tests

// smtpChecksMu serialises saves of the SMTP checks (two saves must not undo each other).
var smtpChecksMu sync.Mutex

// Known lists with the answers that mean "listed": a resolver that Spamhaus refuses answers
// 127.255.255.x, which must not reject mail.
var smtpKnownRBLs = map[string]string{
	"zen.spamhaus.org": "zen.spamhaus.org=127.0.0.[2..11]",
	"bl.spamcop.net":   "bl.spamcop.net=127.0.0.2",
}

var (
	rblZoneRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	rblFilterRE = regexp.MustCompile(`^127\.0\.0\.(?:([0-9]{1,3})|\[([0-9]{1,3})\.\.([0-9]{1,3})\])$`)
)

// rblEntry checks one list and returns its reject_rbl_client argument. A list without an answer
// filter only matches 127.0.0.2-254, never an error answer.
func rblEntry(v string) (string, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if known, ok := smtpKnownRBLs[v]; ok {
		return known, nil
	}
	zone, filter, has := strings.Cut(v, "=")
	if !rblZoneRE.MatchString(zone) || len(zone) > 200 {
		return "", fmt.Errorf("invalid blocklist zone %q", zone)
	}
	if !has {
		return zone + "=127.0.0.[2..254]", nil
	}
	m := rblFilterRE.FindStringSubmatch(filter)
	bad := m == nil
	if !bad {
		n := func(s string) int { v, _ := strconv.Atoi(s); return v }
		if m[1] != "" {
			bad = n(m[1]) > 255
		} else {
			bad = n(m[2]) > n(m[3]) || n(m[3]) > 255
		}
	}
	if bad {
		return "", fmt.Errorf("invalid answer filter %q (use 127.0.0.N or 127.0.0.[A..B], up to 255)", filter)
	}
	return zone + "=" + filter, nil
}

// loadSMTPChecks reads the saved checks. Without a file it takes greylisting and the copy
// address from where older versions kept them.
func loadSMTPChecks() smtpChecks {
	var c smtpChecks
	raw, err := os.ReadFile(smtpChecksPath)
	if err == nil && json.Unmarshal(raw, &c) == nil {
		return c
	}
	if err == nil || !os.IsNotExist(err) {
		// Unreadable: keep what main.cf has rather than dropping the blocklists.
		log.Printf("smtp checks: %s unreadable, keeping Postfix's current restrictions", smtpChecksPath)
		c.keep = true
	}
	// Before this file: greylisting had its own flag file, the copy lived only in main.cf.
	c.Greylisting = greylistEnabled()
	if out, err := exec.Command("postconf", "-h", "always_bcc").Output(); err == nil {
		c.Archive = strings.TrimSpace(string(out))
	}
	return c
}

// smtpRestrictions is smtpd_recipient_restrictions: relay protection first, then blocklists,
// then greylisting (so listed clients are rejected without a greylist entry).
func smtpRestrictions(c smtpChecks) string {
	if c.keep {
		if out, err := exec.Command("postconf", "-h", "smtpd_recipient_restrictions").Output(); err == nil && strings.Contains(string(out), "reject_unauth_destination") {
			return strings.TrimSpace(string(out))
		}
	}
	parts := []string{"permit_sasl_authenticated", "reject_unauth_destination"}
	if len(mailCountryLoad().Refuse) > 0 {
		parts = append(parts, mailCountryPolicy)
	}
	for _, r := range c.RBLs {
		if e, err := rblEntry(r); err == nil {
			parts = append(parts, "reject_rbl_client "+e)
		}
	}
	if c.Greylisting {
		parts = append(parts, greylistPolicy)
	}
	// Only with the map in place: a main.cf naming a missing map stops smtpd on port 25.
	if c.RejectHostname && hostnameMapPresent() {
		// Last, so nothing above changes: local programs (the panel's alerts to root@host) pass.
		parts = append(parts, "permit_mynetworks")
		if c.SRS && fileExists(srsMap) { // SRS bounces come back to the hostname
			parts = append(parts, "check_recipient_access regexp:"+srsMap)
		}
		parts = append(parts, "check_recipient_access texthash:"+smtpHostnameMap)
	}
	return strings.Join(parts, ",")
}

// hostnameMapText refuses the server's own name (and its subdomains: parent_domain_matches_subdomains),
// except postmaster@ and abuse@ (RFC 5321 4.5.1; full addresses match before the domain).
// shortcut: written on save; a hostname change needs the SMTP checks saved again.
func hostnameMapText(host string) string {
	return "postmaster@" + host + " OK\nabuse@" + host + " OK\n" +
		host + " REJECT 5.7.1 This server does not accept mail for its own hostname\n"
}

// smtpRestrictionsEnsured is smtpRestrictions for mailConfigure: it puts the hostname map back
// first when the saved checks have the switch on (a restored or rebuilt server).
// shortcut: no smtpChecksMu here (mailConfigure runs under mailSSOSetupMu, which a save takes
// inside smtpChecksMu); a save racing a mail-domain change may need saving again.
func smtpRestrictionsEnsured() string {
	c := loadSMTPChecks()
	if c.RejectHostname && !fileExists(smtpHostnameMap) {
		if err := ensureHostnameMap(); err != nil {
			log.Printf("smtp checks: hostname map: %v", err)
		}
	}
	return smtpRestrictions(c)
}

func serverHostname() (string, error) {
	out, err := exec.Command("postconf", "-h", "myhostname").Output()
	host := strings.ToLower(strings.TrimSpace(string(out)))
	if err != nil || !domainRE.MatchString(host) {
		return "", fmt.Errorf("myhostname %q is not a hostname", host)
	}
	return host, nil
}

// hostedUnder is the hosted mail or backup-MX domain that the hostname rule would also refuse:
// the hostname itself, or a domain below it (the rule matches subdomains).
func hostedUnder(host string) string {
	for _, path := range []string{"/etc/postfix/otono-domains", relayDomainsPath} {
		data, _ := os.ReadFile(path)
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) == 0 || strings.HasPrefix(f[0], "#") {
				continue
			}
			d := strings.ToLower(f[0])
			if d == host || strings.HasSuffix(d, "."+host) {
				return d
			}
		}
	}
	return ""
}

// ensureHostnameMap rewrites the map for the current hostname (mailConfigure calls it too, so a
// restored server whose saved checks have the switch on gets its map back).
func ensureHostnameMap() error {
	host, err := serverHostname()
	if err != nil {
		return err
	}
	if d := hostedUnder(host); d != "" {
		return fmt.Errorf("%s is a mail domain hosted here; refusing mail for the hostname %s would refuse it too", d, host)
	}
	if err := writeFileAtomic(smtpHostnameMap, []byte(hostnameMapText(host)), 0644); err != nil {
		return err
	}
	return os.Chmod(smtpHostnameMap, 0644)
}

const sendLimitAddr = "127.0.0.1:10031"

// relayRestrictions is Postfix's current smtpd_relay_restrictions with the send-limit check
// (greylist.go: sendLimitHandle) first when a limit is on, and without it otherwise. The relay
// restrictions apply on ports 25, 587 and 465 alike; the reinjection service overrides them.
func relayRestrictions(c smtpChecks) (string, error) {
	// An explicit value is kept as written; Postfix's default is a compatibility expression,
	// which only its expanded form (-x) can be prefixed to.
	out, err := exec.Command("postconf", "-nh", "smtpd_relay_restrictions").Output()
	if err != nil {
		return "", fmt.Errorf("postconf smtpd_relay_restrictions: %w", err)
	}
	cur := strings.TrimSpace(string(out))
	if cur == "" {
		if out, err = exec.Command("postconf", "-xh", "smtpd_relay_restrictions").Output(); err != nil {
			return "", fmt.Errorf("postconf smtpd_relay_restrictions: %w", err)
		}
		cur = strings.TrimSpace(string(out))
	}
	cur = strings.Trim(sendLimitEntryRE.ReplaceAllString(cur, ""), ", \t")
	if c.SendLimitPerHour > 0 || c.SpamRcptPerHour > 0 {
		// Fail-open for this service only: the agent down must not stop signed-in mail.
		entry := "check_policy_service { inet:" + sendLimitAddr + ", default_action=DUNNO }"
		if cur == "" {
			return entry, nil
		}
		return entry + ", " + cur, nil
	}
	return cur, nil
}

// sendLimitEntryRE matches the entry relayRestrictions adds, in both forms it has had.
var sendLimitEntryRE = regexp.MustCompile(`check_policy_service\s*(\{\s*inet:127\.0\.0\.1:10031\b[^}]*\}|inet:127\.0\.0\.1:10031\b)\s*,?\s*`)

// applySMTPChecks validates c, saves it and writes Postfix. The reply leaves out the list name:
// a Spamhaus DQS zone carries the account key.
func applySMTPChecks(c smtpChecks) error {
	if len(c.RBLs) > 10 {
		return errors.New("at most 10 blocklists")
	}
	if c.SendLimitPerHour < 0 || c.SendLimitPerHour > 1000000 || c.SpamRcptPerHour < 0 || c.SpamRcptPerHour > 1000000 {
		return errors.New("hourly limits: 0 to 1000000")
	}
	if c.MaxRecipients != 0 && (c.MaxRecipients < 10 || c.MaxRecipients > 1000) {
		return errors.New("recipients per message: 0 (Postfix's default) or 10 to 1000")
	}
	smtpChecksMu.Lock()
	defer smtpChecksMu.Unlock()
	old := loadSMTPChecks()
	if c.TLSAuthOnly {
		// Without TLS on port 25 no client could sign in there at all.
		if lvl, _ := postconfValue("smtpd_tls_security_level"); lvl != "may" && lvl != "encrypt" {
			return errors.New("port 25 offers no TLS (smtpd_tls_security_level is " + strconv.Quote(lvl) + "): set up mail TLS first")
		}
	}
	seen := map[string]bool{}
	clean := []string{}
	for _, r := range c.RBLs {
		if strings.TrimSpace(r) == "" {
			continue
		}
		e, err := rblEntry(r)
		if err != nil {
			return err
		}
		if !seen[e] {
			seen[e] = true
			clean = append(clean, strings.ToLower(strings.TrimSpace(r)))
		}
	}
	c.RBLs = clean
	c.Archive = strings.TrimSpace(c.Archive)
	if c.Archive != "" && !validMailAddress(c.Archive) {
		return errors.New("invalid copy address")
	}
	if err := os.MkdirAll("/etc/otono/mail", 0750); err != nil {
		return err
	}
	// Postfix first: settings it refuses are not saved, and the previous ones go back.
	relay, err := relayRestrictions(c)
	if err != nil {
		return err
	}
	prev := map[string]string{}
	keys := []string{"smtpd_recipient_restrictions", "default_rbl_reply", "always_bcc", "smtpd_relay_restrictions", "smtpd_tls_auth_only", "smtpd_recipient_limit", "local_recipient_maps", "transport_maps"}
	for _, m := range []map[string]string{smtpHELOSettings, smtpSlowSettings} {
		for k := range m {
			keys = append(keys, k)
		}
	}
	for _, k := range keys {
		out, _ := exec.Command("postconf", "-nh", k).Output()
		prev[k] = strings.TrimSpace(string(out))
	}
	var rcRestore func()
	restore := func() {
		for k, v := range prev {
			if v == "" {
				_ = exec.Command("postconf", "-X", k).Run()
			} else {
				_ = exec.Command("postconf", "-e", k+"="+v).Run()
			} // -X: back to Postfix's default
		}
		if rcRestore != nil {
			rcRestore()
		}
	}
	if c.RejectHostname {
		if err := ensureHostnameMap(); err != nil {
			return err
		}
	}
	srsHost := ""
	if c.SRS {
		host, err := serverHostname()
		if err != nil {
			return err
		}
		if err := ensureSRS(host); err != nil {
			return err
		}
		srsHost = host
	}
	if c.TLSAuthOnly {
		// Webmail signs in on 127.0.0.1:25: it must start TLS first, or it can no longer send.
		undo, err := roundcubeSMTPStartTLS()
		if err != nil {
			return err
		}
		rcRestore = undo
	}
	kvs := []string{}
	unset := []string{}
	toggle := func(on, was bool, m map[string]string) {
		for k, v := range m {
			if on {
				kvs = append(kvs, k+"="+v)
			} else if was {
				unset = append(unset, k)
			}
		}
	}
	toggle(c.HELOChecks, old.HELOChecks, smtpHELOSettings)
	toggle(c.SlowFailures, old.SlowFailures, smtpSlowSettings)
	if c.TLSAuthOnly {
		kvs = append(kvs, "smtpd_tls_auth_only=yes")
	} else {
		unset = append(unset, "smtpd_tls_auth_only") // the status shows Postfix's value, so off is meant
	}
	if c.SRS {
		// An admin's own value is not ours to replace (nor to remove when SRS goes off).
		if v, _ := postconfNValue("local_recipient_maps"); v != "" && v != srsRecipientMaps {
			return fmt.Errorf("local_recipient_maps is set by hand (%q); remove it before turning SRS on", v)
		}
		if v, _ := postconfNValue("transport_maps"); v != "" && v != "regexp:"+srsTransport {
			return fmt.Errorf("transport_maps is set by hand (%q); remove it before turning SRS on", v)
		}
		kvs = append(kvs, "local_recipient_maps="+srsRecipientMaps, "transport_maps=regexp:"+srsTransport)
	} else if old.SRS {
		unset = append(unset, "local_recipient_maps", "transport_maps")
	}
	if c.MaxRecipients > 0 {
		kvs = append(kvs, "smtpd_recipient_limit="+strconv.Itoa(c.MaxRecipients))
	} else if old.MaxRecipients > 0 {
		unset = append(unset, "smtpd_recipient_limit")
	}
	// Left at Postfix's default unless a limit is on now or was set before.
	if c.SendLimitPerHour > 0 || c.SpamRcptPerHour > 0 || prev["smtpd_relay_restrictions"] != "" {
		kvs = append(kvs, "smtpd_relay_restrictions="+relay)
	}
	for _, kv := range append(kvs, []string{
		"smtpd_recipient_restrictions=" + smtpRestrictions(c),
		"default_rbl_reply=" + smtpRBLReply,
		"smtpd_policy_service_default_action=DUNNO", // the agent down must not refuse all mail
		"always_bcc=" + c.Archive,
	}...) {
		if out, err := exec.Command("postconf", "-e", kv).CombinedOutput(); err != nil {
			restore()
			return fmt.Errorf("postconf: %s", strings.TrimSpace(string(out)))
		}
	}
	for _, k := range unset {
		if prev[k] == "" {
			continue
		}
		if out, err := exec.Command("postconf", "-X", k).CombinedOutput(); err != nil {
			restore()
			return fmt.Errorf("postconf: %s", strings.TrimSpace(string(out)))
		}
	}
	if out, err := exec.Command("postfix", "check").CombinedOutput(); err != nil {
		restore()
		return fmt.Errorf("postfix check: %s", lastLines(string(out), 2))
	}
	raw, _ := json.Marshal(c)
	if err := writeFileAtomic(smtpChecksPath, raw, 0640); err != nil {
		restore()
		return err
	}
	if c.Greylisting {
		_ = os.WriteFile("/etc/otono/mail/greylist.enabled", []byte("1\n"), 0640)
	} else {
		_ = os.Remove("/etc/otono/mail/greylist.enabled")
	}
	// Postfix's own checks pass on things only a live smtpd notices: probe as smtpd would.
	failed := func(err error) error {
		restore()
		_ = writeFileAtomic(smtpChecksPath, mustJSON(old), 0640)
		_ = reloadPostfix()
		return err
	}
	if err := reloadPostfix(); err != nil {
		return failed(err)
	}
	if c.RejectHostname {
		if host, err := serverHostname(); err == nil {
			out, err := runFor(30*time.Second, "runuser", "-u", "postfix", "--", "postmap", "-q", host, "texthash:"+smtpHostnameMap)
			if err != nil || !strings.HasPrefix(strings.TrimSpace(out), "REJECT") {
				return failed(fmt.Errorf("Postfix cannot read %s, nothing changed: %s", smtpHostnameMap, lastLines(out, 2)))
			}
		}
	}
	if c.SRS {
		out, err := runFor(30*time.Second, "runuser", "-u", "postfix", "--", "postmap", "-q", "srs0=aaaaaa=aa=example.com=x@"+srsHost, "regexp:"+srsMap)
		if err != nil || strings.TrimSpace(out) != "OK" {
			return failed(fmt.Errorf("Postfix cannot read %s, nothing changed: %s", srsMap, lastLines(out, 2)))
		}
		out, err = runFor(30*time.Second, "runuser", "-u", "postfix", "--", "postmap", "-q", "srs0=aaaaaa=aa=example.com=x@"+srsHost, "regexp:"+srsTransport)
		if err != nil || strings.TrimSpace(out) != "otono-boxtrapper:" {
			return failed(fmt.Errorf("Postfix cannot read %s, nothing changed: %s", srsTransport, lastLines(out, 2)))
		}
	}
	if c.TLSAuthOnly {
		signIn, err := postconfValue("smtpd_sasl_auth_enable")
		if err == nil {
			err = probeSMTPAuthAfterTLS(signIn == "yes")
		}
		if err != nil {
			return failed(fmt.Errorf("port 25 check failed, nothing changed: %w", err))
		}
	}
	if !c.RejectHostname {
		_ = os.Remove(smtpHostnameMap) // no longer named in main.cf
	}
	if !c.SRS && !postfixNames(srsMap) && !postfixNames(srsTransport) {
		// the secret stays: addresses handed out before still verify if it comes back
		_ = os.Remove(srsMap)
		_ = os.Remove(srsTransport)
	}
	return nil
}

func mustJSON(v any) []byte {
	raw, _ := json.Marshal(v)
	return raw
}

// probeSMTPAuthAfterTLS checks what webmail and mail apps meet on 127.0.0.1:25: STARTTLS is
// offered, no AUTH before it, AUTH after it. Without signIn (no mail domain yet, so Postfix
// takes no passwords at all) AUTH is not expected after it.
func probeSMTPAuthAfterTLS(signIn bool) error {
	conn, err := net.DialTimeout("tcp", "127.0.0.1:25", 10*time.Second)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	cl, err := smtp.NewClient(conn, "localhost")
	if err != nil {
		conn.Close()
		return err
	}
	defer cl.Close()
	if err := cl.Hello("localhost"); err != nil {
		return err
	}
	if ok, _ := cl.Extension("STARTTLS"); !ok {
		return errors.New("no STARTTLS offered")
	}
	if ok, _ := cl.Extension("AUTH"); ok {
		return errors.New("AUTH still offered before TLS")
	}
	// Loopback only, and the certificate names the server: no name check.
	if err := cl.StartTLS(&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}); err != nil {
		return fmt.Errorf("STARTTLS: %w", err)
	}
	if ok, _ := cl.Extension("AUTH"); !ok && signIn {
		return errors.New("no AUTH offered after STARTTLS")
	}
	_ = cl.Quit()
	return nil
}

// roundcubeSMTPStartTLS points webmail's default 127.0.0.1:25 at STARTTLS. The peer name is
// not checked: the connection never leaves the loopback, and the certificate names the
// server, not 127.0.0.1. A smtp_host the admin changed is left as it is. It returns the undo.
func roundcubeSMTPStartTLS() (func(), error) {
	// The same lock as the sign-on setup, which also rewrites this file.
	mailSSOSetupMu.Lock()
	defer mailSSOSetupMu.Unlock()
	raw, err := os.ReadFile(roundcubeConf)
	if os.IsNotExist(err) {
		return nil, nil // no webmail on this server
	}
	if err != nil {
		return nil, err
	}
	text, changed := roundcubeStartTLSText(string(raw))
	if !changed {
		// Webmail must already use TLS, or it could no longer send.
		if !rcTLSHostRE.MatchString(text) {
			return nil, errors.New("webmail's smtp_host (" + roundcubeConf + ") is not 127.0.0.1:25 or a tls:// or ssl:// address; change it to tls://127.0.0.1:25 first")
		}
		return nil, nil
	}
	if err := writeKeepingOwner(roundcubeConf, []byte(text)); err != nil {
		return nil, err
	}
	undo := func() { _ = writeKeepingOwner(roundcubeConf, raw) }
	if out, err := runFor(time.Minute, "php", "-l", roundcubeConf); err != nil {
		undo()
		return nil, fmt.Errorf("Roundcube config check failed, change undone: %s", lastLines(out, 2))
	}
	return undo, nil
}

var (
	rcPlainSMTPRE = regexp.MustCompile(`(?m)^\$config\[['"]smtp_host['"]\]\s*=\s*['"]127\.0\.0\.1:25['"]\s*;[ \t\r]*$`)
	rcTLSHostRE   = regexp.MustCompile(`(?m)^\$config\[['"]smtp_host['"]\]\s*=\s*['"](tls|ssl)://`)
	rcConnOptsRE  = regexp.MustCompile(`(?m)^\$config\[['"]smtp_conn_options['"]\]`)
)

// roundcubeStartTLSText rewrites only the default plain smtp_host line.
func roundcubeStartTLSText(text string) (string, bool) {
	if !rcPlainSMTPRE.MatchString(text) {
		return text, false
	}
	text = rcPlainSMTPRE.ReplaceAllString(text, `$$config['smtp_host'] = 'tls://127.0.0.1:25';`)
	if !rcConnOptsRE.MatchString(text) {
		// Before a closing ?> if the file has one, so the line stays PHP.
		if i := strings.LastIndex(text, "?>"); i >= 0 && strings.TrimSpace(text[i+2:]) == "" {
			text = text[:i]
		}
		text = strings.TrimRight(text, "\n") + "\n// Otono Panel: STARTTLS on the loopback; the certificate names the server, not 127.0.0.1.\n" +
			"$config['smtp_conn_options'] = ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]];\n"
	}
	return text, true
}

// mailSMTPChecks: {action: status} or {action: save, greylisting, rbls, archive}.
func mailSMTPChecks(payload map[string]any) (map[string]any, error) {
	if str(payload, "action") == "save" {
		c := smtpChecks{Archive: str(payload, "archive")}
		c.Greylisting, _ = payload["greylisting"].(bool)
		c.SendLimitPerHour, c.SpamRcptPerHour = intValue(payload, "sendLimitPerHour", 0), intValue(payload, "spamRcptPerHour", 0)
		// Omitted (an older page or a script): keep Postfix's current value.
		if v, ok := payload["tlsAuthOnly"].(bool); ok {
			c.TLSAuthOnly = v
		} else {
			cur, err := postconfValue("smtpd_tls_auth_only")
			if err != nil {
				return nil, err
			}
			c.TLSAuthOnly = cur == "yes"
		}
		c.HELOChecks, _ = payload["heloChecks"].(bool)
		c.SlowFailures, _ = payload["slowFailures"].(bool)
		c.RejectHostname, _ = payload["rejectHostname"].(bool)
		if v, ok := payload["srs"].(bool); ok {
			c.SRS = v
		} else {
			c.SRS = loadSMTPChecks().SRS // omitted (an older page or a script): keep
		}
		if v, ok := payload["outgoingSpamScan"].(bool); ok {
			c.OutgoingSpamScan = v
		} else {
			c.OutgoingSpamScan = loadSMTPChecks().OutgoingSpamScan
		}
		if v, ok := payload["autoHold"].(bool); ok {
			c.AutoHold = v
		} else {
			c.AutoHold = loadSMTPChecks().AutoHold // omitted (an older page or a script): keep
		}
		if v, ok := payload["allowOtherSenders"].(bool); ok {
			c.AllowOtherSenders = v
		} else {
			c.AllowOtherSenders = loadSMTPChecks().AllowOtherSenders
		}
		c.MaxRecipients = intValue(payload, "maxRecipients", 0)
		if list, ok := payload["rbls"].([]any); ok {
			for _, v := range list {
				if s, ok := v.(string); ok {
					c.RBLs = append(c.RBLs, s)
				}
			}
		}
		if err := applySMTPChecks(c); err != nil {
			return nil, err
		}
	}
	c := loadSMTPChecks()
	if c.RBLs == nil {
		c.RBLs = []string{}
	}
	// TLS before passwords shows Postfix's own value: install.sh turns it on for new servers.
	authOnly, err := postconfValue("smtpd_tls_auth_only")
	if err != nil {
		return nil, err
	}
	return map[string]any{"greylisting": c.Greylisting, "rbls": c.RBLs, "archive": c.Archive, "sendLimitPerHour": c.SendLimitPerHour, "spamRcptPerHour": c.SpamRcptPerHour,
		"tlsAuthOnly": authOnly == "yes", "hostname": func() string { h, _ := serverHostname(); return h }(), "heloChecks": c.HELOChecks, "slowFailures": c.SlowFailures, "maxRecipients": c.MaxRecipients, "rejectHostname": c.RejectHostname,
		"srs": c.SRS, "outgoingSpamScan": c.OutgoingSpamScan, "autoHold": c.AutoHold, "allowOtherSenders": c.AllowOtherSenders, "known": []string{"zen.spamhaus.org", "bl.spamcop.net"}}, nil
}

// postfixNames reports whether main.cf still names path (a map must not go while it is used:
// smtpd would fail on every message).
func postfixNames(path string) bool {
	out, err := runFor(30*time.Second, "postconf", "-n")
	return err != nil || strings.Contains(out, path)
}
