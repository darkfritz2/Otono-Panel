package main

// The mail content filter and BoxTrapper.
//
// Postfix hands every message to the otono-mailfilter shim (master.cf, otono-boxtrapper),
// which sends the envelope and the message to mailFilter below. mailFilter decides per
// recipient: mailing list, diagnostic inbox, BoxTrapper verification, spam policy
// (mailscan.go), BoxTrapper challenge, or delivery.
//
// BoxTrapper (per domain, optional) holds mail from unknown senders and mails them a
// challenge. A reply from the same envelope sender releases the mail and puts the sender on
// the domain's whitelist.
//
//	/etc/otono/mail/boxtrapper/<domain>.enabled    BoxTrapper is on for the domain
//	/etc/otono/mail/boxtrapper/<domain>.whitelist  verified senders, one per line
//	/var/lib/otono/boxtrapper/<token>/             a held message: meta.json and message.eml

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// heldMessage is the meta.json of a message BoxTrapper holds until its sender answers
// the challenge.
type heldMessage struct {
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Domain    string `json:"domain"`
	Token     string `json:"token"`
	Created   string `json:"created"`
}

// boxtrapperDir holds one folder per held message, named by its token.
func boxtrapperDir() string { return "/var/lib/otono/boxtrapper" }

var boxtrapperConfDir = "/etc/otono/mail/boxtrapper" // a variable for the tests

func boxtrapperFlag(domain string) string  { return filepath.Join(boxtrapperConfDir, domain+".enabled") }
func boxtrapperEnabled(domain string) bool { return fileExists(boxtrapperFlag(domain)) }

// boxtrapperOn: at least one domain uses BoxTrapper.
func boxtrapperOn() bool {
	flags, _ := filepath.Glob(filepath.Join(boxtrapperConfDir, "*.enabled"))
	return len(flags) > 0
}

// junkMarkOn: something besides mail filtering marks mail for the Junk folder (X-Otono-Folder):
// mail by country, or BoxTrapper for a message whose sender cannot be challenged.
func junkMarkOn() bool { return mailCountryJunkOn() || boxtrapperOn() }

// setBoxtrapper turns BoxTrapper on or off for a domain, with the Junk rule it needs.
func setBoxtrapper(domain string, on bool) error {
	mailScanCfgMu.Lock()
	defer mailScanCfgMu.Unlock()
	if !on {
		if err := os.Remove(boxtrapperFlag(domain)); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := junkMarkSync(); err != nil { // BoxTrapper is off; a rule that stays does no harm
			log.Printf("boxtrapper: %v", err)
		}
		return nil
	}
	was := boxtrapperEnabled(domain)
	if err := os.MkdirAll(boxtrapperConfDir, 0750); err != nil {
		return err
	}
	if err := os.WriteFile(boxtrapperFlag(domain), []byte("1\n"), 0640); err != nil {
		return err
	}
	err := junkMarkSync()
	if err != nil && !was {
		_ = os.Remove(boxtrapperFlag(domain))
		if err := headerChecksSetup(loadScanConfig().Enabled); err != nil { // added before the rule that failed
			log.Printf("boxtrapper: header checks not put back: %v", err)
		}
	}
	return err
}

// junkMarkSync adds the Junk rule when it is needed and missing, and removes it when nothing
// needs it any more. The caller holds mailScanCfgMu.
func junkMarkSync() error {
	filtering := loadScanConfig().Enabled
	need, have := filtering || junkMarkOn(), fileExists(mailScanDovecot)
	if need && have {
		checks, err := postconfValue("header_checks")
		have = err == nil && strings.Contains(checks, mailScanHChecks)
	}
	if need == have {
		return nil
	}
	if err := headerChecksSetup(filtering); err != nil { // first: a sender must not set the mark
		return fmt.Errorf("postfix header checks: %w", err)
	}
	if err := junkFolderSetup(filtering); err != nil {
		return fmt.Errorf("junk folder: %w", err)
	}
	return nil
}

// upgradeBoxtrapperJunk adds the rule for domains that had BoxTrapper on before it needed one.
func upgradeBoxtrapperJunk() {
	if !boxtrapperOn() {
		return
	}
	mailScanCfgMu.Lock()
	defer mailScanCfgMu.Unlock()
	if err := junkMarkSync(); err != nil {
		log.Printf("boxtrapper: %v", err)
	}
}

// boxtrapperWhitelistPath: domain is validated by the callers (domainRE), so it is safe in a path.
func boxtrapperWhitelistPath(domain string) string {
	return filepath.Join(boxtrapperConfDir, domain+".whitelist")
}

// boxtrapperWhitelisted reports whether sender (an envelope address, any case) is on
// domain's whitelist.
func boxtrapperWhitelisted(domain, sender string) bool {
	raw, err := os.ReadFile(boxtrapperWhitelistPath(domain))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.EqualFold(strings.TrimSpace(line), sender) {
			return true
		}
	}
	return false
}

var boxtrapperWhitelistMu sync.Mutex

// boxtrapperWhitelistAdd adds sender to domain's whitelist unless it is there already. Several
// filter connections may verify senders of one domain at once.
func boxtrapperWhitelistAdd(domain, sender string) error {
	boxtrapperWhitelistMu.Lock()
	defer boxtrapperWhitelistMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(boxtrapperWhitelistPath(domain)), 0750); err != nil {
		return err
	}
	raw, err := readMailMap(boxtrapperWhitelistPath(domain))
	if err != nil {
		return err // not rewritten as one line: it holds every verified sender
	}
	for _, line := range strings.Split(raw, "\n") {
		if strings.EqualFold(strings.TrimSpace(line), sender) {
			return nil
		}
	}
	return writeFileAtomic(boxtrapperWhitelistPath(domain), []byte(raw+sender+"\n"), 0640)
}

// newToken returns 32 hex characters from the system's random source. If that source
// fails it falls back to the clock, which can be guessed.
func newToken() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

// envelopeLocalRE: what an envelope address may hold before the @. Wider than mailbox names
// (mailLocalRE): SRS and VERP senders carry "=", and lists use other atext characters.
var envelopeLocalRE = regexp.MustCompile(`^[a-z0-9!#$%&'*+/=?^_{|}~.-]{1,64}$`)

// validEnvelopeSender: local@domain with a host name as the domain.
func validEnvelopeSender(value string) bool {
	at := strings.LastIndex(value, "@")
	return at > 0 && envelopeLocalRE.MatchString(value[:at]) && domainRE.MatchString(value[at+1:])
}

// validEnvelopeRecipient also takes an address literal (user@[192.0.2.1], user@[ipv6:2001:db8::1]):
// refusing one bounced the mail.
func validEnvelopeRecipient(value string) bool {
	if validEnvelopeSender(value) {
		return true
	}
	at := strings.LastIndex(value, "@")
	if at <= 0 || !envelopeLocalRE.MatchString(value[:at]) {
		return false
	}
	lit := value[at+1:]
	if !strings.HasPrefix(lit, "[") || !strings.HasSuffix(lit, "]") {
		return false
	}
	ip, v6 := strings.CutPrefix(strings.ToLower(lit[1:len(lit)-1]), "ipv6:")
	addr, err := netip.ParseAddr(ip)
	return err == nil && addr.Zone() == "" && addr.Is6() == v6 && !addr.Is4In6()
}

// filterMessage does the work of the mail.filter op (mailFilter, mail_archive.go): one message for one recipient (Postfix calls the shim
// once per recipient). The reply's action says what was done with it. On an error the shim
// defers the message, or bounces it for the few errors it lists as permanent.
func filterMessage(payload map[string]any) (map[string]any, error) {
	sender := strings.ToLower(str(payload, "sender"))
	recipient := strings.ToLower(str(payload, "recipient"))
	message := str(payload, "message")
	// Newer shims send the raw bytes as base64: JSON strings would turn 8-bit text into U+FFFD.
	if b64 := str(payload, "messageB64"); b64 != "" {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, errors.New("invalid message encoding")
		}
		message = string(raw)
	}
	if len(sender) > 320 || len(recipient) > 320 {
		return nil, errors.New("invalid envelope address")
	}
	trusted := trustedReceived(payload)
	// pipe(8) passes the null sender (MAIL FROM:<>) as MAILER-DAEMON.
	if sender == "mailer-daemon" {
		sender = ""
	}
	// An empty sender is a bounce or delivery report (MAIL FROM:<>); those must be delivered too.
	// Any other sender is taken as it is (quoted local part, UTF-8, "_" in the domain): refusing
	// one bounced its mail. Only what would break out of MAIL FROM:<...> is refused.
	if strings.ContainsAny(sender, "<>") || strings.ContainsFunc(sender, unicode.IsControl) {
		return nil, errors.New("invalid envelope sender")
	}
	// An account whose outgoing mail is held: kept until an admin releases or discards it.
	if held, err := outholdKeep(payload, sender, recipient, message); err != nil {
		return nil, err
	} else if held {
		return map[string]any{"action": "held-outgoing"}, nil
	}
	// A sender address at another account's domain: kept for an admin (mail_owners.go).
	if kept, err := otherSenderKeep(payload, sender, recipient, message); err != nil {
		return nil, err
	} else if kept {
		return map[string]any{"action": "held-outgoing", "reason": "sender of another account"}, nil
	}
	// A local program over the hourly limit: its mail is kept for an admin (Outgoing mail)
	// instead of waiting in the Postfix queue, where a script sending thousands of messages
	// would slow every other account's mail.
	if account, over, spammer := localSendLimit(payload, message, recipient, time.Now()); over != "" || spammer {
		if spammer {
			autoHold(account, "", fmt.Sprintf("its programs mailed over %d different recipients this hour", sendLimitConfig().SpamRcptPerHour))
		}
		if over != "" {
			autoHold(account, "", over)
			if !validEnvelopeRecipient(recipient) {
				return nil, errors.New("invalid envelope recipient")
			}
			outholdMu.Lock()
			err := outholdSpoolOrDrop(account, sender, recipient, message, "over the hourly send limit")
			outholdMu.Unlock()
			if err != nil {
				return nil, err
			}
			return map[string]any{"action": "held-outgoing", "reason": "hourly limit"}, nil
		}
		// Held just now: this message is kept like the rest.
		if held, err := outholdKeep(payload, sender, recipient, message); err != nil {
			return nil, err
		} else if held {
			return map[string]any{"action": "held-outgoing"}, nil
		}
	}
	// A bounce to an SRS address this server handed out: back to the original sender. Only
	// bounces (null sender) go back, so a valid address cannot carry other mail to whoever
	// it names. Anything else, or a forged or expired address, is dropped, never bounced.
	if host, err := serverHostname(); err == nil && strings.HasSuffix(recipient, "@"+strings.ToLower(host)) {
		if orig, isSRS, err := srsReverse(srsKey(), recipient, time.Now()); isSRS {
			if err == nil && sender != "" {
				err = errors.New("not a bounce")
			}
			if err != nil || !validEnvelopeRecipient(orig) {
				log.Printf("srs: %s dropped: %v", recipient, err)
				return map[string]any{"action": "discarded", "reason": "invalid SRS address"}, nil
			}
			if err := reinject(sender, orig, message); err != nil {
				return nil, err
			}
			return map[string]any{"action": "srs-returned"}, nil
		}
	}
	// A pipe forwarder's local alias (mail_pipe.go): Postfix already rewrote the forwarder
	// address to it, and its local(8) runs the script once the message is back. Mail sent
	// straight to the alias must get no further than mail to the forwarder would: the
	// forwarder's domain decides suspension and the spam policy.
	if pipeAliasRE.MatchString(recipient) {
		source := pipeSource(recipient)
		sourceDomain := source[strings.LastIndex(source, "@")+1:]
		if source == "" || mailDomainSuspended(sourceDomain) {
			return map[string]any{"action": "discarded", "reason": "no active pipe forwarder"}, nil
		}
		filtered, scanResult, scanDone := mailScanFilter(sender, source, sourceDomain, message, trusted, false)
		if scanDone {
			return scanResult, nil
		}
		if err := reinject(sender, recipient, filtered); err != nil {
			return nil, err
		}
		return map[string]any{"action": "piped"}, nil
	}
	rcptDomain := recipient[strings.LastIndex(recipient, "@")+1:]
	suspended := mailDomainSuspended(rcptDomain)
	// An address Postfix pinned to itself while its domain was suspended (mail_suspend.go) and
	// that its forwarder or catch-all would rewrite now: back through Postfix, once. Not an address
	// that is a destination of its own forwarder: this is the mailbox's copy, the others have theirs.
	// shortcut: such mail pinned in a suspension and filtered after it stays in the mailbox only; mark
	// pinned mail in the queue when forwarders must get that too.
	if !suspended && !strings.Contains(headerBlock(message), resubmitHeader) && aliasExpands(recipient) && !aliasKeepsCopy(recipient) {
		if err := resubmit(sender, recipient, message); err != nil {
			return nil, err
		}
		return map[string]any{"action": "resubmitted"}, nil
	}
	// A suspended domain's list does not distribute: its mail is kept (deliverLocal).
	if list := loadMailList(recipient); list != nil && !suspended {
		// The spam policy of the list's domain first: the copies leave through sendmail, unscanned.
		filtered, scanResult, scanDone := mailScanFilter(sender, recipient, recipient[strings.LastIndex(recipient, "@")+1:], message, trusted, true)
		if scanDone {
			return scanResult, nil
		}
		return handleListMessage(list, sender, filtered)
	}
	if list := listForBounce(recipient); list != nil {
		// Bounces and auto-replies to list copies: the owner deals with them. Filtered first:
		// anyone can write to this address, and the owner may be on another server.
		filtered, scanResult, scanDone := mailScanFilter(sender, recipient, recipient[strings.LastIndex(recipient, "@")+1:], message, trusted, true)
		if scanDone {
			return scanResult, nil
		}
		if err := reinject("", list.Owner, filtered); err != nil {
			return nil, err
		}
		return map[string]any{"action": "bounce-to-owner"}, nil
	}
	parts := strings.SplitN(recipient, "@", 2)
	if len(parts) != 2 || !validEnvelopeRecipient(recipient) {
		return nil, errors.New("invalid envelope recipient")
	}
	local, domain := parts[0], parts[1]
	if strings.HasPrefix(local, "dt-") { // the diagnostic inbox (mail_diagnose.go)
		if result, ok := diagCapture(strings.TrimPrefix(local, "dt-"), recipient, sender, message); ok {
			return result, nil
		}
	}
	if local == dmarcLocal && dmarcCapture(domain, message) { // mail_dmarc_reports.go
		return map[string]any{"action": "dmarc-report"}, nil
	}
	// A reply to a challenge (its Reply-To is boxtrapper+<token>@domain).
	if strings.HasPrefix(local, "boxtrapper+") {
		token := strings.TrimPrefix(local, "boxtrapper+")
		if err := boxtrapperVerify(token, sender); err != nil {
			return nil, err
		}
		return map[string]any{"action": "verified"}, nil
	}
	// Mail filtering (mailscan.go): log, then quarantine, delete or mark for Junk per the domain's policy.
	filtered, scanResult, scanDone := mailScanFilter(sender, recipient, domain, message, trusted, false)
	if scanDone {
		return scanResult, nil
	}
	message = filtered
	if mailRoutingMode(domain) == "local" && hostedLocally(domain) && !strings.HasPrefix(message, mailScanFolderH+": Junk\n") && local != "postmaster" && mailCountryJunk(payload) {
		message = mailScanFolderH + ": Junk\n" + message
	}
	// Mail filed as spam gets no challenge: its sender is most likely forged (backscatter).
	junk := strings.HasPrefix(message, mailScanFolderH+": Junk\n")
	if validEnvelopeSender(sender) && !junk && mailRoutingMode(domain) == "local" && boxtrapperEnabled(domain) && !boxtrapperWhitelisted(domain, sender) && !strings.HasPrefix(sender, "boxtrapper@") {
		if !boxtrapperRoom(domain) {
			// Too many unanswered challenges (a flood from forged senders): no more of them, and
			// no more disk. Nothing is lost: the message goes to the mailbox's Junk folder.
			if err := deliverLocal(sender, recipient, mailScanFolderH+": Junk\n"+message); err != nil {
				return nil, fmt.Errorf("delivery to Junk: %w", err)
			}
			return map[string]any{"action": "delivered-junk"}, nil
		}
		token := newToken()
		if err := boxtrapperHold(token, sender, recipient, domain, message); err != nil {
			return nil, err
		}
		if err := boxtrapperChallenge(sender, recipient, domain, token); err != nil {
			// The sender's address may not exist (a web form's). Nobody can answer then: to Junk,
			// and no held copy stays, or every retry of Postfix would add one.
			log.Printf("boxtrapper: challenge to %s: %v", sender, err)
			_ = os.RemoveAll(filepath.Join(boxtrapperDir(), token))
			if err := deliverLocal(sender, recipient, mailScanFolderH+": Junk\n"+message); err != nil {
				return nil, fmt.Errorf("delivery to Junk: %w", err)
			}
			return map[string]any{"action": "delivered-junk"}, nil
		}
		return map[string]any{"action": "challenged", "token": token}, nil
	}
	// A remote or backup-MX domain may still have mailboxes here; its mail must go to the MX.
	if mailRoutingMode(domain) == "local" && !strings.HasPrefix(domain, "[") {
		err := deliverLocal(sender, recipient, message)
		if err == nil {
			return map[string]any{"action": "delivered"}, nil
		}
		// Through Postfix the Junk mark is dropped (header_checks): retry later instead.
		if junk {
			return nil, fmt.Errorf("delivery to Junk: %w", err)
		}
	}
	// Leaving for another server: spam sent from here is kept (mail_outhold.go).
	if !hostedLocally(domain) {
		if kept, err := outspamKeep(payload, sender, recipient, message); err != nil {
			return nil, err
		} else if kept {
			return map[string]any{"action": "held-spam"}, nil
		}
	}
	// Leaving as a forward: an SRS sender, so SPF at the next server passes.
	if srsForwardApplies(payload, sender, domain) {
		if host, err := serverHostname(); err == nil {
			sender = srsForward(srsKey(), host, sender, time.Now())
		}
	}
	if err := reinject(sender, recipient, message); err != nil {
		return nil, err
	}
	return map[string]any{"action": "delivered"}, nil
}

const (
	boxtrapperDays = 14  // held mail without an answer is removed after this
	boxtrapperMax  = 500 // messages held per domain
)

// boxtrapperHeld counts each domain's held messages: as of the last boxtrapperPrune, plus
// those held since. Verified ones leave the count at the next prune.
var (
	boxtrapperMu   sync.Mutex
	boxtrapperHeld map[string]int
)

// boxtrapperRoom takes a place for one more held message of domain, or reports that it has
// none left.
func boxtrapperRoom(domain string) bool {
	boxtrapperMu.Lock()
	defer boxtrapperMu.Unlock()
	if boxtrapperHeld == nil {
		boxtrapperHeld = boxtrapperPrune(boxtrapperDir(), time.Now())
	}
	if boxtrapperHeld[domain] >= boxtrapperMax {
		return false
	}
	boxtrapperHeld[domain]++
	return true
}

// boxtrapperPrune removes the messages held in dir for more than boxtrapperDays and counts
// the rest per domain.
func boxtrapperPrune(dir string, now time.Time) map[string]int {
	held := map[string]int{}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !e.IsDir() || !boxtrapperTokenRE.MatchString(e.Name()) {
			continue
		}
		if now.Sub(info.ModTime()) > boxtrapperDays*24*time.Hour {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
			continue
		}
		var meta heldMessage
		if raw, err := readNoFollow(filepath.Join(dir, e.Name(), "meta.json")); err == nil && json.Unmarshal(raw, &meta) == nil {
			held[meta.Domain]++
		}
	}
	return held
}

// boxtrapperHold stores a message until its sender is verified.
func boxtrapperHold(token, sender, recipient, domain, message string) error {
	dir := filepath.Join(boxtrapperDir(), token)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	meta, _ := json.Marshal(heldMessage{Sender: sender, Recipient: recipient, Domain: domain, Token: token, Created: time.Now().UTC().Format(time.RFC3339)})
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), meta, 0600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "message.eml"), []byte(message), 0600)
}

// boxtrapperTokenRE matches newToken output. The token comes from the recipient address,
// which any local user can send to the filter, so it must never carry a path.
var boxtrapperTokenRE = regexp.MustCompile(`^[0-9a-f]{16,32}$`)

// boxtrapperVerify handles a reply to a challenge. The token names the held message, and the
// envelope sender must be the one that was challenged. The sender goes on the whitelist,
// then the held message is delivered and removed.
func boxtrapperVerify(token, sender string) error {
	if !boxtrapperTokenRE.MatchString(token) {
		return errors.New("unknown verification token")
	}
	dir := filepath.Join(boxtrapperDir(), token)
	raw, err := readNoFollow(filepath.Join(dir, "meta.json"))
	if err != nil || raw == nil {
		return errors.New("unknown verification token")
	}
	var meta heldMessage
	if err := json.Unmarshal(raw, &meta); err != nil {
		return err
	}
	if meta.Token != token || !domainRE.MatchString(meta.Domain) || !validMailAddress(meta.Recipient) {
		return errors.New("invalid held message")
	}
	if !strings.EqualFold(meta.Sender, sender) {
		return errors.New("verification sender mismatch")
	}
	if err := boxtrapperWhitelistAdd(meta.Domain, sender); err != nil {
		return err
	}
	message, err := readNoFollow(filepath.Join(dir, "message.eml"))
	if err != nil {
		return err
	}
	if message == nil {
		return errors.New("held message missing")
	}
	if mailRoutingMode(meta.Domain) != "local" || deliverLocal(meta.Sender, meta.Recipient, string(message)) != nil {
		if err := reinject(meta.Sender, meta.Recipient, string(message)); err != nil {
			return err
		}
	}
	mailArchiveCopy(nil, meta.Sender, meta.Recipient, string(message))
	_ = os.RemoveAll(dir)
	return nil
}

// boxtrapperChallenge mails the challenge to the envelope sender. It is sent as
// boxtrapper@domain: mailFilter never challenges a sender that starts with boxtrapper@,
// so two servers with BoxTrapper do not challenge each other for ever.
func boxtrapperChallenge(sender, recipient, domain, token string) error {
	from := "boxtrapper@" + domain
	reply := "boxtrapper+" + token + "@" + domain
	subject := "Verify your message to " + recipient
	body := "Your message to " + recipient + " is being held by BoxTrapper.\r\n\r\n" +
		"Reply to this message from the same address to verify and release it.\r\n\r\n" +
		"Verification address: " + reply + "\r\n"
	message := "From: " + from + "\r\nTo: " + sender + "\r\nReply-To: " + reply + "\r\n" +
		"Subject: " + subject + "\r\nDate: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + body
	return reinject(from, sender, message)
}

// deliverLocal hands the message to Dovecot over LMTP for one recipient; the mailbox's
// Sieve filters and quota apply. An error means Dovecot did not take it.
func deliverLocal(sender, recipient, message string) error {
	// A suspended account's home is closed: its mail waits in the spool (mail_suspend.go).
	if held, err := suspendSpool(sender, recipient, message); held {
		return err
	}
	conn, err := net.DialTimeout("unix", "/var/spool/postfix/private/dovecot-lmtp", 10*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	reader := bufio.NewReader(conn)
	read := func() error {
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		if len(line) < 3 || line[0] != '2' {
			return fmt.Errorf("lmtp: %s", strings.TrimSpace(line))
		}
		return nil
	}
	if err := read(); err != nil {
		return err
	}
	write := func(value string) error { _, err := io.WriteString(conn, value+"\r\n"); return err }
	if err := write("LHLO otono"); err != nil {
		return err
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		if len(line) >= 4 && line[3] == ' ' {
			break
		}
	}
	if err := write("MAIL FROM:<" + sender + ">"); err != nil {
		return err
	}
	if err := read(); err != nil {
		return err
	}
	if err := write("RCPT TO:<" + recipient + ">"); err != nil {
		return err
	}
	if err := read(); err != nil {
		return err
	}
	if err := write("DATA"); err != nil {
		return err
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	if len(line) < 1 || line[0] != '3' {
		return fmt.Errorf("lmtp data: %s", strings.TrimSpace(line))
	}
	if _, err := io.WriteString(conn, smtpData(message)); err != nil {
		return err
	}
	if err := read(); err != nil {
		return err
	}
	_ = write("QUIT")
	return nil
}

// smtpData is message as SMTP/LMTP DATA: CRLF lines, a leading dot doubled (RFC 5321 4.5.2),
// and the closing dot. Without the doubling a line "." in the body ends the message and the
// rest is read as commands (a second message, unfiltered).
func smtpData(message string) string {
	lines := strings.Split(strings.ReplaceAll(message, "\r\n", "\n"), "\n")
	if n := len(lines); n > 1 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	for i, line := range lines {
		if strings.HasPrefix(line, ".") {
			lines[i] = "." + line
		}
	}
	return strings.Join(lines, "\r\n") + "\r\n.\r\n"
}

// reinjectSock: Postfix's smtpd for mail the panel puts back (master.cf otono-reinject). A socket
// in private/ (postfix, 0700): only root and Postfix reach it, so no local user can skip scanning.
const reinjectSock = "/var/spool/postfix/private/otono-reinject"

// reinject gives the message back to Postfix through reinjectSock, for recipients Dovecot
// does not hold (aliases, other servers). That service has no content filter, so the message
// does not come back to mailFilter.
func reinject(sender, recipient, message string) error {
	// Reinjected mail goes straight to Dovecot, so a suspended domain's is kept here too.
	if held, err := suspendSpool(sender, recipient, message); held {
		return err
	}
	conn, err := net.DialTimeout("unix", reinjectSock, 10*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	reader := bufio.NewReader(conn)
	read := func() (string, error) { return reader.ReadString('\n') }
	if _, err := read(); err != nil {
		return err
	}
	write := func(value string) error { _, err := io.WriteString(conn, value+"\r\n"); return err }
	_ = write("EHLO otono")
	for {
		line, err := read()
		if err != nil {
			return err
		}
		if len(line) >= 4 && line[3] == ' ' {
			break
		}
	}
	step := func(cmd string) error {
		if err := write(cmd); err != nil {
			return err
		}
		line, err := read()
		if err != nil {
			return err
		}
		if len(line) < 1 || line[0] != '2' {
			return fmt.Errorf("reinject: %s", strings.TrimSpace(line))
		}
		return nil
	}
	if err := step("MAIL FROM:<" + sender + ">"); err != nil {
		return err
	}
	if err := step("RCPT TO:<" + recipient + ">"); err != nil {
		return err
	}
	if err := write("DATA"); err != nil {
		return err
	}
	if line, err := read(); err != nil {
		return err
	} else if len(line) < 1 || line[0] != '3' {
		return fmt.Errorf("reinject: %s", strings.TrimSpace(line))
	}
	// A large message through the milters can take longer than the first 30 s; a timeout after the
	// final dot would make Postfix retry an already queued message.
	_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
	if _, err := io.WriteString(conn, smtpData(message)); err != nil {
		return err
	}
	line, err := read()
	if err != nil {
		return err
	}
	if len(line) < 1 || line[0] != '2' {
		return fmt.Errorf("reinject: %s", strings.TrimSpace(line))
	}
	_ = write("QUIT")
	return nil
}

// trustedClientRE: what Postfix passes for the client (an address, a host name, a login).
var trustedClientRE = regexp.MustCompile(`^[A-Za-z0-9.:_@+=/-]{0,255}$`)

// trustedReceived builds a Received-style line ("from HELO (NAME [IP]) ... with ESMTPSA")
// from the client facts Postfix itself gave the pipe (${client_address}, ${client_helo},
// ${client_hostname}, ${sasl_username}), so the scanner, the ban counter and the sender
// checks never read them from a header a sender could shape. "" when the shim is older or
// the mail did not come over SMTP (local submission): the header is read then.
func trustedReceived(payload map[string]any) string {
	client, ok := payload["client"].(map[string]any)
	if !ok {
		return ""
	}
	clean := func(key, fallback string) string {
		v := str(client, key)
		if v == "" || !trustedClientRE.MatchString(v) {
			return fallback
		}
		return v
	}
	ip := clean("address", "")
	if net.ParseIP(ip) == nil {
		return ""
	}
	with := "ESMTP"
	if str(client, "sasl") != "" {
		with = "ESMTPSA"
	}
	return "from " + clean("helo", "unknown") + " (" + clean("hostname", "unknown") + " [" + ip + "]) by otono with " + with + " id trusted"
}

// pickupUID reads the uid Postfix's pickup wrote in the topmost Received line.
func pickupUID(message string) (int, bool) {
	_, received := scanHeaders(message)
	if len(received) == 0 {
		return 0, false
	}
	m := pickupUIDRE.FindStringSubmatch(received[0])
	if m == nil {
		return 0, false
	}
	uid, err := strconv.Atoi(m[1])
	return uid, err == nil
}

// pickupUIDRE reads the uid from the Received line Postfix's pickup writes for mail handed
// to sendmail on this server: "(Postfix, from userid 1001)".
var pickupUIDRE = regexp.MustCompile(`\(Postfix, from userid (\d{1,10})\)`)

// localSendLimit counts mail that programs on this server hand to sendmail (PHP mail(),
// cron) against the account's hourly limit (sendLimitOf) and the spammer threshold: that
// mail never meets smtpd's policy service. It returns the account, why it is over the
// limit ("" when not) and whether it is over the spammer threshold.
// Only mail without an SMTP client counts (the shim passes client= empty for pickup); the
// uid comes from the topmost Received line, which Postfix itself adds.
func localSendLimit(payload map[string]any, message, recipient string, now time.Time) (account, over string, spammer bool) {
	client, ok := payload["client"].(map[string]any)
	if !ok || str(client, "address") != "" {
		return "", "", false // an older shim, or mail that came over SMTP
	}
	account = pickupAccount(message)
	if account == "" {
		return "", "", false
	}
	c := sendLimitConfig()
	limit := sendLimitOf(account, c.SendLimitPerHour)
	if limit <= 0 && c.SpamRcptPerHour <= 0 {
		return "", "", false
	}
	key := "local:" + account
	if sendCounts.count(now, key, key, strings.ToLower(recipient), 1, limit, c.SpamRcptPerHour) {
		over = fmt.Sprintf("its programs reached the limit of %d messages per hour", limit)
	}
	return account, over, sendCounts.spammer(key, c.SpamRcptPerHour)
}

// pickupAccount names the panel account whose user handed a message to sendmail, from the
// topmost Received line, which Postfix's pickup itself writes; "" for anything else.
func pickupAccount(message string) string {
	uid, ok := pickupUID(message)
	if !ok {
		return ""
	}
	// Not root and system services (the panel's own notices, released held mail). Panel accounts only: system users (and vmail, which ran Sieve for every domain on
	// older layouts) are not one tenant's mail. Dovecot now runs Sieve redirects and
	// vacation replies as the account, so those count as the account's mail.
	return panelAccountOf(uid)
}
