package main

// Outgoing mail hold of one account (mail.outhold). What the account sends, over SMTP with
// one of its mailboxes or through sendmail as its user (PHP mail(), cron, Sieve redirects
// and vacation replies, which Dovecot runs as the account), is kept in a root-only spool
// instead of leaving. Releasing the hold hands that mail to Postfix's sendmail as root: the
// hold does not match root, so it leaves signed (DKIM) and routed as usual, but as root it is
// not counted against the hourly limit nor scored by the outgoing spam scan: review the
// list (filter, delete) before a release. Mail from outside to the account is not touched.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/mail"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	outholdDir = "/var/lib/otono/outhold" // held/<user>: the hold (JSON); spool/<user>/: its mail
	// One account's kept mail is capped so a spam run cannot fill /var/lib. Past it mail is
	// dropped and counted (outholdDropped), never deferred: deferred mail would fill the
	// Postfix queue and delay every other account's mail, which the hold is there to prevent.
	outholdMax      = 10000
	outholdMaxBytes = 2 << 30
)

var (
	outholdMu sync.Mutex
	// outholdUse caches each account's kept messages and bytes (read once from the spool), so
	// a message does not list the whole spool under the lock.
	outholdUse = map[string]*outholdCount{}
	// outholdBusy marks a release in progress; cancel is set when the account is terminated.
	outholdBusy = map[string]*outholdRun{}
	// outholdDropped counts mail dropped because an account's kept mail was full.
	// shortcut: in memory, reset when the agent restarts; the log keeps each drop.
	outholdDropped = map[string]int{}
)

type outholdCount struct{ n, bytes int64 }
type outholdRun struct{ cancel bool }

func outholdMarker(user string) string   { return filepath.Join(outholdDir, "held", user) }
func outholdSpoolDir(user string) string { return filepath.Join(outholdDir, "spool", user) }

// outholdState is the marker file: when the hold started and the account's mail domains,
// for mail that no login or user id ties to the account.
type outholdState struct {
	Since   string   `json:"since"`
	Domains []string `json:"domains"`
	Auto    bool     `json:"auto,omitempty"`   // held by the panel itself (mail_outhold_auto.go)
	Reason  string   `json:"reason,omitempty"` // why it was held automatically
}

// outholdMeta sits next to each kept message so the listing never reads whole messages.
type outholdMeta struct {
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Subject   string `json:"subject"`
	Reason    string `json:"reason,omitempty"` // why it was kept when the hold is off (outgoing spam)
}

// panelAccount checks that name is a panel account (not vmail or another system user).
func panelAccount(name string) bool {
	if !usernameRE.MatchString(name) {
		return false
	}
	_, err := os.Stat(filepath.Join("/etc/otono/accounts", name))
	return err == nil
}

// outholdLoad reads every hold; nil (the usual case) costs one small directory read.
func outholdLoad() map[string]outholdState {
	entries, err := os.ReadDir(filepath.Join(outholdDir, "held"))
	if err != nil {
		return nil
	}
	holds := map[string]outholdState{}
	for _, e := range entries {
		if e.IsDir() || !usernameRE.MatchString(e.Name()) {
			continue
		}
		var st outholdState
		raw, err := os.ReadFile(outholdMarker(e.Name()))
		if err != nil || json.Unmarshal(raw, &st) != nil {
			st = outholdState{} // still held, by login and user id only
		}
		holds[e.Name()] = st
	}
	return holds
}

// outholdAccount names the held account a message comes from, or "".
//   - SMTP login: the mailbox's account (by its uid), else the login's domain.
//   - sendmail (no client address): the user Postfix's pickup names, else the sender's domain.
//   - SMTP without a login from this server's own addresses (a script talking to
//     127.0.0.1:25): the envelope sender's domain. The domain match is a fallback: a script
//     can forge the sender, but mail claiming a held domain from this server is held too.
//
// A held mailbox (boxes) is matched by its SMTP login only. Mail from other servers without
// a login is never held.
func outholdAccount(holds map[string]outholdState, boxes map[string]boxHold, payload map[string]any, sender, message string) string {
	client, ok := payload["client"].(map[string]any)
	if !ok || len(holds) == 0 && len(boxes) == 0 {
		return ""
	}
	if login := strings.ToLower(str(client, "sasl")); login != "" {
		if h, held := boxes[login]; held {
			return h.Account // checked to be the mailbox's account when the hold was made
		}
	}
	if len(holds) == 0 {
		return ""
	}
	byDomain := func(address string) string {
		domain := strings.ToLower(address[strings.LastIndex(address, "@")+1:])
		for account, st := range holds {
			for _, d := range st.Domains {
				if strings.EqualFold(d, domain) {
					return account
				}
			}
		}
		return ""
	}
	if login := strings.ToLower(str(client, "sasl")); login != "" {
		if a := mailboxAccount(login); a != "" {
			if _, held := holds[a]; held {
				return a
			}
			return ""
		}
		return byDomain(login) // a mailbox delivered as vmail (older layouts)
	}
	ip := str(client, "address")
	if ip == "" {
		if a := pickupAccount(message); a != "" {
			if _, held := holds[a]; held {
				return a
			}
			return ""
		}
		if uid, ok := pickupUID(message); ok && uid < 1000 {
			return "" // root and system services: the panel's notices, released mail
		}
	}
	if sender != "" && localOrigin(ip) {
		return byDomain(sender)
	}
	return ""
}

// mailboxAccount maps a mailbox login to its account by the uid in otono-users ("" for a
// mailbox delivered as vmail).
func mailboxAccount(login string) string {
	if !strings.Contains(login, "@") || strings.ContainsAny(login, ":\r\n ") {
		return ""
	}
	raw, _ := os.ReadFile(dovecotUsersFile)
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 || strings.ToLower(f[0]) != login {
			continue
		}
		if a, err := user.LookupId(f[2]); err == nil && panelAccount(a.Username) {
			return a.Username
		}
		return ""
	}
	return ""
}

// outholdKeep spools a message when its sender account's outgoing mail is held. An error
// defers the message (Postfix retries); it is never lost.
func outholdKeep(payload map[string]any, sender, recipient, message string) (bool, error) {
	holds, boxes := outholdLoad(), boxHolds()
	account := outholdAccount(holds, boxes, payload, sender, message)
	if account == "" {
		return false, nil
	}
	if !validEnvelopeRecipient(recipient) {
		return true, errors.New("invalid envelope recipient") // never releasable: refuse now
	}
	outholdMu.Lock()
	defer outholdMu.Unlock()
	_, err := os.Stat(outholdMarker(account))
	client, _ := payload["client"].(map[string]any)
	if login := strings.ToLower(str(client, "sasl")); err != nil && validMailAddress(login) {
		_, err = os.Stat(boxMarker(login))
	}
	if err != nil {
		return false, nil // released meanwhile
	}
	// Matched by the sender's domain only (local SMTP without a login, or a program of no
	// panel account): anyone on this server can claim that sender, so the list says so and
	// the admin can delete such mail by filter before a release.
	reason := ""
	if str(client, "sasl") == "" && pickupAccount(message) == "" {
		reason = "unproven sender (local, no login)"
	}
	return true, outholdSpoolOrDrop(account, sender, recipient, message, reason)
}

// outholdSpoolOrDrop keeps a message, or drops and counts it when the account's kept mail is
// full (outholdMu held).
func outholdSpoolOrDrop(account, sender, recipient, message, reason string) error {
	if outholdFull(account, len(message)) {
		outholdDropped[account]++
		log.Printf("outgoing mail of %s from %s to %s: dropped, its kept mail is full", account, sender, recipient)
		return nil
	}
	_, err := outholdSpool(account, sender, recipient, message, reason)
	return err
}

// outholdFull: the account's kept mail cannot take a message of size bytes (outholdMu held).
func outholdFull(account string, size int) bool {
	use := outholdUsage(account)
	return use.n >= outholdMax || use.bytes+int64(size) > outholdMaxBytes
}

// outholdSpool keeps one message in the account's spool (outholdMu held) and returns its
// path.
func outholdSpool(account, sender, recipient, message, reason string) (string, error) {
	use := outholdUsage(account)
	if outholdFull(account, len(message)) {
		return "", fmt.Errorf("the kept mail of %s is full (%d messages)", account, use.n)
	}
	path, err := writeSpooled(outholdSpoolDir(account), sender, recipient, message)
	if err != nil {
		return "", err
	}
	use.n++
	use.bytes += int64(len(message))
	meta := outholdMeta{Sender: sender, Recipient: recipient, Reason: reason}
	if msg, err := mail.ReadMessage(strings.NewReader(headerBlock(message) + "\r\n")); err == nil {
		meta.Subject = msg.Header.Get("Subject")
	}
	raw, _ := json.Marshal(meta)
	if err := writeFileAtomic(strings.TrimSuffix(path, ".json")+".meta", raw, 0600); err != nil {
		log.Printf("outgoing hold %s: listing entry: %v", account, err) // still kept and sent on release
	}
	return path, nil
}

// outspamKeep scores mail that leaves this server for another one and was sent from here
// (a login, a local address or a local program, not root). Spam from a login or an account's
// program is kept in that account's spool, listed with its score, without holding the
// account: an admin releases or discards it in the Outgoing mail dialog. Released mail is
// sent as root, so it is not scored again. Spam is dropped (logged), never deferred, when:
//   - it came over SMTP from a local address without a login: the sender is unproven, so
//     keeping it would fill another account's list with mail it never sent;
//   - it was already marked spam on the way in (a Sieve or .forward redirect of incoming
//     spam: the account did not write it);
//   - the account's kept mail is full: deferring would grow the queue and bounce to a
//     sender that is likely forged.
//
// shortcut: scored once per recipient (the filter runs per recipient); cache by message hash
// if spamd load matters. A message over 5 MB is not scored (spamc -s) and leaves.
func outspamKeep(payload map[string]any, sender, recipient, message string) (bool, error) {
	if sender == "" || !loadSMTPChecks().OutgoingSpamScan {
		return false, nil
	}
	client, _ := payload["client"].(map[string]any)
	login, ip := strings.ToLower(str(client, "sasl")), str(client, "address")
	account := ""
	switch {
	case login != "":
		if account = mailboxAccount(login); account == "" {
			account = domainAccount(login)
		}
	case ip == "":
		if uid, ok := pickupUID(message); ok && uid < 1000 {
			return false, nil // root and system services: the panel's notices, released mail
		}
		account = pickupAccount(message)
		if account == "" {
			return false, nil // not a panel account's program: nobody to keep it for
		}
	case localOrigin(ip):
		// no login: dropped below if spam
	default:
		return false, nil // from another server: a forward, scored on the way in
	}
	if login != "" && account == "" {
		return false, nil
	}
	score, threshold, ok := spamCheck(message)
	if !ok || score < threshold {
		return false, nil
	}
	drop := func(why string) (bool, error) {
		log.Printf("outgoing spam %.1f from %s (%s) to %s: dropped, %s", score, sender, account, recipient, why)
		outspamNote(account, login, false)
		return true, nil
	}
	if account == "" {
		return drop("sent from a local address without a login")
	}
	if markedSpamInbound(message) {
		return drop("a redirect of mail marked spam on the way in")
	}
	outholdMu.Lock()
	if outholdFull(account, len(message)) {
		outholdDropped[account]++
		outholdMu.Unlock()
		return drop("the account's kept mail is full")
	}
	log.Printf("outgoing spam %.1f from %s (%s) to %s: kept", score, sender, account, recipient)
	_, err := outholdSpool(account, sender, recipient, message, fmt.Sprintf("spam score %.1f", score))
	outholdMu.Unlock()
	if err != nil {
		return true, err
	}
	outspamNote(account, login, true)
	return true, nil
}

// outspamSeen counts this hour's caught outgoing spam per account for the admin's mail
// alerts (outspamAlerts): one notice per hour while spam keeps coming, cleared after it.
var outspamSeen struct {
	sync.Mutex
	hour      int64
	byAccount map[string]*[2]int // kept, dropped
}

func outspamNote(account, login string, kept bool) {
	if account == "" {
		account = "(local address, no login)"
	}
	hold := false
	defer func() {
		// After outspamSeen is unlocked (defers run last-in first-out); autoHold takes
		// outholdMu. A login holds only its own mailbox.
		if hold {
			mailbox := ""
			if login != "" && mailboxAccount(login) == account {
				mailbox = login
			}
			autoHold(account, mailbox, fmt.Sprintf("%d outgoing spam messages caught this hour", outspamAutoHold))
		}
	}()
	outspamSeen.Lock()
	defer outspamSeen.Unlock()
	if h := time.Now().Unix() / 3600; h != outspamSeen.hour || outspamSeen.byAccount == nil {
		outspamSeen.hour, outspamSeen.byAccount = h, map[string]*[2]int{}
	}
	c := outspamSeen.byAccount[account]
	if c == nil {
		if len(outspamSeen.byAccount) >= 1000 {
			return
		}
		c = &[2]int{}
		outspamSeen.byAccount[account] = c
	}
	if kept {
		c[0]++
		hold = c[0] == outspamAutoHold && panelAccount(account)
	} else {
		c[1]++
	}
}

// outspamAutoHold: spam messages kept from one account in an hour before it is held (when
// Hold automatically is on).
const outspamAutoHold = 5

// outspamAlerts: the accounts whose outgoing spam was caught this hour.
func outspamAlerts() []map[string]any {
	outspamSeen.Lock()
	defer outspamSeen.Unlock()
	if outspamSeen.hour != time.Now().Unix()/3600 || len(outspamSeen.byAccount) == 0 {
		return nil
	}
	names := make([]string, 0, len(outspamSeen.byAccount))
	for a := range outspamSeen.byAccount {
		names = append(names, a)
	}
	sort.Strings(names)
	// One alert per account, so a second account caught in the same hour notifies too.
	alerts := []map[string]any{}
	for _, a := range names {
		c := outspamSeen.byAccount[a]
		key := a
		if !usernameRE.MatchString(a) {
			key = "_local" // no account name starts with "_"
		}
		alerts = append(alerts, map[string]any{"kind": "mail_outspam:" + key, "message": truncate(fmt.Sprintf("Outgoing spam caught this hour from %s: %d kept (in Accounts › Actions › Outgoing mail), %d dropped", a, c[0], c[1]), 480)})
	}
	return alerts
}

// markedSpamInbound: SpamAssassin's verdict from the way in is still in the headers. A
// sender who adds it to their own mail only gets that mail dropped.
func markedSpamInbound(message string) bool {
	for _, line := range strings.Split(headerBlock(message), "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(l, "x-spam-flag: yes") || strings.HasPrefix(l, "x-spam-status: yes") {
			return true
		}
	}
	return false
}

// domainAccount is the account owning the domain of address, found by any of its mailboxes.
func domainAccount(address string) string {
	domain := strings.ToLower(address[strings.LastIndex(address, "@")+1:])
	if domain == "" || strings.ContainsAny(domain, ":\r\n ") {
		return ""
	}
	raw, _ := os.ReadFile(dovecotUsersFile)
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 || !strings.HasSuffix(strings.ToLower(f[0]), "@"+domain) {
			continue
		}
		if a, err := user.LookupId(f[2]); err == nil && panelAccount(a.Username) {
			return a.Username
		}
	}
	return ""
}

// outholdUsage is the cached count and size of an account's kept mail (outholdMu held).
func outholdUsage(account string) *outholdCount {
	if c, ok := outholdUse[account]; ok {
		return c
	}
	c := &outholdCount{}
	entries, _ := os.ReadDir(outholdSpoolDir(account))
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			c.n++
			if info, err := e.Info(); err == nil {
				c.bytes += info.Size()
			}
		}
	}
	outholdUse[account] = c
	return c
}

// writeSpooled stores one message under a sortable name (arrival order) and returns its path.
func writeSpooled(dir, sender, recipient, message string) (string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	rnd := make([]byte, 6)
	_, _ = rand.Read(rnd)
	raw, _ := json.Marshal(spooled(sender, recipient, message))
	path := filepath.Join(dir, fmt.Sprintf("%020d-%s.json", time.Now().UnixNano(), hex.EncodeToString(rnd)))
	return path, writeFileAtomic(path, raw, 0600)
}

// mailOuthold: action status (q: a filter), hold (domains: the account's mail domains),
// release (lift every hold of the account and send what is kept), discard (delete what is
// kept; the hold stays), send or delete (the kept messages ids or q select; the hold stays),
// holdMailbox or unholdMailbox (mailbox: one of the account's mailboxes), pull (move the
// account's mail waiting in the Postfix queue into the kept mail).
func mailOuthold(payload map[string]any) (map[string]any, error) {
	account := str(payload, "user")
	if !panelAccount(account) {
		return nil, errors.New("unknown account")
	}
	outholdMu.Lock()
	outholdRecover(account)
	outholdMu.Unlock()
	q := strings.ToLower(strings.TrimSpace(str(payload, "q")))
	if len(q) > 200 {
		return nil, errors.New("filter too long")
	}
	switch action := str(payload, "action"); action {
	case "status":
	case "hold":
		domains := []string{}
		for _, d := range stringList(payload["domains"]) {
			if !domainRE.MatchString(d) {
				return nil, fmt.Errorf("invalid domain %q", d)
			}
			domains = append(domains, strings.ToLower(d))
		}
		outholdMu.Lock()
		_, err := holdAccount(account, domains, "", false)
		outholdMu.Unlock()
		if err != nil {
			return nil, err
		}
		go outholdPull(account)
	case "holdMailbox", "unholdMailbox":
		mailbox := strings.ToLower(str(payload, "mailbox"))
		var err error
		var freed []string
		outholdMu.Lock()
		if action == "holdMailbox" {
			_, err = holdMailbox(account, mailbox, "", false)
		} else if err = unholdMailbox(account, mailbox); err == nil {
			noteReleased(account, mailbox)
			if _, held := outholdQueueSelFor(account); !held {
				freed = outholdPullForget(account, false) // the last hold: let go of its queued mail
			}
		}
		outholdMu.Unlock()
		queueRelease(freed)
		if err != nil {
			return nil, err
		}
		if action == "holdMailbox" {
			go outholdPull(account)
		}
	case "pull":
		go outholdPull(account)
	case "release":
		sent, failed, err := outholdSend(account, nil, true)
		if err != nil {
			return nil, err
		}
		result := outholdStatus(account, q)
		result["sent"], result["failed"] = sent, failed
		return result, nil
	case "send", "delete":
		pick, err := outholdSelect(account, stringList(payload["ids"]), q)
		if err != nil {
			return nil, err
		}
		result := map[string]any{}
		if action == "send" {
			sent, failed, err := outholdSend(account, pick, false)
			if err != nil {
				return nil, err
			}
			result["sent"], result["failed"] = sent, failed
		} else {
			outholdMu.Lock()
			if outholdBusy[account] != nil {
				outholdMu.Unlock()
				return nil, errors.New("the kept mail is being sent right now; delete afterwards")
			}
			n := 0
			for name := range pick {
				if os.Remove(filepath.Join(outholdSpoolDir(account), name+".json")) == nil {
					n++
				}
				_ = os.Remove(filepath.Join(outholdSpoolDir(account), name+".meta"))
			}
			delete(outholdUse, account)
			outholdMu.Unlock()
			result["discarded"] = n
		}
		for k, v := range outholdStatus(account, q) {
			result[k] = v
		}
		return result, nil
	case "discard":
		outholdMu.Lock()
		if outholdBusy[account] != nil {
			outholdMu.Unlock()
			return nil, errors.New("the kept mail is being sent right now; discard what is left afterwards")
		}
		dropped := outholdDrop(account)
		ids := outholdPullForget(account, true)
		outholdMu.Unlock()
		queueDrop(ids) // mail the move left on Postfix hold goes too
		result := outholdStatus(account, q)
		result["discarded"] = dropped
		result["discardedQueued"] = len(ids)
		return result, nil
	default:
		return nil, fmt.Errorf("unknown action %q", action)
	}
	return outholdStatus(account, q), nil
}

// holdAccount writes the account's hold (outholdMu held). An automatic hold leaves a hold
// that exists alone and says so (false); a hold by an admin replaces it, which also marks an
// automatic hold as seen.
func holdAccount(account string, domains []string, reason string, auto bool) (bool, error) {
	if _, err := os.Stat(outholdMarker(account)); err == nil && auto {
		return false, nil
	}
	raw, _ := json.Marshal(outholdState{Since: time.Now().UTC().Format(time.RFC3339), Domains: domains, Auto: auto, Reason: reason})
	if err := os.MkdirAll(filepath.Join(outholdDir, "held"), 0700); err != nil {
		return false, err
	}
	return true, writeFileAtomic(outholdMarker(account), raw, 0600)
}

// outholdIDRE is a kept message's id: its spool file name without the extension.
var outholdIDRE = regexp.MustCompile(`^[0-9]{20}-[0-9a-f]{12}$`)

// outholdSelect picks kept messages by id or by a filter matched against sender, recipient,
// subject and reason; one of them is needed.
func outholdSelect(account string, ids []string, q string) (map[string]bool, error) {
	pick := map[string]bool{}
	if len(ids) > 0 {
		if len(ids) > 1000 {
			return nil, errors.New("at most 1000 messages at once")
		}
		for _, id := range ids {
			if !outholdIDRE.MatchString(id) {
				return nil, errors.New("invalid message id")
			}
			pick[id] = true
		}
		return pick, nil
	}
	if q == "" {
		return nil, errors.New("select messages or give a filter")
	}
	entries, _ := os.ReadDir(outholdSpoolDir(account))
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".meta")
		if !ok || !outholdIDRE.MatchString(name) {
			continue
		}
		if m, ok := outholdReadMeta(account, e.Name()); ok && outholdMatch(m, q) {
			pick[name] = true
		}
	}
	return pick, nil
}

func outholdReadMeta(account, file string) (outholdMeta, bool) {
	var m outholdMeta
	raw, err := os.ReadFile(filepath.Join(outholdSpoolDir(account), file))
	return m, err == nil && json.Unmarshal(raw, &m) == nil
}

func outholdMatch(m outholdMeta, q string) bool {
	if q == "" {
		return true
	}
	for _, v := range []string{m.Sender, m.Recipient, m.Subject, m.Reason} {
		if strings.Contains(strings.ToLower(v), q) {
			return true
		}
	}
	return false
}

func outholdWorkPrefix(account string) string {
	return filepath.Join(outholdDir, "spool", ".release-"+account+"-")
}

// outholdRecover moves the mail of a release that did not finish (the agent stopped
// mid-way) back into the spool (outholdMu held).
func outholdRecover(account string) {
	if outholdBusy[account] != nil {
		return
	}
	dirs, _ := filepath.Glob(outholdWorkPrefix(account) + "*")
	for _, work := range dirs {
		outholdRestore(account, work)
	}
}

// outholdRestore puts what is left in a release's work folder back into the spool.
func outholdRestore(account, work string) {
	left, _ := os.ReadDir(work)
	if len(left) > 0 {
		dir := outholdSpoolDir(account)
		if err := os.MkdirAll(dir, 0700); err == nil {
			for _, e := range left {
				_ = os.Rename(filepath.Join(work, e.Name()), filepath.Join(dir, e.Name()))
			}
		}
	}
	_ = os.Remove(work)
	delete(outholdUse, account)
}

// outholdSend sends kept mail in arrival order: all of it (pick nil) or the picked ids.
// lift also ends every hold of the account (release), and lets go of the mail a move left
// on Postfix hold. The mail is moved aside under the lock and sent outside it, so other
// senders are not stalled meanwhile; what sendmail refuses goes back to the spool (still
// listed, sent again later). A terminate meanwhile stops it and deletes the rest.
func outholdSend(account string, pick map[string]bool, lift bool) (sent, failed int, err error) {
	outholdMu.Lock()
	if outholdBusy[account] != nil {
		outholdMu.Unlock()
		return 0, 0, errors.New("the kept mail is being sent already")
	}
	work := outholdWorkPrefix(account) + strconv.FormatInt(time.Now().UnixNano(), 10)
	if pick == nil {
		err = os.Rename(outholdSpoolDir(account), work)
	} else if err = os.MkdirAll(work, 0700); err == nil {
		for name := range pick {
			for _, ext := range []string{".json", ".meta"} {
				_ = os.Rename(filepath.Join(outholdSpoolDir(account), name+ext), filepath.Join(work, name+ext))
			}
		}
	}
	if err != nil && !os.IsNotExist(err) {
		outholdMu.Unlock()
		return 0, 0, err // nothing lifted yet: the holds and their queued mail stay as they are
	}
	empty := err != nil
	var queued []string
	if lift {
		// The spool is aside, so the holds end only now: a failure above changed nothing.
		if err := os.Remove(outholdMarker(account)); err != nil && !os.IsNotExist(err) {
			if !empty {
				outholdRestore(account, work)
			}
			outholdMu.Unlock()
			return 0, 0, err
		}
		boxes := []string{}
		for email, h := range boxHolds() {
			if h.Account == account {
				boxes = append(boxes, email)
			}
		}
		unholdMailboxes(account)
		noteReleased(account, boxes...)
		queued = outholdPullForget(account, false)
	}
	if empty {
		outholdMu.Unlock()
		queueRelease(queued)
		return 0, 0, nil
	}
	run := &outholdRun{}
	outholdBusy[account] = run
	delete(outholdUse, account)
	outholdMu.Unlock()
	queueRelease(queued)
	entries, _ := os.ReadDir(work)
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		outholdMu.Lock()
		cancelled := run.cancel
		outholdMu.Unlock()
		if cancelled {
			break
		}
		path := filepath.Join(work, e.Name())
		raw, err := os.ReadFile(path)
		var m spooledMail
		if err == nil && json.Unmarshal(raw, &m) == nil {
			err = resubmit(m.Sender, m.Recipient, m.body())
		} else if err == nil {
			err = errors.New("unreadable kept message")
		}
		if err != nil {
			log.Printf("outgoing hold %s: %s: %v", account, m.Recipient, err)
			failed++
			continue
		}
		_ = os.Remove(path)
		_ = os.Remove(strings.TrimSuffix(path, ".json") + ".meta")
		sent++
	}
	outholdMu.Lock()
	defer outholdMu.Unlock()
	delete(outholdBusy, account)
	if run.cancel { // the account was terminated: nothing goes back
		_ = os.RemoveAll(work)
		return sent, failed, nil
	}
	outholdRestore(account, work)
	return sent, failed, nil
}

// outholdStatus lists the newest 200 kept messages matching q from their .meta files, the
// account's held mailboxes and the last move of its queued mail.
func outholdStatus(account, q string) map[string]any {
	result := map[string]any{"held": false, "count": 0, "messages": []map[string]any{}}
	outholdMu.Lock()
	result["releasing"] = outholdBusy[account] != nil
	result["dropped"] = outholdDropped[account]
	if p := outholdPulls[account]; p != nil {
		result["pull"] = map[string]any{"running": p.Running, "moved": p.Moved, "left": len(p.HeldIDs), "skipped": p.Skipped, "error": p.Err, "at": p.At}
	}
	outholdMu.Unlock()
	if raw, err := os.ReadFile(outholdMarker(account)); err == nil {
		var st outholdState
		_ = json.Unmarshal(raw, &st)
		result["held"], result["since"], result["auto"], result["reason"] = true, st.Since, st.Auto, st.Reason
	}
	boxes := []map[string]any{}
	for email, h := range boxHolds() {
		if h.Account == account {
			boxes = append(boxes, map[string]any{"mailbox": email, "since": h.Since, "auto": h.Auto, "reason": h.Reason})
		}
	}
	sort.Slice(boxes, func(i, j int) bool { return boxes[i]["mailbox"].(string) < boxes[j]["mailbox"].(string) })
	result["mailboxes"] = boxes
	entries, _ := os.ReadDir(outholdSpoolDir(account))
	metas := []os.DirEntry{}
	count := 0
	for _, e := range entries {
		switch {
		case strings.HasSuffix(e.Name(), ".json"):
			count++
		case strings.HasSuffix(e.Name(), ".meta"):
			metas = append(metas, e)
		}
	}
	result["count"] = count
	list := []map[string]any{}
	matching := 0
	for i := len(metas) - 1; i >= 0; i-- {
		if q == "" && len(list) >= 200 {
			break // no filter: no need to read the rest
		}
		m, ok := outholdReadMeta(account, metas[i].Name())
		if !ok || !outholdMatch(m, q) {
			continue
		}
		matching++
		if len(list) >= 200 {
			continue
		}
		at := ""
		if info, err := metas[i].Info(); err == nil {
			at = info.ModTime().UTC().Format(time.RFC3339)
		}
		list = append(list, map[string]any{"id": strings.TrimSuffix(metas[i].Name(), ".meta"), "sender": m.Sender, "recipient": m.Recipient, "subject": m.Subject, "reason": m.Reason, "time": at})
	}
	if q == "" {
		matching = count
	}
	result["matching"] = matching
	result["messages"] = list
	return result
}

// outholdDrop deletes the kept mail and returns how many messages went (outholdMu held).
func outholdDrop(account string) int {
	entries, _ := os.ReadDir(outholdSpoolDir(account))
	n := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	_ = os.RemoveAll(outholdSpoolDir(account))
	delete(outholdUse, account)
	return n
}

// outholdForget drops the holds and the mail of a terminated account (its name may be
// reused): a running release stops and keeps nothing, an unfinished one is deleted.
func outholdForget(account string) int {
	outholdMu.Lock()
	_ = os.Remove(outholdMarker(account))
	unholdMailboxes(account)
	if run := outholdBusy[account]; run != nil {
		run.cancel = true
	} else {
		dirs, _ := filepath.Glob(outholdWorkPrefix(account) + "*")
		for _, d := range dirs {
			_ = os.RemoveAll(d)
		}
	}
	delete(outholdDropped, account)
	ids := outholdPullForget(account, true)
	n := outholdDrop(account)
	outholdMu.Unlock()
	queueDrop(ids)
	return n
}
