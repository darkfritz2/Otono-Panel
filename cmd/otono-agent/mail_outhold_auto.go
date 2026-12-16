package main

// Holding one mailbox's outgoing mail, holding automatically when an account or a mailbox
// sends like a spammer (SMTP checks › Hold automatically), and moving the mail a held account
// already has waiting in the Postfix queue into its kept mail (mail_outhold.go has the hold
// itself).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"
)

// outholdBoxDir holds one marker per held mailbox. It is outside held/: a file there means
// the whole account is held.
const outholdBoxDir = outholdDir + "/heldbox"

// boxHold is a mailbox marker.
type boxHold struct {
	Account string `json:"account"`
	Since   string `json:"since"`
	Auto    bool   `json:"auto,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// boxMarker: validMailAddress allows no "/" and no "..", so the path stays in outholdBoxDir.
func boxMarker(email string) string { return filepath.Join(outholdBoxDir, email) }

// boxHolds reads every mailbox hold, keyed by mailbox; nil (the usual case) costs one small
// directory read.
func boxHolds() map[string]boxHold {
	entries, err := os.ReadDir(outholdBoxDir)
	if err != nil {
		return nil
	}
	holds := map[string]boxHold{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !validMailAddress(name) {
			continue
		}
		var h boxHold
		raw, err := os.ReadFile(boxMarker(name))
		if err != nil || json.Unmarshal(raw, &h) != nil || !usernameRE.MatchString(h.Account) {
			continue
		}
		holds[name] = h
	}
	return holds
}

// holdMailbox holds one mailbox of account (outholdMu held); false when it was held already.
// Only mail sent with its SMTP login is kept (webmail signs in too); the account's scripts
// are not touched.
func holdMailbox(account, email, reason string, auto bool) (bool, error) {
	email = strings.ToLower(email)
	if !validMailAddress(email) {
		return false, fmt.Errorf("invalid mailbox %q", email)
	}
	if h, ok := boxHolds()[email]; ok {
		if h.Account != account {
			return false, fmt.Errorf("%s is held for another account", email)
		}
		return false, nil
	}
	if mailboxAccount(email) != account {
		return false, fmt.Errorf("%s is not a mailbox of this account", email)
	}
	raw, _ := json.Marshal(boxHold{Account: account, Since: time.Now().UTC().Format(time.RFC3339), Auto: auto, Reason: reason})
	if err := os.MkdirAll(outholdBoxDir, 0700); err != nil {
		return false, err
	}
	return true, writeFileAtomic(boxMarker(email), raw, 0600)
}

// unholdMailbox ends one mailbox's hold (outholdMu held). Its kept mail stays listed.
func unholdMailbox(account, email string) error {
	if !validMailAddress(email) {
		return fmt.Errorf("invalid mailbox %q", email)
	}
	if h, ok := boxHolds()[email]; !ok || h.Account != account {
		return fmt.Errorf("%s is not held", email)
	}
	return os.Remove(boxMarker(email))
}

// unholdMailboxes ends every mailbox hold of account (release, terminate; outholdMu held).
func unholdMailboxes(account string) {
	for email, h := range boxHolds() {
		if h.Account == account {
			_ = os.Remove(boxMarker(email))
		}
	}
}

// unholdMailboxGone drops the hold of a deleted mailbox, or of every mailbox of a deleted
// domain (email "@domain").
func unholdMailboxGone(email string) {
	outholdMu.Lock()
	defer outholdMu.Unlock()
	for held := range boxHolds() {
		if held == email || strings.HasPrefix(email, "@") && strings.HasSuffix(held, email) {
			_ = os.Remove(boxMarker(held))
		}
	}
}

// autoHold holds an account (mailbox "") or one of its mailboxes when Hold automatically is
// on, then moves its queued mail into the kept mail. Once held, later calls do nothing, and
// an admin's release is not undone until the account trips a limit again. Never call it
// with outholdMu held.
func autoHold(account, mailbox, reason string) {
	if !panelAccount(account) || !sendLimitConfig().AutoHold {
		return
	}
	outholdMu.Lock()
	if autoReleased[account+"|"+mailbox] == time.Now().Unix()/3600 {
		outholdMu.Unlock()
		return // released by an admin this hour: the hour's counts would hold it again at once
	}
	var started bool
	var err error
	if mailbox != "" {
		started, err = holdMailbox(account, mailbox, reason, true)
	} else if _, statErr := os.Stat(outholdMarker(account)); statErr != nil {
		started, err = holdAccount(account, accountMailDomains(account), reason, true)
	}
	outholdMu.Unlock()
	if err != nil {
		log.Printf("automatic outgoing hold of %s %s: %v", account, mailbox, err)
		return
	}
	if started {
		log.Printf("outgoing mail of %s %s held automatically: %s", account, mailbox, reason)
		go outholdPull(account)
	}
}

// autoReleased: the clock hour an admin last ended a hold, per "account|mailbox" ("account|"
// for the whole account; outholdMu guards it). autoHold skips that hour.
var autoReleased = map[string]int64{}

// noteReleased records an admin's release of the account's holds (outholdMu held).
func noteReleased(account string, mailboxes ...string) {
	h := time.Now().Unix() / 3600
	for k, v := range autoReleased {
		if v != h {
			delete(autoReleased, k) // older hours no longer matter
		}
	}
	autoReleased[account+"|"] = h
	for _, m := range mailboxes {
		autoReleased[account+"|"+m] = h
	}
}

// accountMailDomains: the domains of the account's mailboxes (Dovecot's users file, by the
// account's uid), for mail that no login or user id ties to it.
// shortcut: a mail domain without a mailbox is missed; an admin's "Update held domains"
// writes the full list from the database.
func accountMailDomains(account string) []string {
	out := []string{}
	u, err := user.Lookup(account)
	if err != nil {
		return out
	}
	seen := map[string]bool{}
	raw, _ := os.ReadFile(dovecotUsersFile)
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		at := strings.LastIndex(f[0], "@")
		if len(f) < 3 || f[2] != u.Uid || at < 0 {
			continue
		}
		if d := strings.ToLower(f[0][at+1:]); domainRE.MatchString(d) && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// autoholdAlerts: one alert per automatic hold, open until an admin releases it or holds
// the account by hand. Each has its own kind, so every new hold notifies.
func autoholdAlerts() []map[string]any {
	alerts := []map[string]any{}
	for account, st := range outholdLoad() {
		if st.Auto {
			alerts = append(alerts, map[string]any{"kind": "mail_autohold:" + account, "message": truncate(fmt.Sprintf(
				"Outgoing mail of account %s held automatically (%s). Find the cause (a script, a stolen password), then send or delete its kept mail in Accounts › Actions › Outgoing mail.", account, st.Reason), 480)})
		}
	}
	for email, h := range boxHolds() {
		if h.Auto {
			sum := sha256.Sum256([]byte(email))
			alerts = append(alerts, map[string]any{"kind": "mail_autohold:" + h.Account + "/" + hex.EncodeToString(sum[:4]), "message": truncate(fmt.Sprintf(
				"Outgoing mail of mailbox %s (account %s) held automatically (%s). Change its password, then send or delete its kept mail in Accounts › Actions › Outgoing mail.", email, h.Account, h.Reason), 480)})
		}
	}
	return alerts
}

// ---- moving queued mail into the kept mail ----

// outholdPullState is the last move of an account's queued mail (outholdMu guards it).
// HeldIDs are the Postfix queue ids it put on hold but could not keep (the kept mail was
// full or time ran out): they stay on Postfix hold, are tried again by the next move, sent
// on release and deleted on discard.
type outholdPullState struct {
	Running bool
	Moved   int
	Skipped int
	Err     string
	At      string
	HeldIDs []string
	// Set while Running when the holds end (cancel) or the account goes (drop): the move
	// stops at the next message and lets go of, or deletes, what it put on Postfix hold.
	cancel, drop bool
}

var outholdPulls = map[string]*outholdPullState{}

// outholdPullForget ends the move's state and returns the ids it left on Postfix hold
// (outholdMu held). A running move is told to stop; it then lets go of (drop: deletes) its
// ids itself.
func outholdPullForget(account string, drop bool) []string {
	p := outholdPulls[account]
	if p == nil {
		return nil
	}
	if p.Running {
		p.cancel, p.drop = true, drop
		return nil
	}
	delete(outholdPulls, account)
	return p.HeldIDs
}

// outholdPullCancelled: the running move of p was told to stop (outholdMu held).
func outholdPullCancelled(p *outholdPullState) bool { return p.cancel }

// queueRelease and queueDrop let go of, or delete, messages a move left on Postfix hold.
func queueRelease(ids []string) { queueHoldIDs("-H", ids) }
func queueDrop(ids []string)    { queueHoldIDs("-d", ids) }

func queueHoldIDs(flag string, ids []string) {
	if len(ids) == 0 {
		return
	}
	cmd := exec.Command("postsuper", flag, "-", "hold")
	cmd.Stdin = strings.NewReader(strings.Join(ids, "\n") + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Printf("outgoing hold: postsuper %s: %s", flag, lastLines(string(out), 2))
	}
}

// outholdQueueSel says which queued messages belong to a held account: an exact sender (a
// held mailbox, or the account's own name at this server, which sendmail uses without -f),
// or, when the whole account is held, any sender at its domains.
type outholdQueueSel struct {
	senders map[string]bool
	domains map[string]bool
}

func (s outholdQueueSel) match(sender string) bool {
	sender = strings.ToLower(sender)
	at := strings.LastIndex(sender, "@")
	return at > 0 && (s.senders[sender] || s.domains[sender[at+1:]])
}

func outholdQueueSelFor(account string) (outholdQueueSel, bool) {
	sel := outholdQueueSel{senders: map[string]bool{}, domains: map[string]bool{}}
	if raw, err := os.ReadFile(outholdMarker(account)); err == nil {
		var st outholdState
		_ = json.Unmarshal(raw, &st)
		for _, d := range append(st.Domains, accountMailDomains(account)...) {
			sel.domains[strings.ToLower(d)] = true
		}
		if host, err := serverHostname(); err == nil {
			sel.senders[account+"@"+strings.ToLower(host)] = true
		}
	}
	for email, h := range boxHolds() {
		if h.Account == account {
			sel.senders[email] = true
		}
	}
	return sel, len(sel.senders)+len(sel.domains) > 0
}

// localMailDomains: domains with a mailbox on this server (Dovecot's users file).
func localMailDomains() map[string]bool {
	out := map[string]bool{}
	raw, _ := os.ReadFile(dovecotUsersFile)
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.SplitN(line, ":", 2)
		if at := strings.LastIndex(f[0], "@"); at >= 0 {
			out[strings.ToLower(f[0][at+1:])] = true
		}
	}
	return out
}

// outholdPull moves a held account's mail waiting in the Postfix queue into its kept mail,
// in the background; one move per account at a time.
func outholdPull(account string) {
	outholdMu.Lock()
	p := outholdPulls[account]
	if p != nil && p.Running {
		outholdMu.Unlock()
		return
	}
	if p == nil {
		p = &outholdPullState{}
		outholdPulls[account] = p
	}
	p.Running = true
	prev := map[string]bool{}
	for _, id := range p.HeldIDs {
		prev[id] = true
	}
	sel, ok := outholdQueueSelFor(account)
	outholdMu.Unlock()
	if !ok {
		// No hold left: let go of what an earlier move put on Postfix hold.
		outholdMu.Lock()
		delete(outholdPulls, account)
		outholdMu.Unlock()
		queueRelease(pickedIDs(prev))
		return
	}
	moved, skipped, left, err := outholdPullRun(account, p, sel, prev, time.Now().Add(90*time.Second))
	outholdMu.Lock()
	if p.cancel {
		drop := p.drop
		delete(outholdPulls, account)
		outholdMu.Unlock()
		if drop {
			queueDrop(left)
		} else {
			queueRelease(left)
		}
		return
	}
	defer outholdMu.Unlock()
	p.Running, p.Moved, p.Skipped, p.HeldIDs, p.Err = false, moved, skipped, left, ""
	p.At = time.Now().UTC().Format(time.RFC3339)
	if err != nil {
		p.Err = err.Error()
		log.Printf("outgoing hold %s: moving queued mail: %v", account, err)
	}
}

// outholdPullRun does one move. Only the deferred queue is read: a message in the active
// queue may already be with a delivery agent, which postsuper -h does not stop, so keeping
// it could send it twice (it is deferred, and moved by the next run, if its delivery
// fails). Only mail that already passed the mail filter is moved (no content_filter record:
// the filter's reinjection): mail still waiting for the filter is let go again and the hold
// keeps it there. Only messages whose every pending recipient is at another server move, so
// mail to this server's own mailboxes with a forged sender is not caught. Each message is
// first put on Postfix hold, then copied and deleted. MailScanner uses the hold queue for
// its own work, so nothing moves then. left is every id still on Postfix hold, also on an
// error, so none is forgotten.
func outholdPullRun(account string, p *outholdPullState, sel outholdQueueSel, prev map[string]bool, deadline time.Time) (moved, skipped int, left []string, err error) {
	if msScored() {
		return 0, 0, pickedIDs(prev), errMSHold
	}
	local := localMailDomains()
	byQueue := map[string][]string{}
	pick := map[string]bool{}
	err = eachQueued(func(m queueMessage) {
		if len(pick) >= 20000 {
			return
		}
		if m.Queue == "hold" {
			// Ours from an earlier move: the id may have been reused since, so check again.
			if prev[m.ID] && sel.match(m.Sender) {
				pick[m.ID] = true
			}
			return
		}
		if m.Queue != "deferred" || !sel.match(m.Sender) || len(m.Recipients) == 0 {
			return
		}
		for _, r := range m.Recipients {
			if at := strings.LastIndex(r.Address, "@"); at < 0 || local[strings.ToLower(r.Address[at+1:])] {
				return
			}
		}
		byQueue[m.Queue] = append(byQueue[m.Queue], m.ID)
		pick[m.ID] = true
	})
	if err != nil {
		return 0, 0, pickedIDs(prev), err
	}
	for queue, ids := range byQueue {
		// One queue at a time: a short queue id may be reused in another queue meanwhile. An
		// id that left the queue meanwhile is skipped by postsuper.
		cmd := exec.Command("postsuper", "-h", "-", queue)
		cmd.Stdin = strings.NewReader(strings.Join(ids, "\n") + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			return 0, 0, pickedIDs(pick), fmt.Errorf("postsuper -h: %s", lastLines(string(out), 2))
		}
	}
	type item struct {
		id, sender string
		rcpts      []string
	}
	items := []item{}
	err = eachQueued(func(m queueMessage) {
		if m.Queue == "hold" && pick[m.ID] {
			it := item{id: m.ID, sender: m.Sender}
			for _, r := range m.Recipients {
				it.rcpts = append(it.rcpts, r.Address)
			}
			items = append(items, it)
		}
	})
	if err != nil {
		return 0, 0, pickedIDs(pick), err
	}
	for _, it := range items {
		outholdMu.Lock()
		stop := outholdPullCancelled(p)
		outholdMu.Unlock()
		if stop || time.Now().After(deadline) {
			left = append(left, it.id)
			continue
		}
		env, err := exec.Command("postcat", "-e", "-q", it.id).Output()
		if err != nil {
			left = append(left, it.id)
			continue
		}
		if bytes.Contains(env, []byte("\ncontent_filter:")) {
			queueRelease([]string{it.id}) // not filtered yet: the filter keeps it
			skipped++
			continue
		}
		content, err := exec.Command("postcat", "-hb", "-q", it.id).Output()
		if err != nil {
			left = append(left, it.id)
			continue
		}
		message := string(content)
		outholdMu.Lock()
		use := outholdUsage(account)
		if p.cancel || use.n+int64(len(it.rcpts)) > outholdMax || use.bytes+int64(len(message)*len(it.rcpts)) > outholdMaxBytes {
			outholdMu.Unlock()
			left = append(left, it.id) // full: stays on Postfix hold, never deleted here
			continue
		}
		var spoolErr error
		written := []string{}
		for _, r := range it.rcpts {
			path, err := outholdSpool(account, it.sender, r, message, "moved from the mail queue")
			if err != nil {
				spoolErr = err
				break
			}
			written = append(written, path)
		}
		if spoolErr != nil {
			// Partly kept: take the copies back, the message stays whole on Postfix hold.
			for _, path := range written {
				_ = os.Remove(path)
				_ = os.Remove(strings.TrimSuffix(path, ".json") + ".meta")
			}
			delete(outholdUse, account)
		}
		outholdMu.Unlock()
		if spoolErr != nil {
			log.Printf("outgoing hold %s: %s: %v", account, it.id, spoolErr)
			left = append(left, it.id)
			continue
		}
		if out, err := exec.Command("postsuper", "-d", it.id, "hold").CombinedOutput(); err != nil {
			// Kept and still on Postfix hold: it is not sent twice unless both are released.
			log.Printf("outgoing hold %s: postsuper -d %s: %s", account, it.id, lastLines(string(out), 2))
		}
		moved++
	}
	return moved, skipped, left, nil
}

func pickedIDs(pick map[string]bool) []string {
	ids := make([]string, 0, len(pick))
	for id := range pick {
		ids = append(ids, id)
	}
	return ids
}
