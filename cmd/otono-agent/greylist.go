package main

// Two Postfix policy services (check_policy_service) on loopback TCP ports.
//
// Greylisting (greylistPolicy, in smtpd_recipient_restrictions): the first mail of a new
// client IP, sender and recipient is deferred; a retry after five minutes passes. The
// entries are kept in /var/lib/otono/greylist.json (bounds: greylistKeep, greylistMax).
//
// Send limit (sendLimitAddr, in smtpd_relay_restrictions): counts recipients per hour for
// logged-in senders, defers a domain over its limit and feeds the spammer alert.
//
// Postfix speaks its policy protocol: name=value lines, an empty line, then one
// "action=..." answer. systemd holds both ports (mail_policy_socket.go). When the agent is down Postfix carries on (default action DUNNO).

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// greylistEntry is when a triplet was first and last seen.
type greylistEntry struct {
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen,omitempty"`
}

// Greylist bounds: a triplet that never came back is forgotten after a day, one that passed
// after 36 days without mail; the store holds at most greylistMax triplets.
const (
	greylistRetryWindow = 24 * time.Hour
	greylistKeep        = 36 * 24 * time.Hour
	greylistMax         = 200000
	greylistConnsMax    = 64
)

// greylistStore holds the triplets seen, keyed "client ip|sender|recipient".
type greylistStore struct {
	mu      sync.Mutex
	entries map[string]greylistEntry
	dirty   bool
}

// newGreylistStore loads the saved entries; a missing or damaged file gives an empty store.
// A goroutine prunes and saves the store every 30 s while it changed.
func newGreylistStore() *greylistStore {
	store := &greylistStore{entries: map[string]greylistEntry{}}
	if raw, err := os.ReadFile("/var/lib/otono/greylist.json"); err == nil {
		_ = json.Unmarshal(raw, &store.entries)
	}
	store.prune(time.Now().UTC())
	go func() {
		for range time.Tick(30 * time.Second) {
			store.save()
		}
	}()
	return store
}

// prune drops expired triplets. The caller holds no lock.
func (g *greylistStore) prune(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for key, e := range g.entries {
		last := e.LastSeen
		if last.IsZero() {
			last = e.FirstSeen
		}
		passed := last.Sub(e.FirstSeen) >= 5*time.Minute
		if !passed && now.Sub(e.FirstSeen) > greylistRetryWindow || now.Sub(last) > greylistKeep {
			delete(g.entries, key)
			g.dirty = true
		}
	}
}

// save writes the entries to disk (atomically) when they changed since the last save.
func (g *greylistStore) save() {
	g.prune(time.Now().UTC())
	g.mu.Lock()
	if !g.dirty {
		g.mu.Unlock()
		return
	}
	// A copy is marshalled outside the lock: policy answers do not wait for the JSON.
	entries := make(map[string]greylistEntry, len(g.entries))
	for k, v := range g.entries {
		entries[k] = v
	}
	g.dirty = false
	g.mu.Unlock()
	raw, _ := json.Marshal(entries)
	_ = os.MkdirAll("/var/lib/otono", 0750)
	if err := writeFileAtomic("/var/lib/otono/greylist.json", raw, 0640); err != nil {
		log.Printf("greylist: save: %v", err)
		g.mu.Lock()
		g.dirty = true // tried again at the next save
		g.mu.Unlock()
	}
}

// greylistEnabled: the flag file that applySMTPChecks writes while greylisting is on.
func greylistEnabled() bool { return fileExists(greylistFlag) }

var greylistFlag = "/etc/otono/mail/greylist.enabled" // a variable for the tests

var greylistConns = make(chan struct{}, greylistConnsMax)

// greylistPolicy asks on the send limit's port, the one SELinux lets Postfix connect to
// (postfix_policyd_port_t): on a port of its own Postfix was refused and let all mail through.
const greylistPolicy = "check_policy_service { inet:" + sendLimitAddr + ", policy_context=greylist, timeout=5s, default_action=DUNNO }"

// greylists is the store both ports use, set before they listen.
var greylists *greylistStore

// upgradeGreylistEntry moves a main.cf written before greylistPolicy to it.
func upgradeGreylistEntry() {
	smtpChecksMu.Lock()
	defer smtpChecksMu.Unlock()
	const old = "check_policy_service inet:" + greylistAddr
	cur, err := postconfValue("smtpd_recipient_restrictions")
	if err != nil || !strings.Contains(cur, old) {
		return
	}
	if out, err := exec.Command("postconf", "-e", "smtpd_recipient_restrictions="+strings.ReplaceAll(cur, old, greylistPolicy)).CombinedOutput(); err != nil {
		log.Printf("greylist: postconf: %s", lastLines(string(out), 2))
		return
	}
	if err := reloadPostfix(); err != nil {
		log.Printf("greylist: %v", err)
	}
}

// greylistListen serves the port a main.cf of before greylistPolicy names. Only Postfix's smtpd may ask (any other
// local user could fill the store or learn who mails whom), at most greylistConnsMax at once.
func greylistListen(store *greylistStore) {
	listener := policyListener(greylistAddr)
	for {
		conn, err := listener.Accept()
		if err != nil {
			time.Sleep(100 * time.Millisecond) // EMFILE and the like: do not spin
			continue
		}
		if !sendLimitClient(conn) {
			conn.Close()
			continue
		}
		select {
		case greylistConns <- struct{}{}:
			go func() {
				defer func() { <-greylistConns }()
				greylistHandle(conn, store)
			}()
		default:
			fmt.Fprint(conn, "action=DUNNO\n\n") // busy: let the mail through rather than stall smtpd
			conn.Close()
		}
	}
}

// greylistHandle answers one policy request and closes the connection.
func greylistHandle(conn net.Conn, store *greylistStore) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fields := map[string]string{}
	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break
		}
		key, value, ok := strings.Cut(line, "=")
		if ok {
			fields[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	fmt.Fprint(conn, "action="+greylistDecide(store, fields, time.Now().UTC())+"\n\n")
}

// greylistDecide records the triplet and returns the policy answer.
func greylistDecide(store *greylistStore, fields map[string]string, now time.Time) string {
	const deferred = "DEFER Greylisted. Please retry in a few minutes."
	// This server's own sites and programs sending without a login are not greylisted.
	if ip := net.ParseIP(fields["client_address"]); !greylistEnabled() || ip != nil && ip.IsLoopback() {
		return "DUNNO"
	}
	key := fields["client_address"] + "|" + strings.ToLower(fields["sender"]) + "|" + strings.ToLower(fields["recipient"])
	if len(key) > 700 {
		key = key[:700]
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	entry, exists := store.entries[key]
	if !exists {
		if len(store.entries) >= greylistMax {
			return "DUNNO" // full: let mail through rather than defer it for ever
		}
		store.entries[key] = greylistEntry{FirstSeen: now, LastSeen: now}
		store.dirty = true
		return deferred
	}
	entry.LastSeen = now
	store.entries[key] = entry
	store.dirty = true
	if now.Sub(entry.FirstSeen) < 5*time.Minute {
		return deferred
	}
	return "DUNNO"
}

// ---- hourly send limit per domain and spammer detection (SMTP checks) ----
// Postfix asks at RCPT, first in smtpd_relay_restrictions (submission and smtps override only the
// recipient restrictions), only while one of the two limits is on. Mail sent with a login counts; each recipient is one message, per hour of the clock.
// Mail of an account's own programs counts elsewhere, by account (mail_sendlimit.go).

// sendStats counts the current clock hour. Everything resets when the hour changes.
type sendStats struct {
	mu      sync.Mutex
	hour    int64
	domains map[string]int             // recipients this hour per sender domain
	rcpts   map[string]map[string]bool // different recipients this hour per login
	limited map[string]int             // domains that hit the limit this hour, and the limit
	dirty   bool                       // not saved yet (mail_sendlimit.go)
}

var sendCounts = &sendStats{}

// Bounds on what one hour can hold, and on open policy connections (Postfix opens a few).
const (
	sendKeysMax  = 20000
	sendConnsMax = 512 // an smtpd process keeps one per check: Postfix runs up to 100 for port 25
)

var sendConns = make(chan struct{}, sendConnsMax)

var postfixUIDs struct {
	sync.Mutex
	uid uint32
	ok  bool
}

// sendLimitClient: only Postfix's smtpd (user postfix) may ask. Any other local user could
// otherwise use up a domain's hourly limit or raise false alerts.
func sendLimitClient(conn net.Conn) bool {
	// Looked up until it works once: a passing NSS error must not lock Postfix out for good.
	postfixUIDs.Lock()
	if !postfixUIDs.ok {
		if u, err := user.Lookup("postfix"); err == nil {
			if n, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
				postfixUIDs.uid, postfixUIDs.ok = uint32(n), true
			}
		}
	}
	want, known := postfixUIDs.uid, postfixUIDs.ok
	postfixUIDs.Unlock()
	uid, ok := tcpPeerUID(conn)
	return ok && known && uid == want
}

// sendChecks caches smtp-checks.json for 10 s: Postfix asks once per recipient.
var sendChecks struct {
	sync.Mutex
	c  smtpChecks
	at time.Time
}

// sendLimitConfig returns the limits from smtp-checks.json (cached, see sendChecks).
func sendLimitConfig() smtpChecks {
	sendChecks.Lock()
	defer sendChecks.Unlock()
	if time.Since(sendChecks.at) > 10*time.Second {
		sendChecks.c, sendChecks.at = loadSMTPChecks(), time.Now()
	}
	return sendChecks.c
}

// roll starts the counts again when the clock hour changed (mu held).
func (s *sendStats) roll(now time.Time) {
	if h := now.Unix() / 3600; h != s.hour || s.domains == nil {
		s.hour, s.domains, s.rcpts, s.limited = h, map[string]int{}, map[string]map[string]bool{}, map[string]int{}
	}
}

// count records a mail to n recipients and says whether to refuse it, which counts nothing. rcpt is
// "" when only their number is known.
func (s *sendStats) count(now time.Time, domain, login, rcpt string, n, limit, spam int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roll(now)
	s.dirty = true
	if limit > 0 && s.domains[domain]+n > limit {
		if n <= limit { // one mail too big for a whole hour is refused, but says nothing about the hour
			s.limited[domain] = limit
		}
		return true
	}
	if _, seen := s.domains[domain]; seen || len(s.domains) < sendKeysMax {
		s.domains[domain] += n
	}
	if _, seen := s.rcpts[login]; rcpt != "" && spam > 0 && (seen || len(s.rcpts) < sendKeysMax) && len(s.rcpts[login]) <= spam { // stops growing once over: the alert already fires
		if s.rcpts[login] == nil {
			s.rcpts[login] = map[string]bool{}
		}
		s.rcpts[login][rcpt] = true
	}
	return false
}

// sendLimitListen serves the send-limit policy port: Postfix's own connections only, and at
// most sendConnsMax of them at a time.
func sendLimitListen() {
	listener := policyListener(sendLimitAddr) // postfix_policyd_port_t: Postfix may connect under SELinux
	for {
		conn, err := listener.Accept()
		if err != nil {
			time.Sleep(100 * time.Millisecond) // EMFILE and the like: do not spin
			continue
		}
		if !sendLimitClient(conn) {
			conn.Close()
			continue
		}
		select {
		case sendConns <- struct{}{}:
			go func() { defer func() { <-sendConns }(); sendLimitHandle(conn) }()
		default:
			conn.Close() // Postfix then uses the entry's default_action (DUNNO)
		}
	}
}

// sendLimitHandle answers every request on the connection (Postfix keeps policy connections open).
func sendLimitHandle(conn net.Conn) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), 4096) // a policy line is short; a longer one ends the connection
	for {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
		fields := map[string]string{}
		lines := 0
		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				break
			}
			if lines++; lines > 100 {
				return
			}
			if k, v, ok := strings.Cut(line, "="); ok {
				fields[k] = v
			}
		}
		if len(fields) == 0 {
			return
		}
		if _, err := fmt.Fprint(conn, "action="+policyAction(fields)+"\n\n"); err != nil {
			return
		}
	}
}

// policyAction: the port serves the send limit and, under their own contexts, the country check,
// greylisting and the sender of local mail.
func policyAction(fields map[string]string) string {
	switch fields["policy_context"] {
	case "country":
		return mailCountryAction(fields, mailCountryLoad(), mailCountryDB.Lookup)
	case "greylist":
		return greylistDecide(greylists, fields, time.Now().UTC())
	case "local":
		return localSenderAction(fields)
	}
	return sendLimitAction(fields, sendLimitConfig(), time.Now())
}

// sendLimitAction decides one policy request: DUNNO (carry on) or DEFER. Only RCPT requests
// of logged-in clients count.
func sendLimitAction(f map[string]string, c smtpChecks, now time.Time) string {
	login := strings.ToLower(f["sasl_username"])
	if login == "" || f["protocol_state"] != "RCPT" || (c.SendLimitPerHour <= 0 && c.SpamRcptPerHour <= 0) {
		return "DUNNO"
	}
	// Mail logins are full addresses; a bare login counts under its own name, never under the
	// envelope sender (which the client chooses).
	domain := login
	if at := strings.LastIndex(login, "@"); at >= 0 {
		domain = login[at+1:]
	}
	if sendCounts.count(now, domain, login, strings.ToLower(f["recipient"]), 1, c.SendLimitPerHour, c.SpamRcptPerHour) {
		return fmt.Sprintf("DEFER 4.7.1 %s has reached its limit of %d messages per hour, try again later", domain, c.SendLimitPerHour)
	}
	// A login over the spammer threshold: only its mailbox is held (its password is likely
	// stolen); its mail from now on is kept by the mail filter.
	if c.AutoHold && sendCounts.spammer(login, c.SpamRcptPerHour) {
		if !validMailAddress(login) {
			return "DUNNO"
		}
		if _, err := os.Stat(boxMarker(login)); err != nil {
			if account := mailboxAccount(login); account != "" {
				autoHold(account, login, fmt.Sprintf("over %d different recipients this hour", c.SpamRcptPerHour))
			}
		}
	}
	return "DUNNO"
}

// spammer: login mailed more than spam different recipients this hour (0 is off).
func (s *sendStats) spammer(login string, spam int) bool {
	if spam <= 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hour == time.Now().Unix()/3600 && len(s.rcpts[login]) > spam
}

// sendAlerts: domains at their hourly limit and logins mailing many different recipients, for
// the admin's mail alerts (metricssched). They clear at the next hour.
func sendAlerts() []map[string]any {
	c := sendLimitConfig()
	s := sendCounts
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hour != time.Now().Unix()/3600 {
		return nil
	}
	alerts := []map[string]any{}
	limited := []string{}
	for d, limit := range s.limited {
		limited = append(limited, fmt.Sprintf("%s (%d)", strings.TrimPrefix(d, "local:"), limit))
	}
	sort.Strings(limited)
	if len(limited) > 0 {
		alerts = append(alerts, map[string]any{"kind": "mail_sendlimit", "message": truncate("Hourly send limit reached, further mail deferred or kept: "+strings.Join(limited, ", "), 480)})
	}
	if c.SpamRcptPerHour > 0 {
		over := []string{}
		for login, set := range s.rcpts {
			if len(set) > c.SpamRcptPerHour {
				over = append(over, login)
			}
		}
		sort.Strings(over)
		if len(over) > 0 {
			alerts = append(alerts, map[string]any{"kind": "mail_spammer", "message": truncate(fmt.Sprintf("Possible spammer, over %d different recipients this hour: %s", c.SpamRcptPerHour, strings.Join(over, ", ")), 480)})
		}
	}
	return alerts
}
