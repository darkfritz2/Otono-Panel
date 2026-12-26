package main

// Mail of a suspended account (account.suspend). Its mailboxes cannot sign in: a Dovecot deny
// passdb lists its domains, ahead of the webmail sign-on passdb, so IMAP, POP3, SMTP AUTH and
// webmail all refuse; its calendar logins leave Radicale's users file. Mail for its domains is kept by the filter (deliverLocal) in a root-only
// spool instead of the closed home, and delivered on unsuspend. Not Postfix's hold queue:
// MailScanner reads that queue as its input. Forwarders and catch-alls are expanded by Postfix
// before the filter, so a first alias map (suspendAliasMap) maps each of the domain's alias
// addresses to itself: the mail stays addressed to the domain and is kept too. On unsuspend the
// kept mail goes back through Postfix (sendmail), which forwards it. The system account also expires (usermod -e 1),
// which stops its cron jobs and SSH logins (PAM account check); runuser has no account check,
// so the agent's own work as the user goes on.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	suspendDir      = "/var/lib/otono/suspend"               // <user>.json, spool/<user>/
	suspendPassdb   = "/etc/dovecot/otono-suspended"         // "<domain>:" lines, the deny passdb
	suspendAliasMap = "/etc/postfix/otono-suspended-aliases" // identity lines, first virtual_alias_maps
)

// aliasMapMu serialises rewrites of suspendAliasMap.
var aliasMapMu sync.Mutex

type suspendState struct {
	Domains []string `json:"domains"`
	Expire  string   `json:"expire"` // the shadow expiry field before the suspension
}

type spooledMail struct {
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Message   string `json:"message"`
	// Raw holds a message that is not valid UTF-8 (8-bit mail): a JSON string would turn
	// its bytes into U+FFFD. Older files have Message only.
	Raw []byte `json:"raw,omitempty"`
}

// spooled builds the stored form of a message, keeping 8-bit bytes intact.
func spooled(sender, recipient, message string) spooledMail {
	if utf8.ValidString(message) {
		return spooledMail{Sender: sender, Recipient: recipient, Message: message}
	}
	return spooledMail{Sender: sender, Recipient: recipient, Raw: []byte(message)}
}

// body is the message as it was received.
func (m spooledMail) body() string {
	if m.Raw != nil {
		return string(m.Raw)
	}
	return m.Message
}

// suspendMu covers the state files and spool writes: a message is either spooled before the
// unsuspend reads the spool, or delivered after it.
var suspendMu sync.Mutex

var flushMu sync.Mutex

var shadowExpireRE = regexp.MustCompile(`^[0-9]{0,6}$`)

func suspendStatePath(user string) string { return filepath.Join(suspendDir, user+".json") }
func suspendSpoolDir(user string) string  { return filepath.Join(suspendDir, "spool", user) }

func loadSuspendState(user string) (suspendState, bool) {
	var st suspendState
	raw, err := os.ReadFile(suspendStatePath(user))
	if err != nil || json.Unmarshal(raw, &st) != nil {
		return st, false
	}
	return st, true
}

// suspendedMailDomains maps each mail domain of a suspended account to its user.
func suspendedMailDomains() map[string]string {
	out := map[string]string{}
	entries, _ := os.ReadDir(suspendDir)
	for _, e := range entries {
		user, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !usernameRE.MatchString(user) {
			continue
		}
		if st, ok := loadSuspendState(user); ok {
			for _, d := range st.Domains {
				out[d] = user
			}
		}
	}
	return out
}

// mailDomainSuspended reports whether a mail domain belongs to a suspended account.
func mailDomainSuspended(domain string) bool {
	_, ok := suspendedMailDomains()[strings.ToLower(domain)]
	return ok
}

// suspendPassdbText is the deny passdb: one "<domain>:" line per suspended mail domain.
func suspendPassdbText(domains map[string]string) string {
	var lines []string
	for d := range domains {
		lines = append(lines, d+":")
	}
	sort.Strings(lines)
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// suspendAliasText maps every forwarder source of a suspended domain to itself, and the domain
// to itself ("@d @d", localparts kept) when it has an active catch-all.
func suspendAliasText(domains map[string]string, aliases, catchall string) string {
	seen := map[string]bool{}
	var lines []string
	add := func(key string) {
		dom := key[strings.LastIndex(key, "@")+1:]
		if _, ok := domains[strings.ToLower(dom)]; ok && !seen[key] {
			seen[key] = true
			lines = append(lines, key+" "+key)
		}
	}
	for _, line := range strings.Split(aliases, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && strings.Contains(f[0], "@") && !strings.HasPrefix(f[0], "#") {
			add(f[0])
		}
	}
	for _, line := range strings.Split(catchall, "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] != f[1] && !strings.HasPrefix(f[0], "#") {
			add(f[0]) // the catch-all and a domain forward's lines; identity lines for mailboxes need nothing
		}
	}
	sort.Strings(lines)
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// refreshSuspendAliases rewrites suspendAliasMap; changed says whether Postfix must reload.
func refreshSuspendAliases() (changed bool, err error) {
	aliasMapMu.Lock()
	defer aliasMapMu.Unlock()
	// A failed read must not unblock every forwarder of the suspended domains.
	aliases, err := readMailMap("/etc/postfix/otono-aliases")
	if err != nil {
		return false, err
	}
	catchall, err := readMailMap(catchallPath)
	if err != nil {
		return false, err
	}
	text := suspendAliasText(suspendedMailDomains(), aliases, catchall)
	if old, err := os.ReadFile(suspendAliasMap); err == nil && string(old) == text {
		return false, nil
	}
	return true, writeMailFile(suspendAliasMap, text)
}

// applySuspendAliases refreshes the map and reloads Postfix when it changed, or always with
// force (an unsuspend run again after a failed reload).
func applySuspendAliases(force bool) error {
	changed, err := refreshSuspendAliases()
	if err != nil || (!changed && !force) {
		return err
	}
	return reloadPostfix()
}

func writeSuspendPassdb() error {
	// Dovecot rereads a passwd-file when it changes: no reload.
	return writeMailFile(suspendPassdb, suspendPassdbText(suspendedMailDomains()))
}

// ensureSuspendConfig adds the deny passdb and the first alias map to a mail config written
// before they existed (mailConfigure creates both files before naming them).
func ensureSuspendConfig() error {
	conf, _ := os.ReadFile("/etc/dovecot/conf.d/99-otono.conf")
	maps, _ := postconfValue("virtual_alias_maps")
	if strings.Contains(string(conf), suspendPassdb) && strings.Contains(maps, suspendAliasMap) {
		return nil
	}
	return mailConfigure()
}

// shadowExpire reads the account's expiry field from /etc/shadow ("" for none).
func shadowExpire(user string) (string, error) {
	raw, err := os.ReadFile("/etc/shadow")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 8 && f[0] == user {
			if !shadowExpireRE.MatchString(f[7]) {
				return "", fmt.Errorf("unexpected expiry %q", f[7])
			}
			return f[7], nil
		}
	}
	return "", errors.New("no shadow entry")
}

// mailSuspend blocks the account's mail logins and spools its incoming mail. Run before the
// home closes, so no message meets the closed home.
func mailSuspend(user string, domains []string) (err error) {
	// The passdb file before the config that names it (mailConfigure creates it when missing):
	// a missing passwd-file fails every login. Outside suspendMu, which every delivery takes.
	if err := ensureSuspendConfig(); err != nil {
		return err
	}
	suspendMu.Lock()
	st, ok := loadSuspendState(user)
	if !ok {
		expire, err := shadowExpire(user)
		if err != nil {
			suspendMu.Unlock()
			return err
		}
		st.Expire = expire
	}
	st.Domains = nil
	for _, d := range domains {
		if d = strings.ToLower(strings.TrimSpace(d)); domainRE.MatchString(d) && !slices.Contains(st.Domains, d) {
			st.Domains = append(st.Domains, d)
		}
	}
	raw, _ := json.Marshal(st)
	err = os.MkdirAll(suspendDir, 0700)
	if err == nil {
		err = writeFileAtomic(suspendStatePath(user), raw, 0600)
	}
	if err == nil {
		err = writeSuspendPassdb()
	}
	suspendMu.Unlock()
	// A failed suspend leaves the account active: its mail and logins must work again.
	defer func() {
		if err != nil && !ok {
			suspendMu.Lock()
			_ = os.Remove(suspendStatePath(user))
			_ = writeSuspendPassdb()
			suspendMu.Unlock()
			_ = applySuspendAliases(false)
			_ = radicaleSuspendSync()
		}
	}()
	if err != nil {
		return err
	}
	if err = applySuspendAliases(false); err != nil {
		return fmt.Errorf("forwarders: %w", err)
	}
	// Radicale does not read Dovecot's deny list. A fault there must not keep an account from
	// being suspended; the agent tries again at its next start.
	if err := radicaleSuspendSync(); err != nil {
		log.Printf("suspend %s: calendar logins stay open: %v", user, err)
	}
	for _, d := range st.Domains {
		_ = exec.Command("doveadm", "kick", "*@"+d).Run() // open IMAP/POP3 sessions
	}
	if out, err := exec.Command("usermod", "-e", "1", user).CombinedOutput(); err != nil {
		return fmt.Errorf("usermod -e: %s", lastLines(string(out), 2))
	}
	return nil
}

// mailUnsuspend lifts the block and delivers the spooled mail; the home must be open again.
// Any failure is an error, so the job fails and running unsuspend again retries: the state
// goes only after the expiry is back, and a retry without state still flushes the spool.
func mailUnsuspend(user string) error {
	if st, ok := loadSuspendState(user); ok {
		if out, err := exec.Command("usermod", "-e", st.Expire, user).CombinedOutput(); err != nil {
			return fmt.Errorf("usermod -e: %s", lastLines(string(out), 2))
		}
		suspendMu.Lock()
		err := os.Remove(suspendStatePath(user))
		if err == nil {
			err = writeSuspendPassdb()
		}
		suspendMu.Unlock()
		if err != nil {
			return err
		}
	}
	calendars := radicaleSuspendSync() // an error waits until the mail works again
	// Forwarders back before the flush: kept mail to them is forwarded. Postfix's reload returns
	// before its cleanup processes restart; a message pinned meanwhile is resubmitted by the filter.
	if err := applySuspendAliases(true); err != nil {
		return fmt.Errorf("forwarders: %w", err)
	}
	time.Sleep(2 * time.Second)
	left, err := flushSuspendSpool(user)
	if err != nil {
		return err
	}
	if left > 0 {
		return fmt.Errorf("%d kept message(s) could not be delivered yet (in %s); run unsuspend again", left, suspendSpoolDir(user))
	}
	if calendars != nil {
		return fmt.Errorf("calendar logins: %w", calendars)
	}
	return nil
}

// mailSuspendForget drops a terminated account's state and spooled mail; it returns how many
// kept messages went with it.
func mailSuspendForget(user string) int {
	if !usernameRE.MatchString(user) {
		return 0
	}
	suspendMu.Lock()
	defer suspendMu.Unlock()
	entries, _ := os.ReadDir(suspendSpoolDir(user))
	_ = os.Remove(suspendStatePath(user))
	_ = os.RemoveAll(suspendSpoolDir(user))
	if err := writeSuspendPassdb(); err != nil {
		log.Printf("suspend passdb: %v", err)
	}
	return len(entries)
}

// forgetSuspendAliases runs after mailSuspendForget, outside suspendMu.
func forgetSuspendAliases() {
	if err := applySuspendAliases(false); err != nil {
		log.Printf("suspend aliases: %v", err)
	}
}

// suspendSpool keeps a message for a suspended account's domain. held is false for every
// other recipient.
func suspendSpool(sender, recipient, message string) (held bool, err error) {
	at := strings.LastIndex(recipient, "@")
	if at < 0 {
		return false, nil
	}
	domain := strings.ToLower(recipient[at+1:])
	suspendMu.Lock()
	defer suspendMu.Unlock()
	user, ok := suspendedMailDomains()[domain]
	if !ok {
		return false, nil
	}
	_, err = writeSpooled(suspendSpoolDir(user), sender, recipient, message)
	return true, err
}

// flushSuspendSpool delivers spooled mail in arrival order. Anything Dovecot does not take (a
// forwarder, a catch-all address, a domain hosted elsewhere now) goes through Postfix with its
// address mappings (sendmail), which forwards, relays or bounces it.
func flushSuspendSpool(user string) (int, error) {
	flushMu.Lock() // two unsuspend runs must not deliver a message twice
	defer flushMu.Unlock()
	dir := suspendSpoolDir(user)
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	left := 0
	for _, e := range entries { // ReadDir sorts by name: the padded nanosecond prefix
		path := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(path)
		var m spooledMail
		if err != nil || json.Unmarshal(raw, &m) != nil {
			left++
			continue
		}
		// A forwarder wins over a mailbox of the same address, as in Postfix.
		if aliasExpands(m.Recipient) || deliverLocal(m.Sender, m.Recipient, m.body()) != nil {
			if err := resubmit(m.Sender, m.Recipient, m.body()); err != nil {
				log.Printf("unsuspend %s: spooled mail for %s: %v", user, m.Recipient, err)
				left++
				continue
			}
		} else {
			mailArchiveCopy(nil, m.Sender, m.Recipient, m.body()) // a resubmitted one passes the filter
		}
		_ = os.Remove(path)
	}
	if left == 0 {
		_ = os.Remove(dir)
	}
	return left, nil
}

// resubmitHeader marks a message the filter gave back to Postfix, so it is not given back twice.
const resubmitHeader = "X-Otono-Resubmitted:"

// resubmit gives a message to Postfix's sendmail: unlike reinject it expands forwarders.
// The envelope checks are the filter's own (VERP and SRS senders pass).
func resubmit(sender, recipient, message string) error {
	if !validEnvelopeRecipient(recipient) {
		return fmt.Errorf("invalid recipient %q", recipient)
	}
	if sender == "" {
		sender = "<>" // a bounce stays a bounce
	} else if !validEnvelopeRecipient(sender) {
		return fmt.Errorf("invalid sender %q", sender)
	}
	cmd := exec.Command("/usr/sbin/sendmail", "-i", "-f", sender, "--", recipient)
	if !strings.Contains(headerBlock(message), resubmitHeader) {
		message = resubmitHeader + " yes\r\n" + message
	}
	cmd.Stdin = strings.NewReader(message)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("sendmail: %s", lastLines(string(out), 2))
	}
	return nil
}

// aliasKeepsCopy reports whether address is a destination of its own forwarder ("a@d a@d,x@y"): a
// mailbox that keeps a copy of what it forwards.
func aliasKeepsCopy(address string) bool {
	aliases, _ := os.ReadFile("/etc/postfix/otono-aliases")
	return aliasNamesItself(string(aliases), strings.ToLower(address))
}

func aliasNamesItself(aliases, address string) bool {
	for _, line := range strings.Split(strings.ToLower(aliases), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == address {
			return slices.Contains(strings.Split(f[1], ","), address)
		}
	}
	return false
}

// aliasExpands reports whether Postfix's own alias maps rewrite this address: a forwarder, or
// an address that is no mailbox in a domain with a catch-all.
func aliasExpands(recipient string) bool {
	rcpt := strings.ToLower(recipient)
	at := strings.LastIndex(rcpt, "@")
	if at < 0 {
		return false
	}
	aliases, _ := os.ReadFile("/etc/postfix/otono-aliases")
	for _, line := range strings.Split(string(aliases), "\n") {
		// An identity line ("a@d a@d") rewrites nothing.
		if f := strings.Fields(line); len(f) >= 2 && strings.ToLower(f[0]) == rcpt && strings.ToLower(strings.Join(f[1:], " ")) != rcpt {
			return true
		}
	}
	// Mailboxes and list addresses (otono-mailboxes) have identity lines in the catch-all file.
	boxes, _ := os.ReadFile("/etc/postfix/otono-mailboxes")
	for _, line := range strings.Split(string(boxes), "\n") {
		if f := strings.Fields(line); len(f) >= 1 && strings.ToLower(f[0]) == rcpt {
			return false
		}
	}
	// A parked catch-all ("#@d", domain routed elsewhere) matches neither line and rewrites nothing.
	raw, _ := os.ReadFile(catchallPath)
	text := "\n" + string(raw)
	return strings.Contains(text, "\n"+rcpt+" ") || strings.Contains(text, "\n@"+rcpt[at+1:]+" ")
}

// headerBlock is the message's header section.
func headerBlock(message string) string {
	if i := strings.Index(message, "\r\n\r\n"); i >= 0 {
		return message[:i]
	}
	if i := strings.Index(message, "\n\n"); i >= 0 {
		return message[:i]
	}
	return message
}
