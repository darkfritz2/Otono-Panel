package main

// Whose sender address is it. A mailbox, a script or a program of one account must not send as an
// address at a mail domain of another account on this server: such mail would leave with that
// domain's DKIM signature (OpenDKIM signs by the From header, mail_dkim.go). The control plane
// sends the owner of every mail domain of this server (mail.owners); two places use the list:
//
//   - the policy question at DATA (mail_localsender.go) refuses a wrong envelope sender while the
//     client is still connected: a signed-in mailbox, or a program on local SMTP whose user is known;
//   - the mail filter (boxtrapper.go) keeps, for the administrator, mail whose envelope sender or
//     From header names another account's domain: only it sees the headers, and mail handed to
//     sendmail (PHP mail(), cron) meets no policy question.
//
// Addresses at domains that are not hosted here, the null sender, root and system services pass.
// The switch "allowOtherSenders" of the SMTP checks turns both off.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// mailOwnersFile holds "domain account" lines. A variable for the tests.
var mailOwnersFile = "/etc/otono/mail-owners"

var mailOwnersCache struct {
	sync.Mutex
	mod    time.Time
	size   int64
	owners map[string]string
}

// mailOwners is the owner of every mail domain here. No file (a panel from before the list) gives an
// empty list: nothing is checked. A file that cannot be read is an error, and the caller must not
// let mail pass on it.
func mailOwners() (map[string]string, error) {
	info, err := os.Stat(mailOwnersFile)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	mailOwnersCache.Lock()
	defer mailOwnersCache.Unlock()
	if mailOwnersCache.owners != nil && info.ModTime().Equal(mailOwnersCache.mod) && info.Size() == mailOwnersCache.size {
		return mailOwnersCache.owners, nil
	}
	raw, err := os.ReadFile(mailOwnersFile)
	if err != nil {
		return nil, err
	}
	owners := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			owners[f[0]] = f[1]
		}
	}
	mailOwnersCache.mod, mailOwnersCache.size, mailOwnersCache.owners = info.ModTime(), info.Size(), owners
	return owners, nil
}

// mailOwnersSet is the op mail.owners: the whole list for this server, written in one piece.
func mailOwnersSet(payload map[string]any) (map[string]any, error) {
	given, ok := payload["owners"].(map[string]any)
	if !ok {
		return nil, errors.New("owners: a list of domain and account is required")
	}
	lines := make([]string, 0, len(given))
	for domain, value := range given {
		account, _ := value.(string)
		domain = strings.ToLower(domain)
		if !domainRE.MatchString(domain) || !usernameRE.MatchString(account) || reservedAccountNames[account] || account == "root" {
			return nil, fmt.Errorf("owners: invalid entry for %q", domain)
		}
		lines = append(lines, domain+" "+account)
	}
	sort.Strings(lines)
	body := strings.Join(lines, "\n")
	if body != "" {
		body += "\n"
	}
	if _, err := writeFileIfChanged(mailOwnersFile, []byte(body), 0600); err != nil {
		return nil, err
	}
	return map[string]any{"domains": len(lines)}, nil
}

// addressDomain is what follows the last @, in lower case.
func addressDomain(address string) string {
	return strings.ToLower(address[strings.LastIndex(address, "@")+1:])
}

// otherOwner names the account that owns the domain of address when that is not account; "" for
// its own domain and for one that is not hosted here. OpenDKIM signs exact domains only
// (SubDomains no), so a subdomain without its own entry has no owner.
func otherOwner(owners map[string]string, account, address string) string {
	if !strings.Contains(address, "@") {
		return ""
	}
	if owner := owners[addressDomain(address)]; owner != account {
		return owner
	}
	return ""
}

// loginAccount is the account of a signed-in mailbox: the owner of its domain, else the owner of the
// mailbox's files.
func loginAccount(owners map[string]string, login string) string {
	login = strings.ToLower(login)
	if owner := owners[addressDomain(login)]; owner != "" && strings.Contains(login, "@") {
		return owner
	}
	return mailboxAccount(login)
}

// senderPolicy answers the policy question at DATA for mail of a signed-in mailbox (login) or of a
// program of account: REJECT when the envelope sender is at another account's domain, else "". The
// mail filter looks at the From header afterwards.
func senderPolicy(login, account, sender string) string {
	if sender == "" || sendLimitConfig().AllowOtherSenders {
		return ""
	}
	owners, err := mailOwners()
	if err != nil {
		log.Printf("sender check: %v", err)
		return "DEFER 4.3.0 the sender cannot be checked now, try again later"
	}
	if login != "" && len(owners) > 0 {
		account = loginAccount(owners, login)
	}
	if account == "" || otherOwner(owners, account, sender) == "" {
		return ""
	}
	log.Printf("sender check: %s refused as envelope sender for the account %s: the domain is another account's", sender, account)
	return "REJECT 5.7.1 the sender address " + addressDomain(sender) + " belongs to another account on this server"
}

// localSenders hands the user of a program on local SMTP from the policy question to the mail
// filter: by Postfix's queue id and, for a server where MailScanner puts the mail into the queue
// again under a new id, by the client's address and port (master.cf passes both to the filter).
// In memory: after a restart of the agent the filter goes by the envelope sender's account.
var localSenders = struct {
	sync.Mutex
	seen map[string]localSender
}{seen: map[string]localSender{}}

type localSender struct {
	uid     int
	account string // "" for root, a system service or a user that is no panel account
	at      time.Time
}

var clientPortRE = regexp.MustCompile(`^[0-9]{1,5}$`)

// localSenderKeys: the names one connection's mail is remembered under.
func localSenderKeys(queueID, address, port string) []string {
	var keys []string
	if queueIDRE.MatchString(queueID) {
		keys = append(keys, "queue "+queueID)
	}
	if ip := net.ParseIP(address); ip != nil && clientPortRE.MatchString(port) && port != "0" {
		keys = append(keys, "client "+ip.String()+" "+port)
	}
	return keys
}

func noteLocalSender(queueID, address, port string, uid int, account string, now time.Time) {
	localSenders.Lock()
	defer localSenders.Unlock()
	if len(localSenders.seen) >= 40000 {
		for key, s := range localSenders.seen {
			if now.Sub(s.at) > 10*time.Minute {
				delete(localSenders.seen, key)
			}
		}
		if len(localSenders.seen) >= 40000 {
			return // a flood: the filter goes by the envelope sender for the rest
		}
	}
	for _, key := range localSenderKeys(queueID, address, port) {
		localSenders.seen[key] = localSender{uid: uid, account: account, at: now}
	}
}

// localSenderOf: an entry lives six hours, longer than mail waits for the filter in practice. A
// later connection from the same port has asked the policy question itself and replaced the entry.
func localSenderOf(queueID, address, port string, now time.Time) (localSender, bool) {
	localSenders.Lock()
	defer localSenders.Unlock()
	for _, key := range localSenderKeys(queueID, address, port) {
		if s, ok := localSenders.seen[key]; ok && now.Sub(s.at) <= 6*time.Hour {
			return s, true
		}
	}
	return localSender{}, false
}

// fromDomainRE finds every domain after an @ in a From header. It takes more than the one address a
// mail program would read (a name that holds an address counts too): what it must never do is miss
// the address OpenDKIM picks.
var fromDomainRE = regexp.MustCompile(`@([a-z0-9_-]+(?:\.[a-z0-9_-]+)+)`)

// fromDomains lists the domains named in every From header of message.
func fromDomains(message string) []string {
	// Unfolded first: an address may be broken over two lines right after the @.
	var values []string
	inFrom := false
	for _, line := range strings.Split(strings.ReplaceAll(message[:headerEnd(message)], "\r", ""), "\n") {
		if line != "" && (line[0] == ' ' || line[0] == '\t') {
			if inFrom {
				values[len(values)-1] += " " + line
			}
			continue
		}
		name, value, _ := strings.Cut(line, ":")
		if inFrom = strings.EqualFold(strings.TrimSpace(name), "from"); inFrom {
			values = append(values, value)
		}
	}
	var domains []string
	for _, value := range values {
		// As written, then without blanks, then without comments as well: an address may carry
		// both around the @ ("x@ (note) b.test"), and a quoted name can hold a bracket that
		// would swallow the address with the comment.
		value = strings.ToLower(value)
		tight := strings.Join(strings.Fields(value), "")
		for _, text := range []string{value, tight, withoutComments(tight, true), withoutComments(tight, false)} {
			for _, m := range fromDomainRE.FindAllStringSubmatch(text, -1) {
				if !slices.Contains(domains, m[1]) {
					domains = append(domains, m[1])
				}
			}
		}
	}
	return domains
}

// withoutComments drops (comments), nested ones too. A backslash takes the next character with
// it ("(\))" is one comment). With quotes, a bracket inside a "quoted name" is no comment; the
// caller reads both forms, because a lone quote would otherwise hide every comment after it.
func withoutComments(s string, quotes bool) string {
	var out strings.Builder
	depth, quoted := 0, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			if depth == 0 {
				out.WriteString(s[i : i+2])
			}
			i++
			continue
		case c == '"' && depth == 0 && quotes:
			quoted = !quoted
		case c == '(' && !quoted:
			depth++
			continue
		case c == ')' && !quoted && depth > 0:
			depth--
			continue
		}
		if depth == 0 {
			out.WriteByte(c)
		}
	}
	return out.String()
}

// passedSenders remembers, for an hour, the mail with a From at a hosted domain that came from that
// domain's own account. A Sieve redirect hands the same mail to sendmail as the user who redirects
// it: when that is another account, it looks like a forgery and is told apart only by this.
// Mail with such a From that came from another server is remembered too (outside): a redirect of it
// does not pass, since anyone can send that from outside, but nobody here wrote it.
var passedSenders = struct {
	sync.Mutex
	seen map[[sha256.Size]byte]passedMail
}{seen: map[[sha256.Size]byte]passedMail{}}

type passedMail struct {
	at      time.Time
	outside bool
}

// life: an hour for mail that may pass as a redirect. Mail from outside is only known, never
// passed, and is known for six hours: longer than Postfix waits between two tries of a deferred
// mail (maximal_backoff_time, 4000s).
func (m passedMail) life() time.Duration {
	if m.outside {
		return 6 * time.Hour
	}
	return time.Hour
}

// outsideWaits: the mail came from another server, so a redirect of it is not dropped when the
// kept mail is full. Each try keeps it known for the next one.
// shortcut: in memory, so a restart of the agent ends the wait and the next try drops the mail
// as any other; keep the fingerprints in a file when that matters.
func outsideWaits(message string, now time.Time) bool {
	seen, outside := passedSender(message, now)
	if seen && outside {
		notePassedSender(message, true, now)
	}
	return seen && outside
}

// printHeaders: what a reader sees of a mail and what says how its body is read.
var printHeaders = map[string]bool{"from": true, "sender": true, "reply-to": true, "to": true, "cc": true, "subject": true, "date": true,
	"message-id": true, "mime-version": true, "content-type": true, "content-transfer-encoding": true}

// mailPrint is the fingerprint of a message: the headers a reader sees (printHeaders, every one of
// a name: a second Subject must not ride along) and its body. A redirect changes none of them; a
// copy with another subject or recipient is another mail.
func mailPrint(message string) [sha256.Size]byte {
	end := headerEnd(message)
	var print strings.Builder
	keep := false
	for _, line := range strings.Split(strings.ReplaceAll(message[:end], "\r", ""), "\n") {
		if line != "" && (line[0] == ' ' || line[0] == '\t') {
			if keep {
				print.WriteString(" " + strings.TrimSpace(line))
			}
			continue
		}
		name, value, _ := strings.Cut(line, ":")
		name = strings.ToLower(strings.TrimSpace(name))
		if keep = printHeaders[name]; keep {
			print.WriteString("\n" + name + ":" + strings.TrimSpace(value))
		}
	}
	print.WriteString("\n\n" + strings.ReplaceAll(message[end:], "\r", ""))
	return sha256.Sum256([]byte(print.String()))
}

func notePassedSender(message string, outside bool, now time.Time) {
	passedSenders.Lock()
	defer passedSenders.Unlock()
	if len(passedSenders.seen) >= 50000 { // bounded: the oldest hour goes, and with nothing that old, everything
		for print, mail := range passedSenders.seen {
			if now.Sub(mail.at) > mail.life() {
				delete(passedSenders.seen, print)
			}
		}
		if len(passedSenders.seen) >= 50000 {
			passedSenders.seen = map[[sha256.Size]byte]passedMail{}
		}
	}
	print := mailPrint(message)
	if had := passedSenders.seen[print]; outside && !had.outside && now.Sub(had.at) <= time.Hour {
		return // a copy from outside does not undo what the owner's own account sent
	}
	passedSenders.seen[print] = passedMail{at: now, outside: outside}
}

// passedSender: the mail was seen within the hour; outside, when it came from another server.
func passedSender(message string, now time.Time) (seen, outside bool) {
	passedSenders.Lock()
	defer passedSenders.Unlock()
	mail, ok := passedSenders.seen[mailPrint(message)]
	return ok && now.Sub(mail.at) <= mail.life(), mail.outside
}

// otherSenderKeep is the mail filter's part: it keeps a message whose envelope sender or From header
// is at a domain of another account than the one that sent it. Kept, never bounced: a bounce would go
// to the very address that was forged. An error defers the message.
//
// Who sent it: the signed-in mailbox's account, the user that handed it to sendmail, or for local
// SMTP without a login the user the policy question found (localSenders). When that is not known
// (the agent restarted in between, or master.cf does not pass the queue id yet), the policy question
// has still checked the envelope sender, so the From header must be the envelope sender's account.
// Mail with a From at a hosted domain and an envelope sender elsewhere is then kept with the mail of
// the From domain's owner, marked as unproven.
func otherSenderKeep(payload map[string]any, sender, recipient, message string) (bool, error) {
	if loadSMTPChecks().AllowOtherSenders {
		return false, nil
	}
	owners, err := mailOwners()
	if err != nil {
		return true, fmt.Errorf("sender check: %w", err)
	}
	account, wrong := wrongSender(owners, payload, sender, message, time.Now())
	if wrong == "" {
		return false, nil
	}
	if !validEnvelopeRecipient(recipient) {
		return true, errors.New("invalid envelope recipient")
	}
	reason := "sender address of another account (" + wrong + ")"
	if !panelAccount(account) {
		// Local SMTP without a login, and nobody known to have sent it: it may be the owner's own
		// script after all. Kept with the owner's mail, never dropped; the admin decides.
		account, reason = wrong, "unproven sender (local, no login)"
		if !panelAccount(account) {
			return false, nil // the list names an account this server does not have
		}
	}
	log.Printf("sender check: mail from %s to %s names a domain of the account %s: kept for %s (%s)", sender, recipient, wrong, account, reason)
	outholdMu.Lock()
	defer outholdMu.Unlock()
	// A redirect of mail that came from another server: nobody here wrote it, so with the kept
	// mail full it waits in Postfix's queue instead of being dropped.
	if outholdFull(account, len(message)) && outsideWaits(message, time.Now()) {
		return true, fmt.Errorf("sender check: the kept mail of %s is full", account)
	}
	return true, outholdSpoolOrDrop(account, sender, recipient, message, reason)
}

// hostedFrom: a From header of message names a mail domain of this server.
func hostedFrom(owners map[string]string, message string) bool {
	return slices.ContainsFunc(fromDomains(message), func(domain string) bool { return owners[domain] != "" })
}

// wrongSender names the account that sent the message ("" when only the envelope sender's account is
// known and that is none) and the other account whose domain it names; wrong is "" for mail that passes.
func wrongSender(owners map[string]string, payload map[string]any, sender, message string, now time.Time) (account, wrong string) {
	client, ok := payload["client"].(map[string]any)
	if !ok || len(owners) == 0 {
		return "", ""
	}
	login, ip := strings.ToLower(str(client, "sasl")), str(client, "address")
	if login == "" && !localOrigin(ip) {
		if hostedFrom(owners, message) {
			notePassedSender(message, true, now) // for a redirect of it (otherSenderKeep)
		}
		return "", "" // from another server: its sender is SPF's and DMARC's matter
	}
	proven := true
	switch {
	case login != "":
		account = loginAccount(owners, login)
	case ip == "":
		if uid, ok := pickupUID(message); ok && uid < 1000 {
			return "", "" // root and system services: the panel's notices, lists, released mail
		}
		account = pickupAccount(message)
	default:
		if from, ok := localSenderOf(str(client, "queue"), ip, str(client, "port"), now); ok {
			if from.account == "" {
				return "", "" // root, a system service: as for sendmail above
			}
			account = from.account
		} else {
			account, proven = owners[addressDomain(sender)], false
		}
	}
	if account == "" && proven {
		return "", "" // not a panel account's mail: nobody to hold it against
	}
	froms := fromDomains(message)
	if proven {
		wrong = otherOwner(owners, account, sender)
	}
	for _, domain := range froms {
		if wrong == "" {
			wrong = otherOwner(owners, account, "@"+domain)
		}
	}
	if wrong == "" {
		if hostedFrom(owners, message) {
			notePassedSender(message, false, now)
		}
		return account, ""
	}
	if seen, outside := passedSender(message, now); login == "" && seen && !outside {
		return account, "" // a redirect of mail that its own account sent
	}
	return account, wrong
}
