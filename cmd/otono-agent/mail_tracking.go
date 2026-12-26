package main

// Delivery tracking (mail.tracking): the Postfix lines of the mail log (mail_logfiles.go) turned into one
// row per message and recipient (time, sender, recipient, status, DSN, relay, reason), the
// way a delivery report shows them. An account sees only rows whose sender or
// recipient domain is exactly one of its domains, which the panel sends (the agent checks
// the names again), and the mail its own programs handed in, such as a cron job's output.

import (
	"bufio"
	"errors"
	"io"
	"os/user"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var (
	syslogPrefixRE = regexp.MustCompile(`^([A-Z][a-z]{2} [ 0-9]\d \d\d:\d\d:\d\d) \S+ (\S+?)(?:\[\d+\])?: (.*)$`)
	rfcPrefixRE    = regexp.MustCompile(`^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)) \S+ (\S+?)(?:\[\d+\])?: (.*)$`)
)

// trackEntry is one recipient of one message, or one rejected attempt.
type trackEntry struct {
	Time      time.Time `json:"time"`
	QueueID   string    `json:"queueId"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	Status    string    `json:"status"` // sent, deferred, bounced, expired, rejected, accepted
	DSN       string    `json:"dsn,omitempty"`
	Relay     string    `json:"relay,omitempty"`
	Delay     string    `json:"delay,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	MessageID string    `json:"messageId,omitempty"`
	Client    string    `json:"client,omitempty"`
	Login     string    `json:"login,omitempty"`   // the mailbox that signed in to send it
	Account   string    `json:"account,omitempty"` // who sent it; empty for mail from outside

	uid    string    // a program on this server handed it in as this user
	handed time.Time // and when
}

// trackMessage collects the lines of one queue ID.
type trackMessage struct {
	id         string
	first      time.Time
	from       string
	messageID  string
	client     string
	login      string
	uid        string
	handed     time.Time
	returned   bool            // our own filter handed it back to Postfix
	refiled    []*trackMessage // the same mail, back from the filter: one per recipient
	recipients map[string]*trackEntry
	order      []string
}

func mailTracking(payload map[string]any) (map[string]any, error) {
	filter := strings.ToLower(strings.TrimSpace(str(payload, "filter")))
	if len(filter) > 200 {
		return nil, errors.New("filter too long")
	}
	limit := intValue(payload, "limit", 100)
	if limit < 1 || limit > 10000 {
		limit = 100
	}
	now, status := time.Now(), str(payload, "status")
	from, to := now.AddDate(0, 0, -mailLogDays), now.Add(time.Hour)
	for key, at := range map[string]*time.Time{"from": &from, "to": &to} {
		if text := str(payload, key); text != "" {
			t, err := time.Parse(time.RFC3339, text)
			if err != nil {
				return nil, errors.New("invalid date")
			}
			*at = t
		}
	}
	var domains []string
	since := map[string]time.Time{}
	scoped := payload["domains"] != nil
	for _, d := range stringList(payload["domains"]) {
		d = strings.ToLower(strings.TrimSpace(d))
		if !domainRE.MatchString(d) {
			return nil, errors.New("invalid domain")
		}
		domains = append(domains, d)
	}
	begun, _ := payload["since"].(map[string]any)
	for d, text := range begun {
		text, _ := text.(string)
		at, err := time.Parse(time.RFC3339, text)
		if err != nil {
			return nil, errors.New("invalid date")
		}
		since[d] = at
	}
	if scoped && len(domains) == 0 {
		return map[string]any{"entries": []trackEntry{}, "count": 0, "counts": map[string]int{}}, nil // an account without domains sees nothing
	}
	username := str(payload, "username")
	if username != "" && !usernameRE.MatchString(username) {
		return nil, errors.New("invalid username")
	}
	domainOwner, _ := payload["owners"].(map[string]any) // domain: account, for the administrator's page
	sender := mailSender()
	mailLogMu.Lock()
	defer mailLogMu.Unlock()
	files := mailLogFiles(mailLogPath)
	lines, cut, done, err := mailLogOpen(files, from, to, now, mailLogMax)
	if err != nil {
		return nil, err
	}
	defer done()
	out, counts, total := []trackEntry{}, map[string]int{}, 0
	for _, e := range parseMailLog(lines, now) {
		if e.Time.Before(from) || !e.Time.Before(to) {
			continue
		}
		if e.uid == "0" && listForBounce(e.From) != nil {
			e.Account, _ = domainOwner[strings.ToLower(e.From[strings.LastIndex(e.From, "@")+1:])].(string)
		} else if e.uid == "0" && e.From != "" && !strings.HasPrefix(e.From, "root@") {
			e.Account = "" // handed in by the panel for somebody: kept mail after an unsuspend, a test
		} else if e.uid != "" {
			e.Account = sender(e.uid, e.handed)
		} else {
			e.Account = e.ownerByDomain(domainOwner)
		}
		domains := domains
		if len(since) > 0 { // mail from before the domain came to this account is another customer's
			domains = slices.DeleteFunc(slices.Clone(domains), func(d string) bool { return e.Time.Before(since[d]) })
		}
		own := username != "" && e.uid != "" && e.Account == username
		if scoped && !own && !inDomains(e.From, domains) && !inDomains(e.To, domains) && !inDomains(e.Login, domains) {
			continue
		}
		// Another account's mail to this one: its user and mailbox are not this customer's to see.
		if scoped && !own && !inDomains(e.Login, domains) {
			e.Account, e.Login = "", ""
		}
		if filter != "" && !strings.Contains(strings.ToLower(e.From+" "+e.To+" "+e.QueueID+" "+e.MessageID+" "+e.Status+" "+e.Login+" "+e.Account), filter) {
			continue
		}
		counts[e.Status]++ // of every status, for the buttons that choose one
		total++
		if status == "" || e.Status == status {
			out = append(out, e)
		}
	}
	matches := len(out)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if len(out) > limit {
		out = out[:limit]
	}
	result := map[string]any{"entries": out, "count": matches, "counts": counts, "total": total, "cut": cut}
	if oldest := mailLogStart(files, now); !oldest.IsZero() {
		result["oldest"] = oldest
	}
	return result, nil
}

// ownerByDomain is the account of the mailbox that signed in. Anybody can write any sender: that
// names nobody.
func (e trackEntry) ownerByDomain(owners map[string]any) string {
	name, _ := owners[strings.ToLower(e.Login[strings.LastIndex(e.Login, "@")+1:])].(string)
	return name
}

// mailSender names the user of a uid in the log. A new account can get the uid of a deleted one:
// lines older than its home folder are not its mail and stay without a name.
func mailSender() func(uid string, at time.Time) string {
	type owner struct {
		name  string
		since time.Time
	}
	known := map[string]owner{}
	return func(uid string, at time.Time) string {
		o, ok := known[uid]
		if !ok {
			if u, err := user.LookupId(uid); err == nil {
				o.name = u.Username
				if strings.HasPrefix(u.HomeDir, "/home/") {
					var st unix.Statx_t
					if unix.Statx(unix.AT_FDCWD, u.HomeDir, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BTIME, &st) != nil || st.Mask&unix.STATX_BTIME == 0 {
						o.name = ""
					}
					o.since = time.Unix(st.Btime.Sec, 0)
				}
			}
			known[uid] = o
		}
		if at.Before(o.since) {
			return ""
		}
		return o.name
	}
}

// inDomains reports whether the address's domain is exactly one of domains.
func inDomains(addr string, domains []string) bool {
	at := strings.LastIndex(addr, "@")
	if at < 0 {
		return false
	}
	d := strings.ToLower(addr[at+1:])
	for _, x := range domains {
		if d == x {
			return true
		}
	}
	return false
}

// parseMailLog reads syslog lines and returns one entry per message recipient (latest
// status wins) plus one per NOQUEUE reject. now dates the year-less syslog timestamps.
func parseMailLog(r io.Reader, now time.Time) []trackEntry {
	msgs := map[string]*trackMessage{}
	inFilter := map[string]*trackMessage{} // by Message-ID: mail Postfix has not finished yet
	var order []*trackMessage
	var rejects []trackEntry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		at, prog, msg, ok := splitSyslog(sc.Text(), now)
		if !ok || !strings.HasPrefix(prog, "postfix") {
			continue
		}
		if strings.HasPrefix(msg, "NOQUEUE: reject: ") {
			rejects = append(rejects, parseReject(at, msg))
			continue
		}
		id, rest, ok := strings.Cut(msg, ": ")
		if !ok || !queueIDRE.MatchString(id) {
			continue
		}
		m := msgs[id]
		// Postfix uses a queue ID again: another mail begins, with its own sender and recipients.
		again := m != nil && m.from+m.messageID != "" && (strings.HasPrefix(rest, "client=") || strings.HasPrefix(rest, "uid="))
		if m == nil || again {
			m = &trackMessage{id: id, first: at, recipients: map[string]*trackEntry{}}
			msgs[id] = m
			order = append(order, m)
		}
		switch {
		case strings.HasPrefix(rest, "client="):
			m.client, m.login = value(rest, "client="), value(rest, "sasl_username=")
			// Its client is our filter, not who sent it: unknown until the first queue ID is found.
			if m.returned = prog == reinjectName+"/smtpd"; m.returned {
				m.client = ""
			}
		case strings.HasPrefix(rest, "uid="):
			m.uid, _, _ = strings.Cut(strings.TrimPrefix(rest, "uid="), " ")
			m.from = angle(rest, "from=")
			m.handed = at
		case strings.HasPrefix(rest, "warn: "):
			if u := localSenderRE.FindStringSubmatch(rest); u != nil && !m.returned {
				m.uid, m.handed = u[1], at // a program here, over SMTP
			}
		case rest == "removed":
			if inFilter[m.messageID] == m {
				delete(inFilter, m.messageID)
			}
		case strings.HasPrefix(rest, "message-id="):
			m.messageID = strings.Trim(strings.TrimPrefix(rest, "message-id="), "<>")
			first := inFilter[m.messageID]
			switch {
			case m.returned && first != nil: // the filter hands a mail back before Postfix ends the first one
				m.client, m.login, m.uid, m.handed = first.client, first.login, first.uid, first.handed
				first.refiled = append(first.refiled, m)
			case m.returned || m.messageID == "":
			case first != nil && first != m && m.uid == "0" && m.client == "":
				// The filter gave the mail back to Postfix (resubmit, handleListMessage). What it sends
				// on for a forwarder is still the first sender's mail; a list's copies are the list's.
				if listForBounce(m.from) == nil {
					m.client, m.login, m.uid, m.handed = first.client, first.login, first.uid, first.handed
				}
				inFilter[m.messageID] = m
			case first != nil && first != m:
				// Two mails with one Message-ID, perhaps on purpose: nobody can tell whose comes back.
				inFilter[m.messageID] = &trackMessage{}
			default:
				inFilter[m.messageID] = m
			}
		case strings.HasPrefix(rest, "from=<"):
			m.from = angle(rest, "from=")
			if strings.Contains(rest, "status=expired") {
				for _, e := range m.recipients {
					if e.Status == "deferred" {
						e.Status, e.Time = "expired", at
					}
				}
			}
		case strings.HasPrefix(rest, "to=<"):
			to := angle(rest, "to=")
			e := m.recipients[to]
			if e == nil {
				e = &trackEntry{To: to}
				m.recipients[to] = e
				m.order = append(m.order, to)
			}
			e.Time = at
			e.Relay = value(rest, "relay=")
			e.Delay = value(rest, "delay=")
			e.DSN = value(rest, "dsn=")
			status, reason := statusOf(rest)
			switch {
			case status == "sent" && e.Relay == "otono-boxtrapper":
				status = filterStatus(reason)
			case status == "sent" && prog == "postfix/discard":
				status = "discarded" // Postfix says sent, but the mail is gone
			}
			e.Status, e.Reason = status, reason
		}
	}
	out := []trackEntry{}
	for _, m := range order {
		if len(m.order) == 0 {
			if m.from == "" {
				continue // only a client= or cleanup line: not a message yet
			}
			out = append(out, trackEntry{Time: m.first, QueueID: m.id, From: m.from, Status: "accepted", MessageID: m.messageID, Client: m.client, Login: m.login, uid: m.uid, handed: m.handed})
			continue
		}
		for _, to := range m.order {
			e := *m.recipients[to]
			if e.Relay == "otono-boxtrapper" && slices.ContainsFunc(m.refiled, func(r *trackMessage) bool { return r.recipients[to] != nil }) {
				continue // the line of the mail that came back says what happened
			}
			e.QueueID, e.From, e.MessageID, e.Client, e.Login, e.uid, e.handed = m.id, m.from, m.messageID, m.client, m.login, m.uid, m.handed
			out = append(out, e)
		}
	}
	return append(out, rejects...)
}

// filterStatus reads what our filter did with a mail, "delivered via otono-boxtrapper service
// (held-spam)". Without that word (a line of an older version) it most likely delivered it itself.
func filterStatus(reason string) string {
	_, action, _ := strings.Cut(reason, " service (")
	switch action = strings.TrimSuffix(action, ")"); {
	case strings.HasPrefix(action, "held-"), action == "challenged", action == "quarantined":
		return "filter"
	case action == "deleted", action == "discarded", action == "refused", action == "no-members", strings.HasPrefix(action, "dropped"):
		return "discarded"
	}
	return "sent"
}

// splitSyslog splits "Mmm dd hh:mm:ss host prog[pid]: msg" or the RFC 3339 form.
func splitSyslog(line string, now time.Time) (time.Time, string, string, bool) {
	if m := rfcPrefixRE.FindStringSubmatch(line); m != nil {
		t, err := time.Parse(time.RFC3339Nano, m[1])
		return t, m[2], m[3], err == nil
	}
	m := syslogPrefixRE.FindStringSubmatch(line)
	if m == nil {
		return time.Time{}, "", "", false
	}
	t, err := time.ParseInLocation("Jan _2 15:04:05", m[1], now.Location())
	if err != nil {
		return time.Time{}, "", "", false
	}
	t = t.AddDate(now.Year(), 0, 0)
	if t.After(now.Add(24 * time.Hour)) { // December lines read in January
		t = t.AddDate(-1, 0, 0)
	}
	return t, m[2], m[3], true
}

// parseReject reads "NOQUEUE: reject: RCPT from host[ip]: 554 5.7.1 <x>: reason; from=<a> to=<b> ...".
func parseReject(at time.Time, msg string) trackEntry {
	e := trackEntry{Time: at, Status: "rejected", From: angle(msg, "from="), To: angle(msg, "to=")}
	body := strings.TrimPrefix(msg, "NOQUEUE: reject: ")
	if i := strings.Index(body, " from "); i >= 0 {
		rest := body[i+len(" from "):]
		if j := strings.Index(rest, ": "); j >= 0 {
			e.Client = rest[:j]
			body = rest[j+2:]
		}
	}
	if i := strings.Index(body, "; from="); i >= 0 {
		body = body[:i]
	}
	e.Reason = body
	if f := strings.Fields(body); len(f) > 1 && strings.Count(f[1], ".") == 2 {
		e.DSN = f[1]
	}
	return e
}

// angle returns the address in key<...>, or "".
func angle(s, key string) string {
	i := strings.Index(s, key+"<")
	if i < 0 {
		return ""
	}
	rest := s[i+len(key)+1:]
	if j := strings.IndexByte(rest, '>'); j >= 0 {
		return rest[:j]
	}
	return ""
}

// value returns key's value up to the next comma.
func value(s, key string) string {
	i := strings.Index(s, key)
	if i < 0 {
		return ""
	}
	rest := s[i+len(key):]
	if j := strings.IndexByte(rest, ','); j >= 0 {
		rest = rest[:j]
	}
	return strings.TrimSpace(rest)
}

// statusOf reads "status=sent (250 2.0.0 Ok)" into ("sent", "250 2.0.0 Ok").
func statusOf(s string) (string, string) {
	i := strings.Index(s, "status=")
	if i < 0 {
		return "unknown", ""
	}
	rest := s[i+len("status="):]
	status, reason, _ := strings.Cut(rest, " ")
	reason = strings.TrimSpace(reason)
	if strings.HasPrefix(reason, "(") && strings.HasSuffix(reason, ")") {
		reason = reason[1 : len(reason)-1]
	}
	return status, reason
}
