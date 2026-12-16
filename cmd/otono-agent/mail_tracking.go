package main

// Delivery tracking (mail.tracking): the Postfix lines of /var/log/maillog turned into one
// row per message and recipient (time, sender, recipient, status, DSN, relay, reason), the
// way a delivery report shows them. An account sees only rows whose sender or
// recipient domain is exactly one of its domains, which the panel sends; the agent checks
// the names again.

import (
	"bufio"
	"errors"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const mailLogPath = "/var/log/maillog"

// shortcut: reads the last 64 MB of the current maillog only, not rotated files; read
// maillog-* too when customers ask for more than the current rotation (a week by default).
const mailLogTail = 64 << 20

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
}

// trackMessage collects the lines of one queue ID.
type trackMessage struct {
	first      time.Time
	from       string
	messageID  string
	client     string
	recipients map[string]*trackEntry
	order      []string
}

func mailTracking(payload map[string]any) (map[string]any, error) {
	filter := strings.ToLower(strings.TrimSpace(str(payload, "filter")))
	if len(filter) > 200 {
		return nil, errors.New("filter too long")
	}
	limit := intValue(payload, "limit", 300)
	if limit < 1 || limit > 2000 {
		limit = 300
	}
	var domains []string
	scoped := payload["domains"] != nil
	for _, d := range stringList(payload["domains"]) {
		d = strings.ToLower(strings.TrimSpace(d))
		if !domainRE.MatchString(d) {
			return nil, errors.New("invalid domain")
		}
		domains = append(domains, d)
	}
	if scoped && len(domains) == 0 {
		return map[string]any{"entries": []trackEntry{}, "count": 0}, nil // an account without domains sees nothing
	}
	f, err := os.Open(mailLogPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > mailLogTail {
		_, _ = f.Seek(st.Size()-mailLogTail, io.SeekStart)
	}
	entries := parseMailLog(f, time.Now())
	out := []trackEntry{}
	for _, e := range entries {
		if scoped && !inDomains(e.From, domains) && !inDomains(e.To, domains) {
			continue
		}
		if filter != "" && !strings.Contains(strings.ToLower(e.From+" "+e.To+" "+e.QueueID+" "+e.MessageID+" "+e.Status), filter) {
			continue
		}
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if len(out) > limit {
		out = out[:limit]
	}
	return map[string]any{"entries": out, "count": len(out)}, nil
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
	var order []string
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
		if m == nil {
			m = &trackMessage{first: at, recipients: map[string]*trackEntry{}}
			msgs[id] = m
			order = append(order, id)
		}
		switch {
		case strings.HasPrefix(rest, "client="):
			m.client = strings.TrimPrefix(rest, "client=")
		case strings.HasPrefix(rest, "message-id="):
			m.messageID = strings.Trim(strings.TrimPrefix(rest, "message-id="), "<>")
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
			e.Status, e.Reason = status, reason
		}
	}
	out := []trackEntry{}
	for _, id := range order {
		m := msgs[id]
		if len(m.order) == 0 {
			if m.from == "" {
				continue // only a client= or cleanup line: not a message yet
			}
			out = append(out, trackEntry{Time: m.first, QueueID: id, From: m.from, Status: "accepted", MessageID: m.messageID, Client: m.client})
			continue
		}
		for _, to := range m.order {
			e := *m.recipients[to]
			e.QueueID, e.From, e.MessageID, e.Client = id, m.from, m.messageID, m.client
			out = append(out, e)
		}
	}
	return append(out, rejects...)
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
