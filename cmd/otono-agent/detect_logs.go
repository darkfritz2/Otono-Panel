package main

// Site-compromise detections, part 2: the Postfix log (outgoing messages per sender per
// hour, detect.mail) and the sites' access logs (password attacks and requests to PHP in
// upload folders, detect.weblog). Only bounded tails of root-owned logs are read.

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// tailFile returns at most max bytes from the end of a root-owned log, starting at a
// line boundary. A symlink in place of the log is refused.
func tailFile(path string, max int64) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file: " + path)
	}
	offset := info.Size() - max
	if offset < 0 {
		offset = 0
	}
	raw, err := io.ReadAll(io.NewSectionReader(file, offset, info.Size()-offset))
	if err != nil {
		return nil, err
	}
	if offset > 0 {
		if i := strings.IndexByte(string(raw), '\n'); i >= 0 {
			raw = raw[i+1:]
		}
	}
	return raw, nil
}

// ---- mail ----

var (
	mailQIDRE  = regexp.MustCompile(`postfix(?:/[a-z0-9_-]+)*/(pickup|smtpd|qmgr)\[\d+\]: ([0-9A-Za-z]{5,40}): (.*)$`)
	mailUIDRE  = regexp.MustCompile(`\buid=(\d+)\b`)
	mailSASLRE = regexp.MustCompile(`\bsasl_username=([^,\s]{1,200})`)
	// The last field of the line: a sender address could hold "nrcpt=0" itself.
	mailNRcptRE = regexp.MustCompile(`, nrcpt=(\d+) \([^()]*\)\s*$`)
)

// logTime reads the time at the start of a syslog line: ISO 8601 (rsyslog's high
// precision format) or the traditional "Dec 11 19:40:01" in local time.
func logTime(line string, now time.Time) (time.Time, bool) {
	if len(line) >= 25 && line[4] == '-' && line[10] == 'T' {
		end := strings.IndexByte(line, ' ')
		if end > 0 {
			if t, err := time.Parse(time.RFC3339Nano, line[:end]); err == nil {
				return t.UTC(), true
			}
		}
	}
	if len(line) < 15 {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("Jan _2 15:04:05", line[:15], time.Local)
	if err != nil {
		return time.Time{}, false
	}
	t = t.AddDate(now.Year(), 0, 0)
	if t.After(now.Add(24 * time.Hour)) { // December's lines read in January
		t = t.AddDate(-1, 0, 0)
	}
	return t.UTC(), true
}

// mailCount is the messages one sender submitted in one clock hour (UTC).
type mailCount struct {
	Hour   string `json:"hour"`   // 2006-01-02T15:00:00Z
	Kind   string `json:"kind"`   // uid (sendmail, PHP mail(); "user" once named) or sasl (SMTP login)
	Sender string `json:"sender"` // the uid or the login
	Count  int    `json:"count"`  // recipients, as Postfix's nrcpt counts them
}

// parseMailCounts counts recipients per sender per hour for messages first queued at or
// after since. A message is counted once (qmgr logs it again on every retry); mail the
// content filter re-injects has no uid or login and is not counted twice.
func parseMailCounts(r io.Reader, since, now time.Time) []mailCount {
	sender := map[string]string{} // qid -> "uid\x00N" or "sasl\x00login"
	counted := map[string]bool{}
	counts := map[[3]string]int{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		m := mailQIDRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		qid, rest := m[2], m[3]
		switch m[1] {
		case "pickup":
			if u := mailUIDRE.FindStringSubmatch(rest); u != nil {
				sender[qid] = "uid\x00" + u[1]
			}
		case "smtpd":
			if s := mailSASLRE.FindStringSubmatch(rest); s != nil {
				sender[qid] = "sasl\x00" + strings.ToLower(s[1])
			}
		case "qmgr":
			who, known := sender[qid]
			n := mailNRcptRE.FindStringSubmatch(rest)
			if !known || n == nil || counted[qid] {
				continue
			}
			counted[qid] = true
			t, ok := logTime(line, now)
			if !ok || t.Before(since) {
				continue
			}
			rcpt, _ := strconv.Atoi(n[1])
			parts := strings.SplitN(who, "\x00", 2)
			counts[[3]string{t.Truncate(time.Hour).Format(time.RFC3339), parts[0], parts[1]}] += rcpt
		}
	}
	out := []mailCount{}
	for key, n := range counts {
		out = append(out, mailCount{Hour: key[0], Kind: key[1], Sender: key[2], Count: n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	if len(out) > 5000 {
		out = out[:5000]
	}
	return out
}

// detectMail is the detect.mail operation: hourly counts of the last 3 hours from the
// Postfix log, and the queue size with the senders holding most of it.
func detectMail(payload map[string]any) (map[string]any, error) {
	now := time.Now()
	since := now.UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	counts := []mailCount{}
	logErr := ""
	if raw, err := tailFile("/var/log/maillog", 64<<20); err == nil {
		counts = parseMailCounts(bytes.NewReader(raw), since, now)
		// otonod knows accounts by name: a uid becomes its user name, other uids are dropped.
		names := map[string]string{}
		kept := counts[:0]
		for _, c := range counts {
			if c.Kind == "uid" {
				name, seen := names[c.Sender]
				if !seen {
					if account, err := user.LookupId(c.Sender); err == nil {
						if _, _, err := panelUser(account.Username); err == nil {
							name = account.Username
						}
					}
					names[c.Sender] = name
				}
				if name == "" {
					continue
				}
				c.Kind, c.Sender = "user", name
			}
			kept = append(kept, c)
		}
		counts = kept
	} else {
		logErr = err.Error()
	}
	total, deferred := 0, 0
	bySender := map[string]int{}
	queueErr := ""
	if err := eachQueued(func(m queueMessage) {
		total++
		if m.Queue == "deferred" {
			deferred++
		}
		if at := strings.LastIndexByte(m.Sender, '@'); at >= 0 {
			bySender[strings.ToLower(m.Sender[at+1:])]++
		}
	}); err != nil {
		queueErr = err.Error()
	}
	type domainCount struct {
		Domain string `json:"domain"`
		Count  int    `json:"count"`
	}
	top := []domainCount{}
	for domain, n := range bySender {
		if domainRE.MatchString(domain) {
			top = append(top, domainCount{domain, n})
		}
	}
	sort.Slice(top, func(i, j int) bool { return top[i].Count > top[j].Count })
	if len(top) > 200 {
		top = top[:200]
	}
	return map[string]any{"counts": counts, "queue": map[string]any{"total": total, "deferred": deferred, "bySenderDomain": top},
		"logError": logErr, "queueError": queueErr}, nil
}

// ---- access logs ----

// detectLogRe is accessLogRe (web_stats.go) with Apache's \" escapes allowed inside the
// quoted fields: a quote in the URL must not hide the request from the checks.
var detectLogRe = regexp.MustCompile(`^"?(\S+) \S+ \S+ \[([^\]]+)\] "((?:[^"\\]|\\.)*)" ([0-9]{3}) (\S+)`)

// normalPath decodes and tidies a request path the way the web server does before it
// picks a file: %xx decoded, repeated and trailing slashes dropped. Case is kept: the
// path names a file on a case-sensitive disk (the quarantine action uses it).
func normalPath(path string) string {
	if decoded, err := url.PathUnescape(path); err == nil {
		path = decoded
	}
	for strings.Contains(path, "//") {
		path = strings.ReplaceAll(path, "//", "/")
	}
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	return path
}

// Login endpoints of the common applications, by the path a POST goes to.
var loginPaths = []struct{ app, path string }{
	{"wordpress", "/wp-login.php"},
	{"wordpress-xmlrpc", "/xmlrpc.php"},
	{"joomla", "/administrator/index.php"},
	{"opencart", "/admin/index.php"},
}

// Folders that hold uploaded files. A PHP file answering 2xx from one is a webshell sign.
var uploadPHPRE = regexp.MustCompile(`(?i)^/(?:[^?#]*/)?(?:wp-content/uploads|uploads|upload|images|image/cache|image/catalog|img|media/upload|files)/[^?#]*\.(?:php\d?|phtml|pht|phar)(?:[/?#]|$)`)

// webCounters is what one site's log gives for one hour.
type webCounters struct {
	Hour        string         `json:"hour"`
	LoginPosts  map[string]int `json:"loginPosts"` // per app
	TopIPs      map[string]int `json:"topIPs"`     // login POSTs per client address
	UploadsHits []webHit       `json:"uploadHits"`
}

// webHit is one request to PHP in an upload folder.
type webHit struct {
	Path   string `json:"path"`
	IP     string `json:"ip"`
	Status int    `json:"status"`
	Count  int    `json:"count"`
}

// parseAccessLog counts login POSTs and upload-folder PHP hits per hour from since on.
func parseAccessLog(r io.Reader, since time.Time) []webCounters {
	hours := map[string]*webCounters{}
	ipCounts := map[string]map[string]int{}
	hits := map[string]map[string]*webHit{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		m := detectLogRe.FindStringSubmatch(scanner.Text())
		if m == nil {
			continue
		}
		t, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[2])
		if err != nil || t.Before(since) {
			continue
		}
		hour := t.UTC().Truncate(time.Hour).Format(time.RFC3339)
		request := strings.Fields(m[3])
		if len(request) < 2 {
			continue
		}
		method, target := request[0], request[1]
		path := target
		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		path = normalPath(path)
		ip := m[1]
		if _, err := netip.ParseAddr(ip); err != nil {
			continue
		}
		status, _ := strconv.Atoi(m[4])
		c := hours[hour]
		if c == nil {
			c = &webCounters{Hour: hour, LoginPosts: map[string]int{}, TopIPs: map[string]int{}}
			hours[hour], ipCounts[hour], hits[hour] = c, map[string]int{}, map[string]*webHit{}
		}
		if method == "POST" {
			for _, lp := range loginPaths {
				// OpenCart's admin login also posts to /admin/index.php?route=common/login.
				if strings.EqualFold(path, lp.path) {
					c.LoginPosts[lp.app]++
					ipCounts[hour][ip]++
					break
				}
			}
		}
		if status >= 200 && status < 300 && (uploadPHPRE.MatchString(target) || uploadPHPRE.MatchString(path)) {
			key := path + "\x00" + ip
			if h := hits[hour][key]; h != nil {
				h.Count++
			} else if len(hits[hour]) < 100 {
				hits[hour][key] = &webHit{Path: cleanText(path, 300), IP: ip, Status: status, Count: 1}
			}
		}
	}
	out := []webCounters{}
	for hour, c := range hours {
		type ipn struct {
			ip string
			n  int
		}
		list := []ipn{}
		for ip, n := range ipCounts[hour] {
			list = append(list, ipn{ip, n})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].n > list[j].n })
		for i := 0; i < len(list) && i < 10; i++ {
			c.TopIPs[list[i].ip] = list[i].n
		}
		for _, h := range hits[hour] {
			c.UploadsHits = append(c.UploadsHits, *h)
		}
		out = append(out, *c)
	}
	return out
}

// detectWeblog is the detect.weblog operation. Payload: domains (the node's live sites).
// Each log is read from its last 32 MB, the last 2 hours counted.
func detectWeblog(payload map[string]any) (map[string]any, error) {
	since := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	sites := map[string]any{}
	errs := map[string]string{}
	for _, domain := range anyStrings(payload["domains"]) {
		domain = strings.ToLower(domain)
		if !domainRE.MatchString(domain) || len(sites)+len(errs) >= 2000 {
			continue
		}
		raw, err := tailFile("/var/log/httpd/otono-"+strings.ReplaceAll(domain, ".", "_")+"-access.log", 32<<20)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				errs[domain] = err.Error()
			}
			continue
		}
		sites[domain] = parseAccessLog(bytes.NewReader(raw), since)
	}
	return map[string]any{"sites": sites, "errors": errs}, nil
}

// detectMailHold is the detect.mailhold operation. hold: puts on hold every queued message
// whose sender's domain is exactly one of domains, and returns their ids. release: releases
// only the ids a hold returned, so mail held for other reasons stays held.
func detectMailHold(payload map[string]any) (map[string]any, error) {
	if msScored() {
		return nil, errMSHold
	}
	ids := []string{}
	switch str(payload, "action") {
	case "hold":
		domains := map[string]bool{}
		for _, d := range anyStrings(payload["domains"]) {
			d = strings.ToLower(strings.TrimSpace(d))
			if domainRE.MatchString(d) {
				domains[d] = true
			}
		}
		if len(domains) == 0 {
			return nil, errors.New("no valid domain")
		}
		err := eachQueued(func(m queueMessage) {
			at := strings.LastIndex(m.Sender, "@")
			if at < 0 || m.Queue == "hold" || len(ids) >= 20000 || !domains[strings.ToLower(m.Sender[at+1:])] {
				return
			}
			ids = append(ids, m.ID)
		})
		if err != nil {
			return nil, err
		}
	case "release":
		for _, id := range anyStrings(payload["ids"]) {
			if queueIDRE.MatchString(id) && len(ids) < 20000 {
				ids = append(ids, id)
			}
		}
	default:
		return nil, errors.New("action must be hold or release")
	}
	if len(ids) == 0 {
		return map[string]any{"ids": ids, "count": 0}, nil
	}
	flag := "-h"
	if str(payload, "action") == "release" {
		flag = "-H"
	}
	// "-" reads the ids from stdin: no argument list limit. A message that left the queue
	// meanwhile is reported by postsuper and skipped.
	cmd := exec.Command("postsuper", flag, "-")
	cmd.Stdin = strings.NewReader(strings.Join(ids, "\n") + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, errors.New(lastLines(string(out), 2))
	}
	return map[string]any{"ids": ids, "count": postsuperCount(string(out), len(ids))}, nil
}

// postsuperCountRE reads postsuper's summary ("Placed on hold: 3 messages", "Released from
// hold: 1 message"): ids of messages that left the queue meanwhile are not counted.
var postsuperCountRE = regexp.MustCompile(`(?:Placed on hold|Released from hold): (\d+) messages?`)

// postsuperCount is the number postsuper reports, or fallback when it prints no summary.
func postsuperCount(out string, fallback int) int {
	if m := postsuperCountRE.FindStringSubmatch(out); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			return n
		}
	}
	return fallback
}
