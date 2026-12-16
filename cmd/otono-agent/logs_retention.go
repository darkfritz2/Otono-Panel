package main

// Log retention (logs.retention): how often logs rotate and how many old ones are kept. The
// package rules for Apache (/var/log/httpd: every site's access and error log), the system
// logs (messages, secure, maillog, cron) and PHP-FPM name no period or count of their own,
// so the defaults at the top of /etc/logrotate.conf decide. Only those top-level lines are
// changed; rules that set their own (MariaDB: monthly, 6) keep them.

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const logrotateConf = "/etc/logrotate.conf"

var logRetentionMu sync.Mutex // read, write and roll back as one

var (
	logPeriodRE = regexp.MustCompile(`^(daily|weekly|monthly|yearly)$`)
	logRotateRE = regexp.MustCompile(`^rotate\s+([0-9]+)$`)
)

type logRetention struct {
	Period   string `json:"period"`
	Rotate   int    `json:"rotate"`
	Compress bool   `json:"compress"`
}

// logRetentionParse reads the top-level defaults (lines outside { } blocks).
func logRetentionParse(text string) logRetention {
	r := logRetention{Period: "weekly", Rotate: 4}
	depth := 0
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(line)
		if depth == 0 {
			switch {
			case logPeriodRE.MatchString(l):
				r.Period = l
			case logRotateRE.MatchString(l):
				r.Rotate, _ = strconv.Atoi(logRotateRE.FindStringSubmatch(l)[1])
			case l == "compress":
				r.Compress = true
			case l == "nocompress":
				r.Compress = false
			}
		}
		if !strings.HasPrefix(l, "#") { // a brace in a comment opens nothing
			depth += strings.Count(l, "{") - strings.Count(l, "}")
		}
	}
	return r
}

// logRetentionRender changes the top-level default lines of text to r and adds any missing.
func logRetentionRender(text string, r logRetention) string {
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines)+3)
	depth := 0
	seen := map[string]bool{}
	for _, line := range lines {
		l := strings.TrimSpace(line)
		if depth == 0 {
			switch {
			case logPeriodRE.MatchString(l):
				if !seen["period"] {
					out = append(out, r.Period)
				}
				seen["period"] = true
				continue
			case logRotateRE.MatchString(l):
				if !seen["rotate"] {
					out = append(out, "rotate "+strconv.Itoa(r.Rotate))
				}
				seen["rotate"] = true
				continue
			case l == "compress" || l == "nocompress" || l == "#compress":
				if !seen["compress"] {
					if r.Compress {
						out = append(out, "compress")
					} else {
						out = append(out, "#compress")
					}
				}
				seen["compress"] = true
				continue
			}
		}
		if !strings.HasPrefix(l, "#") { // a brace in a comment opens nothing
			depth += strings.Count(l, "{") - strings.Count(l, "}")
		}
		out = append(out, line)
	}
	head := []string{}
	if !seen["period"] {
		head = append(head, r.Period)
	}
	if !seen["rotate"] {
		head = append(head, "rotate "+strconv.Itoa(r.Rotate))
	}
	if !seen["compress"] && r.Compress {
		head = append(head, "compress")
	}
	return strings.Join(append(head, out...), "\n")
}

// logsRetention: action status (default) or save {period, rotate, compress}.
func logsRetention(payload map[string]any) (map[string]any, error) {
	logRetentionMu.Lock()
	defer logRetentionMu.Unlock()
	raw, err := os.ReadFile(logrotateConf)
	if err != nil {
		return nil, err
	}
	if str(payload, "action") == "save" {
		r := logRetention{Period: str(payload, "period"), Rotate: intValue(payload, "rotate", 0)}
		r.Compress, _ = payload["compress"].(bool)
		if !logPeriodRE.MatchString(r.Period) || r.Period == "yearly" {
			return nil, errors.New("period: daily, weekly or monthly")
		}
		if r.Rotate < 1 || r.Rotate > 400 {
			return nil, errors.New("rotate: 1 to 400 old logs")
		}
		next := logRetentionRender(string(raw), r)
		if err := writeFileAtomic(logrotateConf, []byte(next), 0644); err != nil {
			return nil, err
		}
		// -d reads every rule and changes nothing; a broken file is put back.
		if out, err := runFor(time.Minute, "logrotate", "-d", logrotateConf); err != nil {
			_ = writeFileAtomic(logrotateConf, raw, 0644)
			return nil, fmt.Errorf("logrotate refused the change: %s", lastLines(out, 2))
		}
		raw = []byte(next)
	}
	r := logRetentionParse(string(raw))
	sizes := map[string]int64{}
	for name, dir := range map[string]string{"web": "/var/log/httpd", "nginx": "/var/log/nginx", "all": "/var/log"} {
		if out, err := runFor(time.Minute, "du", "-sb", dir); err == nil {
			if f := strings.Fields(out); len(f) > 0 {
				sizes[name], _ = strconv.ParseInt(f[0], 10, 64)
			}
		}
	}
	return map[string]any{"period": r.Period, "rotate": r.Rotate, "compress": r.Compress, "sizes": sizes}, nil
}
