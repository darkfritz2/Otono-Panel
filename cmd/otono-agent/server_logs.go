package main

// The server's logs in one place (server.logs; docs/SERVER_TOOLS.md): the newest lines of a fixed
// list of logs, read from their file or from the journal. The panel names a log, never a path.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

type serverLog struct {
	key, label string
	files      []string // the first one that is there; none: the journal
	journal    []string // journalctl's choice of entries
}

var serverLogs = []serverLog{
	{"panel", "Panel", nil, []string{"--unit=otonod"}},
	{"agent", "Agent (changes to this server)", nil, []string{"--unit=otono-agent"}},
	{"web", "Web server (Apache) errors", []string{"/var/log/httpd/error_log"}, nil},
	{"nginx", "NGINX errors", []string{"/var/log/nginx/error.log"}, nil},
	{"openlitespeed", "OpenLiteSpeed", []string{"/usr/local/lsws/logs/error.log"}, nil},
	{"php", "PHP-FPM", []string{"/var/log/php-fpm/error.log"}, nil},
	{"mail", "Mail", []string{"/var/log/maillog"}, nil},
	{"mariadb", "MariaDB", []string{"/var/log/mariadb/mariadb.log"}, []string{"--unit=mariadb"}},
	{"dns", "DNS server", nil, []string{"--unit=named"}},
	{"ftp", "FTP", nil, []string{"--identifier=pure-ftpd"}},
	{"signin", "Sign-ins (SSH, sudo)", []string{"/var/log/secure"}, nil},
	{"csf", "CSF and lfd", []string{"/var/log/lfd.log"}, nil},
	{"fail2ban", "fail2ban", []string{"/var/log/fail2ban.log"}, nil},
	{"cron", "Cron", []string{"/var/log/cron"}, nil},
	{"packages", "Installed and updated packages", []string{"/var/log/dnf.rpm.log"}, nil},
	{"certificates", "Let's Encrypt", []string{"/var/log/letsencrypt/letsencrypt.log"}, nil},
	{"problems", "Errors of all services", nil, []string{"--priority=err"}},
	{"system", "Whole system", nil, []string{"--priority=info"}},
}

const (
	serverLogTail = 32 << 20 // how much of a file is searched
	serverLogMax  = 2000     // lines in one answer
	serverLogLine = 4000     // bytes of one line: a query in an error can be megabytes
)

// readServerLogs is the op server.logs {source, search, lines}: the lines that hold the search text,
// the newest first. Without a source: only which logs this server has.
func readServerLogs(payload map[string]any) (map[string]any, error) {
	sources, chosen := []map[string]any{}, serverLog{}
	for _, l := range serverLogs {
		if l.journal == nil && l.file() == "" {
			continue // a program that is not on this server
		}
		sources = append(sources, map[string]any{"key": l.key, "label": l.label})
		if l.key == str(payload, "source") {
			chosen = l
		}
	}
	result := map[string]any{"sources": sources}
	if str(payload, "source") == "" {
		return result, nil
	}
	if chosen.key == "" {
		return nil, errors.New("this server does not have that log")
	}
	search := str(payload, "search")
	if len(search) > 200 || strings.ContainsAny(search, "\n\r\x00") {
		return nil, errors.New("the search text is not valid")
	}
	limit := int(min(max(intValue(payload, "lines", 200), 1), serverLogMax))
	lines, from, err := chosen.read(search, limit)
	if err != nil {
		return nil, err
	}
	result["lines"], result["from"] = lines, from
	return result, nil
}

func (l serverLog) file() string {
	i := slices.IndexFunc(l.files, func(path string) bool { info, err := os.Lstat(path); return err == nil && info.Mode().IsRegular() })
	if i < 0 {
		return ""
	}
	return l.files[i]
}

// read returns up to limit lines, the newest first, and where they are from.
func (l serverLog) read(search string, limit int) ([]string, string, error) {
	if path := l.file(); path != "" {
		raw, err := tailFile(path, serverLogTail)
		if err != nil {
			return nil, "", err
		}
		return newestLines(string(raw), search, limit), path, nil
	}
	args := append([]string{"--no-pager", "--quiet", "--output=short-iso", "--no-hostname", "--reverse", fmt.Sprintf("--lines=%d", limit)}, l.journal...)
	if search != "" {
		args = append(args, "--case-sensitive=false", "--grep="+regexp.QuoteMeta(search))
	}
	out, err := runFor(45*time.Second, "journalctl", args...)
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) { // it took too long, or did not start
		return nil, "", err
	}
	if err != nil && strings.TrimSpace(out) != "" { // no line found is an error without a word
		return nil, "", errors.New("journalctl: " + lastLines(out, 2))
	}
	lines := []string{}
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		if line != "" {
			lines = append(lines, logLine(line))
		}
	}
	return lines, "journal", nil
}

// newestLines goes back from the end of the text.
func newestLines(text, search string, limit int) []string {
	found := []string{}
	search = strings.ToLower(search)
	for text = strings.TrimRight(text, "\n"); text != "" && len(found) < limit; {
		cut := strings.LastIndexByte(text, '\n')
		line := text[cut+1:]
		text = text[:max(cut, 0)]
		if strings.TrimSpace(line) != "" && strings.Contains(strings.ToLower(line), search) {
			found = append(found, logLine(line))
		}
	}
	return found
}

// logLine is what the page shows of a line: cut, and valid text whatever a visitor sent.
func logLine(line string) string {
	line = strings.TrimRight(line, "\r")
	if len(line) > serverLogLine {
		line = line[:serverLogLine] + " …"
	}
	if !utf8.ValidString(line) {
		line = strings.ToValidUTF8(line, "?")
	}
	return line
}
