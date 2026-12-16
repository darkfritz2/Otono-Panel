package main

// Failed logins from the system logs (SSH, Dovecot, Postfix, Pure-FTPd) for the panel's
// brute force protection. A cursor per log file remembers what was already reported.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// authEvent is one failed login.
type authEvent struct {
	Username string `json:"username"`
	IP       string `json:"ip"`
	Service  string `json:"service"`
}

var authCursors = "/var/lib/otono-agent/auth-cursors.json"

var (
	sshFailedRe  = regexp.MustCompile(`Failed password for (?:invalid user )?([A-Za-z0-9_.@-]+) from ([0-9a-fA-F:.]+)`)
	sshInvalidRe = regexp.MustCompile(`Invalid user ([A-Za-z0-9_.@-]+) from ([0-9a-fA-F:.]+)`)
	dovecotRe    = regexp.MustCompile(`auth failed.*user=<([^>]*)>.*rip=([0-9a-fA-F:.]+)`)
	postfixRe    = regexp.MustCompile(`SASL .*authentication failed.*user=<([^>]*)>.*\[([0-9a-fA-F:.]+)\]`)
	pureRe       = regexp.MustCompile(`(?i)pure-ftpd.*Authentication failed.*user(?:name)?[ =:]+\[?([A-Za-z0-9_.@-]+)\]?`)
)

// authEvents returns the failed logins logged since the last call.
func authEvents(payload map[string]any) (map[string]any, error) {
	cursors := map[string]int64{}
	if raw, err := os.ReadFile(authCursors); err == nil {
		_ = json.Unmarshal(raw, &cursors)
	}
	files := []struct{ path, service string }{
		{"/var/log/secure", "ssh"},
		{"/var/log/maillog", "mail"},
		{"/var/log/messages", "ftp"},
	}
	events := []authEvent{}
	for _, item := range files {
		info, err := os.Stat(item.path)
		if err != nil {
			continue
		}
		offset := cursors[item.path]
		if offset > info.Size() || offset == 0 {
			// First run: inspect at most the last 8 MB rather than the whole file.
			offset = info.Size() - 8*1024*1024
			if offset < 0 {
				offset = 0
			}
		}
		raw, err := os.ReadFile(item.path)
		if err != nil {
			continue
		}
		if offset > int64(len(raw)) {
			offset = 0
		}
		for _, line := range strings.Split(string(raw[offset:]), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if event, ok := parseAuthLine(line, item.service); ok {
				events = append(events, event)
			}
		}
		cursors[item.path] = int64(len(raw))
	}
	_ = os.MkdirAll(filepath.Dir(authCursors), 0700)
	if data, err := json.Marshal(cursors); err == nil {
		_ = os.WriteFile(authCursors, data, 0600)
	}
	return map[string]any{"events": events}, nil
}

// parseAuthLine extracts the user and client address from one failed-login line.
func parseAuthLine(line, service string) (authEvent, bool) {
	if m := sshFailedRe.FindStringSubmatch(line); len(m) == 3 {
		return authEvent{Username: m[1], IP: m[2], Service: "ssh"}, true
	}
	if m := sshInvalidRe.FindStringSubmatch(line); len(m) == 3 {
		return authEvent{Username: m[1], IP: m[2], Service: "ssh"}, true
	}
	if service == "mail" {
		if m := dovecotRe.FindStringSubmatch(line); len(m) == 3 {
			return authEvent{Username: m[1], IP: m[2], Service: "dovecot"}, true
		}
		if m := postfixRe.FindStringSubmatch(line); len(m) == 3 {
			return authEvent{Username: m[1], IP: m[2], Service: "postfix"}, true
		}
	}
	if service == "ftp" {
		if m := pureRe.FindStringSubmatch(line); len(m) == 2 {
			return authEvent{Username: m[1], Service: "pure-ftpd"}, true
		}
	}
	return authEvent{}, false
}
