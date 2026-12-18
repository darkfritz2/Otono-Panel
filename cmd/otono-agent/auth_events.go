package main

// Failed logins from the system logs (SSH, Dovecot, Postfix, Pure-FTPd) for the panel's
// brute force protection. A cursor per log file remembers what was already reported.

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

// authEvent is one failed login.
type authEvent struct {
	Username string `json:"username"`
	IP       string `json:"ip"`
	Service  string `json:"service"`
}

var authCursors = "/var/lib/otono-agent/auth-cursors.json"

// Each pattern starts at the line's own program name and ends at the line's end, with a
// greedy user part: the client chooses the user name, so "foo from 9.9.9.9" must not be read
// as the address. shortcut: a local user can write a whole line with logger; the events only
// fill the Security page, so read the journal's trusted fields if they ever block anyone.
const logPrefix = `^(?:[A-Z][a-z]{2} +\d+ [\d:]{8}|\d{4}-\S+) \S+ `

var (
	sshFailedRe  = regexp.MustCompile(logPrefix + `sshd(?:-session)?\[\d+\]: (?:message repeated \d+ times: \[ )?Failed password for (?:invalid user )?(.*) from ([0-9a-fA-F:.]+) port \d+ ssh2\]?$`)
	sshInvalidRe = regexp.MustCompile(logPrefix + `sshd(?:-session)?\[\d+\]: Invalid user (.*) from ([0-9a-fA-F:.]+) port \d+$`)
	dovecotRe    = regexp.MustCompile(logPrefix + `dovecot(?:\[\d+\])?: \S+-login: .*auth failed.*user=<(.*)>, (?:method=\S+, )?rip=([0-9a-fA-F:.]+), lip=`)
	postfixRe    = regexp.MustCompile(logPrefix + `postfix/\S+\[\d+\]: warning: \S+\[([0-9a-fA-F:.]+)\]: SASL \S+ authentication failed:.*?(?:, sasl_username=(.*))?$`)
	pureRe       = regexp.MustCompile(logPrefix + `pure-ftpd(?:\[\d+\])?: \(.*\) \[WARNING\] Authentication failed for user \[(.*)\]$`)
)

// authLogMax is how much of a log one call reads: the end of it, when more was written.
const authLogMax = 8 << 20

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
		raw, next, err := logSince(item.path, cursors[item.path], authLogMax)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if event, ok := parseAuthLine(line, item.service); ok {
				events = append(events, event)
			}
		}
		cursors[item.path] = next
	}
	_ = os.MkdirAll(filepath.Dir(authCursors), 0700)
	if data, err := json.Marshal(cursors); err == nil {
		_ = os.WriteFile(authCursors, data, 0600)
	}
	return map[string]any{"events": events}, nil
}

// logSince returns the whole lines written to a log after offset, at most max bytes of its
// end, and the offset for the next call. Offset 0 (the first run) or one past the end (a
// rotated log) starts max bytes before the end.
func logSince(path string, offset, max int64) ([]byte, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, 0, err
	}
	size := info.Size()
	if offset > size {
		offset = 0
	}
	if size-offset > max {
		offset = size - max
	}
	raw, err := io.ReadAll(io.NewSectionReader(file, offset, size-offset))
	if err != nil {
		return nil, 0, err
	}
	raw = raw[:bytes.LastIndexByte(raw, '\n')+1] // a line half written is read next time
	return raw, offset + int64(len(raw)), nil
}

// authUser makes a user name a client sent fit to store and show.
func authUser(name string) string {
	name = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(name, "?"))
	if runes := []rune(name); len(runes) > 64 {
		name = string(runes[:64])
	}
	return name
}

// parseAuthLine extracts the user and client address from one failed-login line.
func parseAuthLine(line, service string) (authEvent, bool) {
	if m := sshFailedRe.FindStringSubmatch(line); len(m) == 3 {
		return authEvent{Username: authUser(m[1]), IP: m[2], Service: "ssh"}, true
	}
	if m := sshInvalidRe.FindStringSubmatch(line); len(m) == 3 {
		return authEvent{Username: authUser(m[1]), IP: m[2], Service: "ssh"}, true
	}
	if service == "mail" {
		if m := dovecotRe.FindStringSubmatch(line); len(m) == 3 {
			return authEvent{Username: authUser(m[1]), IP: m[2], Service: "dovecot"}, true
		}
		if m := postfixRe.FindStringSubmatch(line); len(m) == 3 {
			return authEvent{Username: authUser(m[2]), IP: m[1], Service: "postfix"}, true
		}
	}
	if service == "ftp" {
		if m := pureRe.FindStringSubmatch(line); len(m) == 2 {
			return authEvent{Username: authUser(m[1]), Service: "pure-ftpd"}, true
		}
	}
	return authEvent{}, false
}
