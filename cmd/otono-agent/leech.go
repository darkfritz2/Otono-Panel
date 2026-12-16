package main

// Leech protection: a login of a password-protected directory that is used from more
// distinct client addresses within two hours than the owner allows is disabled in the
// directory's .htpasswd (its hash gets a leading "!", which no password matches).
// Apache sites only: their access logs carry the authenticated user (%u) and, through
// mod_remoteip, the real client address (%a).

import (
	"bufio"
	"errors"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const leechWindow = 2 * time.Hour
const leechTailBytes = 32 << 20 // per log: enough for two hours of a busy site

// leechCounts returns, per user, the distinct client addresses that fetched urlPrefix
// with a successful login since the cut-off.
func leechCounts(logPath, urlPrefix string, since time.Time, userSince map[string]time.Time, counts map[string]map[string]bool) {
	file, _, err := openRegular(logPath)
	if err != nil {
		return
	}
	defer file.Close()
	if info, err := file.Stat(); err == nil && info.Size() > leechTailBytes {
		_, _ = file.Seek(info.Size()-leechTailBytes, io.SeekStart)
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		// %a %l %u [%t] "%r" %>s ...
		open, closeAt := strings.IndexByte(line, '['), strings.IndexByte(line, ']')
		if open < 0 || closeAt < open {
			continue
		}
		head := strings.Fields(line[:open])
		if len(head) < 3 || head[2] == "-" {
			continue
		}
		when, err := time.Parse("02/Jan/2006:15:04:05 -0700", line[open+1:closeAt])
		if err != nil || when.Before(since) {
			continue
		}
		// %u is logged as sent, with Apache's escaping; .htpasswd names have no such bytes.
		user := head[2]
		if t, ok := userSince[user]; ok && when.Before(t) {
			continue
		}
		requestText, after, ok := leechQuoted(line[closeAt+1:])
		if !ok {
			continue
		}
		request := strings.Fields(requestText)
		status := strings.Fields(after)
		// Only answered requests count: 2xx and 3xx (a 401 is a failed login).
		if len(request) < 2 || len(status) < 1 || len(status[0]) != 3 || (status[0][0] != '2' && status[0][0] != '3') {
			continue
		}
		target := request[1]
		if i := strings.IndexAny(target, "?#"); i >= 0 {
			target = target[:i]
		}
		decoded, err := url.PathUnescape(target)
		if err != nil || !strings.HasPrefix(decoded, "/") {
			continue
		}
		target = path.Clean(decoded)
		if urlPrefix != "/" && target != strings.TrimSuffix(urlPrefix, "/") && !strings.HasPrefix(target+"/", urlPrefix) {
			continue
		}
		if counts[user] == nil {
			counts[user] = map[string]bool{}
		}
		counts[user][head[0]] = true
	}
}

// leechQuoted returns the first quoted field of s and the text after it. Apache writes
// a quote inside %r as \" and a backslash as \\, so those do not end the field.
func leechQuoted(s string) (string, string, bool) {
	start := strings.IndexByte(s, '"')
	if start < 0 {
		return "", "", false
	}
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return s[start+1 : i], s[i+1:], true
		}
	}
	return "", "", false
}

// leechSetUser disables (or, with enable, re-enables) users in an .htpasswd file.
func leechSetUser(htpasswd string, users map[string]bool, enable bool, uid, gid int) ([]string, error) {
	raw, err := readNoFollow(htpasswd)
	if err != nil {
		return nil, err
	}
	changed := []string{}
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		colon := strings.IndexByte(line, ':')
		if colon <= 0 || !users[line[:colon]] {
			continue
		}
		hash := line[colon+1:]
		disabled := strings.HasPrefix(hash, "!")
		if enable && disabled {
			lines[i] = line[:colon+1] + strings.TrimPrefix(hash, "!")
			changed = append(changed, line[:colon])
		}
		if !enable && !disabled {
			lines[i] = line[:colon+1] + "!" + hash
			changed = append(changed, line[:colon])
		}
	}
	if len(changed) == 0 {
		return changed, nil
	}
	return changed, writeNoFollow(htpasswd, []byte(strings.Join(lines, "\n")), uid, gid)
}

// leechDir resolves the protected directory of the payload and the account's uid and gid.
func leechDir(payload map[string]any) (string, int, int, error) {
	_, abs, uid, gid, err := fileSafe(payload)
	if err != nil {
		return "", 0, 0, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", 0, 0, err
	}
	if !info.IsDir() {
		return "", 0, 0, errors.New("path is not a directory")
	}
	return abs, uid, gid, nil
}

// leechScan checks one protected directory. sites are the account's Apache sites
// ({domain, root}); only those whose document root holds the directory are read.
func leechScan(payload map[string]any) (map[string]any, error) {
	abs, uid, gid, err := leechDir(payload)
	if err != nil {
		return nil, err
	}
	maxLogins := intValue(payload, "maxLogins", 0)
	if maxLogins < 1 || maxLogins > 10000 {
		return nil, errors.New("invalid login limit")
	}
	htpasswd := filepath.Join(abs, ".htpasswd")
	if _, err := os.Lstat(htpasswd); err != nil {
		return map[string]any{"disabled": []any{}, "protected": false}, nil
	}
	counts := map[string]map[string]bool{}
	since := time.Now().Add(-leechWindow)
	// A login re-enabled by the owner is judged only on requests after the re-enable.
	userSince := map[string]time.Time{}
	if raw, ok := payload["reenabled"].(map[string]any); ok {
		for user, at := range raw {
			if seconds, ok := at.(float64); ok {
				userSince[user] = time.Unix(int64(seconds), 0)
			}
		}
	}
	sites, _ := payload["sites"].([]any)
	for _, raw := range sites {
		site, _ := raw.(map[string]any)
		domain, root := strings.ToLower(str(site, "domain")), filepath.Clean(str(site, "root"))
		if !domainRE.MatchString(domain) || !filepath.IsAbs(root) {
			continue
		}
		if real, err := filepath.EvalSymlinks(root); err == nil {
			root = real
		}
		rel, err := filepath.Rel(root, abs)
		if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			continue
		}
		prefix := "/"
		if rel != "." {
			prefix = "/" + filepath.ToSlash(rel) + "/"
		}
		leechCounts("/var/log/httpd/otono-"+strings.ReplaceAll(domain, ".", "_")+"-access.log", prefix, since, userSince, counts)
	}
	over := map[string]bool{}
	found := map[string]int{}
	for user, ips := range counts {
		if len(ips) > maxLogins {
			over[user] = true
			found[user] = len(ips)
		}
	}
	disabled := []any{}
	if len(over) > 0 {
		changed, err := leechSetUser(htpasswd, over, false, uid, gid)
		if err != nil {
			return nil, err
		}
		sort.Strings(changed)
		for _, user := range changed {
			disabled = append(disabled, map[string]any{"user": user, "addresses": found[user]})
		}
	}
	return map[string]any{"disabled": disabled, "protected": true}, nil
}

// leechReenable removes the leading ! from a login's hash, so the login works again.
func leechReenable(payload map[string]any) (map[string]any, error) {
	abs, uid, gid, err := leechDir(payload)
	if err != nil {
		return nil, err
	}
	user := str(payload, "privacyUser")
	if !validPrivacyUser(user) {
		return nil, errors.New("invalid user")
	}
	changed, err := leechSetUser(filepath.Join(abs, ".htpasswd"), map[string]bool{user: true}, true, uid, gid)
	if err != nil {
		return nil, err
	}
	return map[string]any{"enabled": len(changed) > 0, "user": user}, nil
}
