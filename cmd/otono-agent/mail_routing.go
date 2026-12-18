package main

// Email routing per domain, mailbox cleanup and raw access logs (Batch C1).

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	relayDomainsPath = "/etc/postfix/otono-relay-domains"
	mailRoutingDir   = "/etc/otono/mail/routing"
)

// mailRoutingMode is how mail for domain is delivered: local (mailboxes here), remote
// (the domain's MX elsewhere receives it) or backup (this server queues and relays to the MX).
func mailRoutingMode(domain string) string {
	if !domainRE.MatchString(domain) {
		return "local"
	}
	raw, err := os.ReadFile(filepath.Join(mailRoutingDir, domain))
	if err != nil {
		return "local"
	}
	switch mode := strings.TrimSpace(string(raw)); mode {
	case "remote", "backup":
		return mode
	}
	return "local"
}

// setMailRoutingFile records the mode. Local is the default and has no file.
func setMailRoutingFile(domain, mode string) error {
	if err := os.MkdirAll(mailRoutingDir, 0755); err != nil {
		return err
	}
	path := filepath.Join(mailRoutingDir, domain)
	if mode == "local" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return os.WriteFile(path, []byte(mode+"\n"), 0644)
}

// removeMailKey drops the line whose first field is key.
func removeMailKey(path, key string) error {
	mailMapMu.Lock()
	defer mailMapMu.Unlock()
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	lines := []string{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] == key {
			continue
		}
		lines = append(lines, line)
	}
	sort.Strings(lines)
	text := strings.Join(lines, "\n")
	if text != "" {
		text += "\n"
	}
	return writeMailFile(path, text)
}

// applyMailRouting puts domain in the Postfix map its mode needs: virtual mailbox
// domains for local, relay domains for backup, neither for remote.
func applyMailRouting(domain, mode string) error {
	if err := removeMailKey("/etc/postfix/otono-domains", domain); err != nil {
		return err
	}
	if err := removeMailKey(relayDomainsPath, domain); err != nil {
		return err
	}
	switch mode {
	case "local":
		return appendMailLine("/etc/postfix/otono-domains", domain+" OK")
	case "backup":
		return appendMailLine(relayDomainsPath, domain+" OK")
	}
	return nil
}

// mailRouting is the mail.routing op: it sets the mode when one is given, and returns the
// mode with the domain's MX records.
func mailRouting(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid mail domain")
	}
	mode := str(payload, "mode")
	if mode != "" {
		if mode != "local" && mode != "remote" && mode != "backup" {
			return nil, errors.New("mode must be local, remote or backup")
		}
		if err := mailConfigure(); err != nil {
			return nil, err
		}
		if err := setMailRoutingFile(domain, mode); err != nil {
			return nil, err
		}
		if err := applyMailRouting(domain, mode); err != nil {
			return nil, err
		}
		refreshCatchall() // parks or restores the domain's catch-all
		if err := mailReload(); err != nil {
			return nil, err
		}
	}
	mx := []map[string]any{}
	if records, err := net.LookupMX(domain); err == nil {
		for _, record := range records {
			mx = append(mx, map[string]any{"host": strings.TrimSuffix(record.Host, "."), "priority": record.Pref})
		}
	}
	return map[string]any{"domain": domain, "mode": mailRoutingMode(domain), "mx": mx}, nil
}

// ---- mailbox cleanup ----

// mailFolderRE allows IMAP folder names but no doveadm wildcards (* %).
var mailFolderRE = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._&+()/-]{0,199}$`) // no leading "-": never an option

// mailCleanup counts, or deletes, messages received more than days ago in one folder of
// a mailbox (every folder when folder is empty).
func mailCleanup(payload map[string]any) (map[string]any, error) {
	email := strings.ToLower(str(payload, "email"))
	if !validMailAddress(email) {
		return nil, errors.New("invalid mailbox")
	}
	days := intValue(payload, "days", 0)
	if days < 1 || days > 3650 {
		return nil, errors.New("days must be 1..3650")
	}
	folder := str(payload, "folder")
	spec := "*"
	if folder != "" {
		if !mailFolderRE.MatchString(folder) || strings.Contains(folder, "..") || strings.HasPrefix(folder, "/") {
			return nil, errors.New("invalid folder name")
		}
		spec = folder
	}
	query := []string{"mailbox", spec, "before", strconv.Itoa(days) + "d"}
	// Under otonod's 60 s write timeout for the preview, and the agent's 10 min deadline for the job.
	out, err := runFor(50*time.Second, "doveadm", append([]string{"search", "-u", email}, query...)...)
	if err != nil {
		return nil, fmt.Errorf("search: %s", lastLines(out, 2))
	}
	matched := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) != "" {
			matched++
		}
	}
	if boolValue(payload, "dryRun") || matched == 0 {
		return map[string]any{"email": email, "matched": matched, "deleted": 0}, nil
	}
	if out, err := runFor(8*time.Minute, "doveadm", append([]string{"expunge", "-u", email}, query...)...); err != nil {
		return nil, fmt.Errorf("expunge: %s", lastLines(out, 2))
	}
	_, _ = runFor(time.Minute, "doveadm", "quota", "recalc", "-u", email)
	return map[string]any{"email": email, "matched": matched, "deleted": matched}, nil
}

// ---- raw access logs ----

const rawLogChunk = 1 << 20

// rawLogFiles lists the access log of an Apache site and its rotated copies by name.
func rawLogFiles(domain string) (map[string]os.FileInfo, error) {
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	prefix := "otono-" + strings.ReplaceAll(domain, ".", "_") + "-access.log"
	paths, _ := filepath.Glob(filepath.Join("/var/log/httpd", prefix+"*"))
	files := map[string]os.FileInfo{}
	for _, path := range paths {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		files[filepath.Base(path)] = info
	}
	return files, nil
}

// siteRawLogs lists a site's access log files.
func siteRawLogs(payload map[string]any) (map[string]any, error) {
	files, err := rawLogFiles(strings.ToLower(str(payload, "domain")))
	if err != nil {
		return nil, err
	}
	items := []map[string]any{}
	for name, info := range files {
		items = append(items, map[string]any{"name": name, "size": info.Size(), "modified": info.ModTime().UTC()})
	}
	sort.Slice(items, func(i, j int) bool { return items[i]["name"].(string) < items[j]["name"].(string) })
	return map[string]any{"items": items}, nil
}

// siteRawLogChunk returns up to rawLogChunk bytes of one log file from offset, as base64.
func siteRawLogChunk(payload map[string]any) (map[string]any, error) {
	files, err := rawLogFiles(strings.ToLower(str(payload, "domain")))
	if err != nil {
		return nil, err
	}
	name := str(payload, "file")
	// Only a name the listing found; the client never names a path.
	if _, ok := files[name]; !ok {
		return nil, errors.New("log file not found")
	}
	offset := intValue(payload, "offset", 0)
	limit := intValue(payload, "limit", rawLogChunk)
	if offset < 0 || limit <= 0 || limit > rawLogChunk {
		return nil, errors.New("invalid range")
	}
	file, err := os.OpenFile(filepath.Join("/var/log/httpd", name), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	buf := make([]byte, limit)
	n, err := file.ReadAt(buf, int64(offset))
	if err != nil && err != io.EOF {
		return nil, err
	}
	inode := uint64(0)
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		inode = stat.Ino
	}
	// The inode lets the panel notice that logrotate replaced the file mid-download.
	return map[string]any{"data": base64.StdEncoding.EncodeToString(buf[:n]), "size": info.Size(), "read": n, "inode": inode}, nil
}
