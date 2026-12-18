package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// logsPrune {domains, days}: deletes an account's rotated web logs older than days.
// shortcut: it only shortens what Log retention keeps for the whole server (logrotate refuses a
// file that two rules name), and the log being written stays until logrotate rotates it; give
// each account its own rule when one must keep logs for longer.
func logsPrune(payload map[string]any) (map[string]any, error) {
	days := intValue(payload, "days", 0)
	if days < 1 || days > 3650 {
		return nil, errors.New("days: 1 to 3650")
	}
	domains, _ := payload["domains"].([]any)
	removed := 0
	for _, raw := range domains {
		if domain, _ := raw.(string); domainRE.MatchString(domain) {
			removed += pruneSiteLogs("/var/log/httpd", domain, time.Now().AddDate(0, 0, -int(days)))
		}
	}
	return map[string]any{"removed": removed}, nil
}

func pruneSiteLogs(dir, domain string, cutoff time.Time) int {
	removed := 0
	for _, kind := range []string{"access", "error"} {
		paths, _ := filepath.Glob(filepath.Join(dir, "otono-"+strings.ReplaceAll(domain, ".", "_")+"-"+kind+`.log[.\-]*`))
		for _, path := range paths {
			// The time of the last line written: rotation renames, it does not touch the file.
			if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && info.ModTime().Before(cutoff) && os.Remove(path) == nil {
				removed++
			}
		}
	}
	return removed
}
