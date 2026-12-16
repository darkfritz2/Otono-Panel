package main

// Malware scan of one account home with ClamAV (security.scan).

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// securityScan runs clamscan over the home and returns up to 500 infected files.
func securityScan(payload map[string]any) (map[string]any, error) {
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil {
		return nil, err
	}
	if info, err := os.Stat(home); err != nil || !info.IsDir() {
		return nil, errors.New("account home is not readable")
	}
	timeout := time.Duration(intValue(payload, "timeoutSeconds", 600)) * time.Second
	if timeout < 30*time.Second || timeout > 30*time.Minute {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "clamscan", "--recursive", "--infected", "--no-summary", "--cross-fs=no", home)
	out, runErr := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return nil, errors.New("malware scan timed out")
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	findings := []map[string]string{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		idx := strings.LastIndex(line, ": ")
		if idx < 0 {
			continue
		}
		path, rest := line[:idx], line[idx+2:]
		if !strings.Contains(rest, " FOUND") {
			continue
		}
		virus := strings.TrimSuffix(rest, " FOUND")
		findings = append(findings, map[string]string{"path": path, "virus": virus})
		if len(findings) >= 500 {
			break
		}
	}
	// clamscan exits 1 for infected files and 2 for errors.
	if runErr != nil && len(findings) == 0 {
		if exit, ok := runErr.(*exec.ExitError); ok && exit.ExitCode() == 1 {
			// clamscan exit 1 means infected files; findings will be non-empty.
		} else {
			return nil, errors.New(strings.TrimSpace(string(out)))
		}
	}
	return map[string]any{"infected": len(findings), "findings": findings, "scannedAt": time.Now().UTC().Format(time.RFC3339)}, nil
}

var _ = filepath.Separator
var _ = strconv.Itoa
