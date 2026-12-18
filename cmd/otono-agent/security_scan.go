package main

// Malware scan of one account home with ClamAV (security.scan).

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// scanBusy allows one scan at a time: each loads the whole signature database into memory.
var scanBusy sync.Mutex

// securityScan runs clamscan over the home and returns up to 500 infected files.
func securityScan(payload map[string]any) (map[string]any, error) {
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil {
		return nil, err
	}
	username := filepath.Base(home)
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	// The scan runs as the account user, who cannot open the closed home.
	if !accountActive(username) {
		return nil, errors.New("the account is suspended; unsuspend it to scan its files")
	}
	if _, err := exec.LookPath("clamscan"); err != nil {
		return nil, errors.New("ClamAV (clamscan) is not installed")
	}
	if !scanBusy.TryLock() {
		return nil, errors.New("another malware scan is running on this server; try again when it is done")
	}
	defer scanBusy.Unlock()
	timeout := time.Duration(intValue(payload, "timeoutSeconds", 600)) * time.Second
	if timeout < 30*time.Second || timeout > 30*time.Minute {
		timeout = 10 * time.Minute
	}
	// As the account user, never root: clamscan parses files the account made. Not in the
	// account's slice: the signatures need over 1 GB, more than most packages allow.
	out := &cappedBuffer{limit: 1 << 20}
	runErr := scopeRun([]string{"--property=MemoryMax=4G", "--property=TasksMax=64", "--property=CPUQuota=100%"}, "/", timeout,
		[]string{"HOME=" + home, "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"}, nil, out, out,
		"/usr/sbin/runuser", "-u", username, "--", "clamscan", "--recursive", "--infected", "--no-summary", "--cross-fs=no", home)
	if errors.Is(runErr, errRunTimeout) {
		return nil, errors.New("malware scan timed out")
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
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
	// clamscan exits 1 for infected files and 2 for errors (also one unreadable file). Anything
	// else ended it early (the memory limit): its findings so far are not a full scan.
	var exit *exec.ExitError
	if runErr != nil && (!errors.As(runErr, &exit) || exit.ExitCode() != 1 && (exit.ExitCode() != 2 || len(findings) == 0)) {
		return nil, fmt.Errorf("malware scan failed (%v): %s", runErr, lastLines(out.String(), 3))
	}
	return map[string]any{"infected": len(findings), "findings": findings, "scannedAt": time.Now().UTC().Format(time.RFC3339)}, nil
}

var _ = filepath.Separator
var _ = strconv.Itoa
