package main

// Switching the administrator's root terminal on from the panel, with a code only the
// server knows. Root sets it up over SSH (`otono-agent root-terminal-setup`), which writes a
// TOTP secret to rootTerminalSecret; no agent operation reads it out or writes it. The panel
// sends a code from the authenticator app; the agent checks it against that secret and then
// writes the marker rootTerminalFlag with an expiry. A stolen panel session (even with the
// login 2FA device) has no code, so it cannot open a root shell this way.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"otonopanel/v3/internal/security"
)

var (
	rootTerminalSecret = "/etc/otono/root-terminal.totp"
	// Last accepted step and failure count: a code works once, and guessing is limited.
	rootTerminalState = "/etc/otono/root-terminal.state"
	rootTerminalMu    sync.Mutex
)

const (
	rootTerminalMaxMinutes  = 60
	rootTerminalMaxFailures = 5
	rootTerminalLockout     = 15 * time.Minute
)

// rootOnlyFile checks path is a regular file owned by root that nobody else can write (a
// symlink does not count). private also refuses any group or other access.
func rootOnlyFile(path string, private bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	mask := os.FileMode(0o022)
	if private {
		mask = 0o077
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&mask != 0 {
		return fmt.Errorf("%s must be a regular file, mode 0600", path)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
		return fmt.Errorf("%s must be owned by root", path)
	}
	return nil
}

// rootTerminalMarker reads the marker. A file with "expires=<unix>" (written by the enable
// operation) is on until then; an empty file (made by root over SSH) is on until removed.
func rootTerminalMarker(now time.Time) (on bool, expires int64) {
	if rootOnlyFile(rootTerminalFlag, false) != nil {
		return false, 0
	}
	raw, err := os.ReadFile(rootTerminalFlag)
	if err != nil {
		return false, 0
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return true, 0
	}
	if !strings.HasPrefix(text, "expires=") {
		return false, 0 // unreadable marker: off
	}
	at, err := strconv.ParseInt(strings.TrimPrefix(text, "expires="), 10, 64)
	if err != nil {
		return false, 0
	}
	return now.Unix() < at, at
}

type rootTerminalCounters struct {
	LastStep    int64 `json:"lastStep"`
	Failures    int   `json:"failures"`
	LockedUntil int64 `json:"lockedUntil"`
}

// checkRootTerminalCode accepts a code of the current 30-second step or one step either side,
// only for a step after the last accepted one, and locks for rootTerminalLockout after
// rootTerminalMaxFailures wrong codes. It updates st; the caller saves it.
func checkRootTerminalCode(secret, code string, now time.Time, st *rootTerminalCounters) error {
	if now.Unix() < st.LockedUntil {
		return fmt.Errorf("too many wrong codes; try again after %s", time.Unix(st.LockedUntil, 0).UTC().Format("15:04 UTC"))
	}
	code = strings.TrimSpace(code)
	if len(code) == 6 {
		for offset := int64(-1); offset <= 1; offset++ {
			step := now.Unix()/30 + offset
			if security.TOTPCode(secret, time.Unix(step*30, 0)) != code {
				continue
			}
			if step <= st.LastStep {
				break // already used: counts as a wrong code
			}
			st.LastStep, st.Failures, st.LockedUntil = step, 0, 0
			return nil
		}
	}
	st.Failures++
	if st.Failures >= rootTerminalMaxFailures {
		st.Failures, st.LockedUntil = 0, now.Add(rootTerminalLockout).Unix()
		return errors.New("wrong code; too many wrong codes, locked for 15 minutes")
	}
	return errors.New("wrong or already used code")
}

func loadRootTerminalCounters() rootTerminalCounters {
	var st rootTerminalCounters
	if rootOnlyFile(rootTerminalState, true) == nil {
		if raw, err := os.ReadFile(rootTerminalState); err == nil {
			_ = json.Unmarshal(raw, &st)
		}
	}
	return st
}

func saveRootTerminalCounters(st rootTerminalCounters) error {
	raw, _ := json.Marshal(st)
	return writeFileAtomic(rootTerminalState, raw, 0600)
}

// rootTerminalOp: root-terminal.status | root-terminal.enable {code, minutes} | root-terminal.disable.
func rootTerminalOp(op string, payload map[string]any) (map[string]any, error) {
	rootTerminalMu.Lock()
	defer rootTerminalMu.Unlock()
	now := time.Now()
	switch op {
	case "root-terminal.enable":
		if rootOnlyFile(rootTerminalSecret, true) != nil {
			return nil, errors.New("the root terminal is not set up; run on the server as root: otono-agent root-terminal-setup")
		}
		minutes := 30
		if m, ok := payload["minutes"].(float64); ok {
			minutes = int(m)
		}
		if minutes < 1 || minutes > rootTerminalMaxMinutes {
			return nil, fmt.Errorf("minutes must be 1..%d", rootTerminalMaxMinutes)
		}
		raw, err := os.ReadFile(rootTerminalSecret)
		if err != nil {
			return nil, err
		}
		st := loadRootTerminalCounters()
		checkErr := checkRootTerminalCode(strings.TrimSpace(string(raw)), str(payload, "code"), now, &st)
		// Saved before answering: if the save fails, no code is accepted, so a broken state
		// file cannot give unlimited guesses or let a code be used twice.
		if err := saveRootTerminalCounters(st); err != nil {
			return nil, err
		}
		if checkErr != nil {
			return nil, checkErr
		}
		expires := now.Add(time.Duration(minutes) * time.Minute).Unix()
		if err := writeFileAtomic(rootTerminalFlag, []byte("expires="+strconv.FormatInt(expires, 10)+"\n"), 0600); err != nil {
			return nil, err
		}
	case "root-terminal.disable":
		if err := os.Remove(rootTerminalFlag); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	case "root-terminal.status":
	default:
		return nil, errors.New("unknown operation")
	}
	on, expires := rootTerminalMarker(now)
	st := loadRootTerminalCounters()
	out := map[string]any{"setUp": rootOnlyFile(rootTerminalSecret, true) == nil, "enabled": on, "expiresAt": expires,
		"permanent": on && expires == 0, "setupCommand": "otono-agent root-terminal-setup"}
	if now.Unix() < st.LockedUntil {
		out["lockedUntil"] = st.LockedUntil
	}
	return out, nil
}

// rootTerminalSetup is `otono-agent root-terminal-setup`, run by root over SSH: a new secret
// (replacing an old one), printed once for the authenticator app.
func rootTerminalSetup() {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "run as root")
		os.Exit(1)
	}
	secret := security.GenerateTOTPSecret()
	if secret == "" {
		fmt.Fprintln(os.Stderr, "no randomness available")
		os.Exit(1)
	}
	if err := os.MkdirAll("/etc/otono", 0750); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := writeFileAtomic(rootTerminalSecret, []byte(secret+"\n"), 0600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_ = os.Remove(rootTerminalState) // a new secret starts with no used codes or failures
	host, _ := os.Hostname()
	uri := security.TOTPURI("Otono root terminal", host, secret)
	fmt.Printf("Root terminal code set up. Add it to an authenticator app:\n\n  secret: %s\n  URI:    %s\n\nAs a QR code in this terminal, if qrencode is installed:\n  qrencode -t ansiutf8 '%s'\n\nRunning this again replaces the secret. Removing %s stops switching from the panel.\n",
		secret, uri, uri, rootTerminalSecret)
}
