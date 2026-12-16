package main

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"otonopanel/v3/internal/security"
)

func TestCheckRootTerminalCode(t *testing.T) {
	secret := security.GenerateTOTPSecret()
	now := time.Unix(1_800_000_000, 0)
	var st rootTerminalCounters

	if err := checkRootTerminalCode(secret, security.TOTPCode(secret, now), now, &st); err != nil {
		t.Fatalf("good code refused: %v", err)
	}
	if err := checkRootTerminalCode(secret, security.TOTPCode(secret, now), now, &st); err == nil {
		t.Fatal("reused code accepted")
	}
	// The previous step is inside the ±1 window but older than the accepted one: refused.
	if err := checkRootTerminalCode(secret, security.TOTPCode(secret, now.Add(-30*time.Second)), now, &st); err == nil {
		t.Fatal("older code accepted after a newer one")
	}
	later := now.Add(10 * time.Minute)
	if err := checkRootTerminalCode(secret, security.TOTPCode(secret, now), later, &st); err == nil {
		t.Fatal("expired code accepted")
	}
	if err := checkRootTerminalCode(secret, security.TOTPCode(secret, later.Add(30*time.Second)), later, &st); err != nil {
		t.Fatalf("next-step code (clock drift) refused: %v", err)
	}

	st = rootTerminalCounters{}
	for i := 0; i < rootTerminalMaxFailures; i++ {
		_ = checkRootTerminalCode(secret, "000000x", later, &st)
	}
	if st.LockedUntil == 0 {
		t.Fatal("no lockout after repeated wrong codes")
	}
	if err := checkRootTerminalCode(secret, security.TOTPCode(secret, later), later, &st); err == nil {
		t.Fatal("good code accepted while locked")
	}
	after := later.Add(rootTerminalLockout + time.Second)
	if err := checkRootTerminalCode(secret, security.TOTPCode(secret, after), after, &st); err != nil {
		t.Fatalf("good code refused after the lockout: %v", err)
	}
}

func TestRootTerminalMarkerExpiry(t *testing.T) {
	saved := rootTerminalFlag
	defer func() { rootTerminalFlag = saved }()
	rootTerminalFlag = filepath.Join(t.TempDir(), "root-terminal")
	now := time.Now()
	write := func(text string) {
		if err := os.WriteFile(rootTerminalFlag, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	isRoot := os.Getuid() == 0
	write("expires=" + strconv.FormatInt(now.Add(-time.Minute).Unix(), 10) + "\n")
	if on, _ := rootTerminalMarker(now); on {
		t.Fatal("expired marker counts as on")
	}
	write("expires=" + strconv.FormatInt(now.Add(time.Minute).Unix(), 10) + "\n")
	if on, _ := rootTerminalMarker(now); on != isRoot {
		t.Fatalf("live marker on=%v for uid %d", on, os.Getuid())
	}
	write("garbage")
	if on, _ := rootTerminalMarker(now); on {
		t.Fatal("unreadable marker counts as on")
	}
}

func TestRootTerminalEnableNeedsSetup(t *testing.T) {
	savedSecret, savedFlag := rootTerminalSecret, rootTerminalFlag
	defer func() { rootTerminalSecret, rootTerminalFlag = savedSecret, savedFlag }()
	dir := t.TempDir()
	rootTerminalSecret, rootTerminalFlag = filepath.Join(dir, "root-terminal.totp"), filepath.Join(dir, "root-terminal")
	if _, err := dispatch(request{Op: "root-terminal.enable", Payload: map[string]any{"code": "123456"}}); err == nil {
		t.Fatal("enabled without a secret")
	}
	if _, err := os.Lstat(rootTerminalFlag); err == nil {
		t.Fatal("marker written without a secret")
	}
}
