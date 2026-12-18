package api

import (
	"testing"
	"time"

	"otonopanel/v3/internal/security"
)

func TestTOTPAcceptedOnce(t *testing.T) {
	const secret = "GEZDGNBVGY3TQOJQ" // a test value
	now := time.Unix(1700000000, 0)
	code := security.TOTPCode(secret, now)
	once := totpOnce{used: map[string]time.Time{}}
	if once.accept(1, secret, "000000x", now) {
		t.Fatal("wrong code accepted")
	}
	if !once.accept(1, secret, code, now) {
		t.Fatal("first use refused")
	}
	if once.accept(1, secret, " "+code, now.Add(20*time.Second)) {
		t.Fatal("second use accepted")
	}
	if !once.accept(2, secret, code, now) {
		t.Fatal("another user's code refused")
	}
	later := now.Add(10 * time.Minute)
	if !once.accept(1, secret, security.TOTPCode(secret, later), later) || len(once.used) != 1 {
		t.Fatal("old codes not forgotten")
	}
	if once.accept(1, "", security.TOTPCode("", now), now) {
		t.Fatal("empty secret accepted")
	}
}
