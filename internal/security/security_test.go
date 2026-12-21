package security

import (
	"os"
	"strings"
	"testing"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	hash, err := HashPassword("Otono!Test2026")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("unexpected hash format: %s", hash)
	}
	if !VerifyPassword("Otono!Test2026", hash) {
		t.Fatal("valid password rejected")
	}
	if VerifyPassword("wrong-password", hash) {
		t.Fatal("invalid password accepted")
	}
}

func TestStrongPassword(t *testing.T) {
	cases := []struct {
		password string
		username string
		domain   string
		want     bool
	}{
		{"Otono!Test2026", "acme", "acme.test", true},
		{"short", "acme", "acme.test", false},
		{"alllowercase123", "acme", "acme.test", false},
		{"Acme!Password2026", "acme", "acme.test", false},
	}
	for _, c := range cases {
		if got := StrongPassword(c.password, c.username, c.domain); got != c.want {
			t.Errorf("StrongPassword(%q) = %v, want %v", c.password, got, c.want)
		}
	}
}

func TestAuditHashStable(t *testing.T) {
	first := AuditHash("", "admin", "account.create", "account", "1", `{"domain":"a.test"}`, "2026-01-01 00:00:00.000")
	second := AuditHash("", "admin", "account.create", "account", "1", `{"domain":"a.test"}`, "2026-01-01 00:00:00.000")
	if first != second || len(first) != 64 {
		t.Fatalf("unstable audit hash: %s %s", first, second)
	}
	if first == AuditHash("", "admin", "account.create", "account", "2", `{}`, "2026-01-01 00:00:00.000") {
		t.Fatal("different audit entries produced the same hash")
	}
}

func TestSealTOTP(t *testing.T) {
	plain, _ := SealTOTP(7, "JBSWY3DPEHPK3PXP")
	if plain != "JBSWY3DPEHPK3PXP" {
		t.Fatal("without a key the secret is stored as is")
	}
	path := t.TempDir() + "/k"
	if err := writeTestFile(path, strings.Repeat("ab", 32)+"\n"); err != nil {
		t.Fatal(err)
	}
	if err := LoadTOTPKey(path); err != nil {
		t.Fatal(err)
	}
	defer func() { totpKey.Lock(); totpKey.key = nil; totpKey.Unlock() }()
	sealed, err := SealTOTP(7, "JBSWY3DPEHPK3PXP")
	if err != nil || !strings.HasPrefix(sealed, "enc:v1:") || len(sealed) > 128 {
		t.Fatalf("sealed %q %v", sealed, err)
	}
	if got, err := OpenTOTP(7, sealed); err != nil || got != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("open %q %v", got, err)
	}
	if _, err := OpenTOTP(8, sealed); err == nil {
		t.Fatal("a secret copied to another user must not open")
	}
	if got, _ := OpenTOTP(7, "LEGACYPLAIN"); got != "LEGACYPLAIN" {
		t.Fatal("plain values must still open")
	}
	if _, err := OpenTOTP(7, sealed[:len(sealed)-4]+"AAAA"); err == nil {
		t.Fatal("a damaged value must not open")
	}
}

func writeTestFile(path, content string) error { return os.WriteFile(path, []byte(content), 0600) }

// A stored hash must not ask for more memory than this build uses itself.
func TestVerifyPasswordCostLimit(t *testing.T) {
	hash, err := HashPassword("correct horse")
	if err != nil || !VerifyPassword("correct horse", hash) || VerifyPassword("wrong", hash) {
		t.Fatalf("round trip failed: %v", err)
	}
	if VerifyPassword("correct horse", strings.Replace(hash, "m=65536", "m=4194304", 1)) {
		t.Fatal("a hash asking for 4 GiB was computed")
	}
}
