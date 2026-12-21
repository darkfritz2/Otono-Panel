// Package security holds the panel's credential helpers: argon2id password hashes,
// random tokens and their stored hashes, the password policy, the audit-log hash and
// (totp.go) time-based one-time codes.
package security

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemory  = 64 * 1024
	argonTime    = 3
	argonThreads = 2
	argonKeyLen  = 32
)

// hashSlots caps the argon2id runs at a time. Each one takes 64 MiB: a burst of sign-ins
// without a cap used all the server's memory (40 at once stopped a 2 GB server).
var (
	// Two, not more: the memory of finished runs is freed late, so the process holds about
	// twice the live amount (4 slots measured 535 MB on the test server).
	hashSlots   = make(chan struct{}, 2)
	hashWaiting atomic.Int32
)

// HashBusy reports that many password checks are already waiting for a slot. A public caller
// (sign-in) refuses new work then, so a flood cannot queue without end.
func HashBusy() bool { return hashWaiting.Load() >= 16 }

func argonKey(password string, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
	hashWaiting.Add(1)
	hashSlots <- struct{}{}
	hashWaiting.Add(-1)
	defer func() { <-hashSlots }()
	return argon2.IDKey([]byte(password), salt, time, memory, threads, keyLen)
}

// HashPassword returns an argon2id hash in the standard encoded form
// ($argon2id$v=19$m=..,t=..,p=..$salt$hash) with a fresh 16-byte salt.
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argonKey(password, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash)), nil
}

// VerifyPassword checks a password against an encoded hash. The cost parameters and
// the key length come from the stored string, so old hashes keep working after the
// constants change. The comparison takes constant time.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(strings.TrimPrefix(encoded, "$"), "$")
	if len(parts) != 5 || parts[0] != "argon2id" || parts[1] != "v=19" {
		return false
	}
	var memory, iterations uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[2], "m=%d,t=%d,p=%d", &memory, &iterations, &threads); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	// The cost comes from the stored string: never more memory than this build writes itself.
	if memory > argonMemory || iterations < 1 || iterations > 10 || threads < 1 { // argon2 panics on zero
		return false
	}
	actual := argonKey(password, salt, iterations, memory, threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// RandomToken returns a URL-safe random string made from the given number of random
// bytes. It panics when the system has no randomness: that is safer than a weak token.
func RandomToken(bytes int) string {
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

// HashToken is the SHA-256 hex of a token. Callers store this instead of the token
// (see the sessions table).
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Password policy, set from panel settings (see api.applyPasswordPolicy). The floor is
// 12 characters and 2 character classes; admins can only make it stricter.
var (
	PolicyMinLength  atomic.Int32
	PolicyMinClasses atomic.Int32
)

func init() { PolicyMinLength.Store(12); PolicyMinClasses.Store(3) }

// StrongPassword reports whether a password meets the policy: the length range, enough
// character classes (lower, upper, digit, other), and neither the username nor the
// domain inside it. The length is counted in bytes.
func StrongPassword(password, username, domain string) bool {
	if len(password) < int(PolicyMinLength.Load()) || len(password) > 256 {
		return false
	}
	var lower, upper, digit, other bool
	for _, r := range password {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			other = true
		}
	}
	classes := 0
	for _, ok := range []bool{lower, upper, digit, other} {
		if ok {
			classes++
		}
	}
	if classes < int(PolicyMinClasses.Load()) {
		return false
	}
	lowerPassword := strings.ToLower(password)
	if username != "" && strings.Contains(lowerPassword, strings.ToLower(username)) {
		return false
	}
	if domain != "" && strings.Contains(lowerPassword, strings.ToLower(domain)) {
		return false
	}
	return true
}

// AuditHash is the SHA-256 hex over the previous hash and the entry's fields, joined
// by newlines.
func AuditHash(previous, actor, action, targetType, targetID, metadata, createdAt string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{previous, actor, action, targetType, targetID, metadata, createdAt}, "\n")))
	return hex.EncodeToString(sum[:])
}

// Itoa formats an id in base 10.
func Itoa(v int64) string { return strconv.FormatInt(v, 10) }

// ErrInvalidHash is not used at present.
var ErrInvalidHash = errors.New("invalid password hash")
