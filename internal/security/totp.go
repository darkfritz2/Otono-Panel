package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TOTPKeyFile holds the key that encrypts the TOTP secrets in user_totp: 64 hex characters,
// 0640 root:otono, made by the root agent. It lives outside the database, so a database
// dump or a SQL injection alone does not give the second factor.
const TOTPKeyFile = "/etc/otono/totp.key"

const totpSealPrefix = "enc:v1:"

var totpKey struct {
	sync.Mutex
	key []byte
}

// LoadTOTPKey reads TOTPKeyFile (or path). Without a key, secrets stay as they are stored
// and new ones are stored in plain text, as before.
func LoadTOTPKey(path string) error {
	key, err := readTOTPKey(path)
	if err != nil {
		return err
	}
	totpKey.Lock()
	totpKey.key = key
	totpKey.Unlock()
	return nil
}

func readTOTPKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != 32 {
		return nil, errors.New("totp key: want 64 hex characters")
	}
	return key, nil
}

func currentTOTPKey() []byte {
	totpKey.Lock()
	defer totpKey.Unlock()
	return totpKey.key
}

// TOTPKeyLoaded reports whether secrets are encrypted.
func TOTPKeyLoaded() bool { return currentTOTPKey() != nil }

// totpAAD binds a sealed secret to its user: a row copied onto another user (database
// write access without the key) does not open there.
func totpAAD(userID int64) []byte { return []byte("otono-totp|" + strconv.FormatInt(userID, 10)) }

// SealTOTP encrypts a user's secret for user_totp (AES-256-GCM); without a key it is
// returned as is.
func SealTOTP(userID int64, secret string) (string, error) {
	if strings.HasPrefix(secret, totpSealPrefix) {
		return secret, nil
	}
	return seal(currentTOTPKey(), userID, secret)
}

// seal is SealTOTP for a value known to be plain, whatever it starts with.
func seal(key []byte, userID int64, secret string) (string, error) {
	if key == nil {
		return secret, nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return totpSealPrefix + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(secret), totpAAD(userID))), nil
}

// OpenTOTP returns the secret of a stored value: sealed values are decrypted, older plain
// values are returned as they are.
func OpenTOTP(userID int64, stored string) (string, error) {
	return open(currentTOTPKey(), userID, stored)
}

func open(key []byte, userID int64, stored string) (string, error) {
	if !strings.HasPrefix(stored, totpSealPrefix) {
		return stored, nil
	}
	if key == nil {
		return "", errors.New("totp key missing: " + TOTPKeyFile)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, totpSealPrefix))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("totp secret damaged")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], totpAAD(userID))
	if err != nil {
		return "", errors.New("totp secret does not open with " + TOTPKeyFile)
	}
	return string(plain), nil
}

// GenerateTOTPSecret returns a new 160-bit secret in unpadded base32, or "" when the
// system has no randomness.
func GenerateTOTPSecret() string {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf)
}

// TOTPURI builds the otpauth:// address an authenticator app reads from the QR code.
func TOTPURI(issuer, account, secret string) string {
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30", url.PathEscape(issuer), url.PathEscape(account), url.QueryEscape(secret), url.QueryEscape(issuer))
}

// TOTPCode computes the 6-digit code (RFC 6238, SHA-1, 30-second steps) for the step
// that holds at. It returns "" when the secret is not base32. An empty secret is
// valid base32 and still gives a code.
func TOTPCode(secret string, at time.Time) string {
	secret = strings.ToUpper(strings.ReplaceAll(secret, " ", ""))
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		return ""
	}
	counter := uint64(at.Unix() / 30)
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, counter)
	mac := hmac.New(sha1.New, raw)
	mac.Write(buf)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset])&0x7f)<<24 | uint32(sum[offset+1])<<16 | uint32(sum[offset+2])<<8 | uint32(sum[offset+3])
	return fmt.Sprintf("%06d", value%1000000)
}

// ValidateTOTP accepts the code of the current step and of one step either side, to
// allow for clock drift. It keeps no record of used codes. An empty secret never matches:
// its codes are computable by anyone.
func ValidateTOTP(secret, code string, at time.Time) bool {
	if secret == "" {
		return false
	}
	code = strings.TrimSpace(code)
	for offset := -1; offset <= 1; offset++ {
		expected := TOTPCode(secret, at.Add(time.Duration(offset)*30*time.Second))
		if expected != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

// RecoveryCodes returns ten random one-time codes (5 random bytes each).
func RecoveryCodes() []string {
	codes := make([]string, 0, 10)
	for i := 0; i < 10; i++ {
		codes = append(codes, RandomToken(5))
	}
	return codes
}
