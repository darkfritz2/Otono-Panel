package main

// SRS (Sender Rewriting Scheme) for forwarded mail. A message from outside that a forwarder
// sends on to another server would fail SPF there under its original sender, so the sender
// is rewritten to SRS0=hash=time=domain=local@<hostname>, which this server's SPF covers.
// A bounce to that address comes back here: mailFilter checks the hash and age and passes
// it to the original sender. Done in the filter at the point mail leaves as a forward, not
// with sender_canonical_maps, which would also rewrite inbound mail before the filter's
// sender checks see it.
//
// Hashes and times use lowercase base32: the filter lowercases recipients.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	srsMap = "/etc/postfix/otono-srs.regexp" // lets smtpd accept SRS bounces to the hostname
	// srsTransport sends SRS addresses to the filter. content_filter alone is not enough: the
	// bounces Postfix writes itself (a remote server refusing the forward) skip it and would
	// reach local(8), which knows no such user.
	srsTransport  = "/etc/postfix/otono-srs-transport.regexp"
	srsSecretPath = "/etc/otono/mail/srs.secret"
	srsMaxAgeDays = 21
)

var srsB32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// srsMapText is the regexp map for local_recipient_maps and the hostname check: SRS
// addresses at the hostname exist (the filter checks their hash).
func srsMapText(host string) string {
	return "/^srs0=[^@]*@" + regexp.QuoteMeta(host) + "$/ OK\n"
}

// ensureSRS writes the secret (once) and the map for host.
func ensureSRS(host string) error {
	if !domainRE.MatchString(host) {
		return errors.New("the server hostname is not a valid domain name")
	}
	if _, err := os.Stat(srsSecretPath); os.IsNotExist(err) {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return err
		}
		if err := os.MkdirAll("/etc/otono/mail", 0750); err != nil {
			return err
		}
		if err := writeFileAtomic(srsSecretPath, []byte(hex.EncodeToString(key)+"\n"), 0600); err != nil {
			return err
		}
	}
	if err := writeFileAtomic(srsTransport, []byte(strings.Replace(srsMapText(host), " OK\n", " otono-boxtrapper:\n", 1)), 0644); err != nil {
		return err
	}
	return writeFileAtomic(srsMap, []byte(srsMapText(host)), 0644)
}

// srsKey is the secret, or nil when SRS was never set up.
func srsKey() []byte {
	raw, err := os.ReadFile(srsSecretPath)
	if err != nil {
		return nil
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) < 16 {
		return nil
	}
	return key
}

func srsHash(key []byte, parts ...string) string {
	m := hmac.New(sha1.New, key)
	for _, p := range parts {
		m.Write([]byte(strings.ToLower(p)))
		m.Write([]byte{0}) // "ab"+"c" and "a"+"bc" must not hash alike
	}
	return srsB32.EncodeToString(m.Sum(nil))[:6]
}

// srsDay is the day number mod 1024 as two base32 characters.
func srsDay(t time.Time) string {
	d := int(t.Unix()/86400) % 1024
	const a = "abcdefghijklmnopqrstuvwxyz234567"
	return string([]byte{a[d/32], a[d%32]})
}

// srsForward rewrites sender for a forward from host. Always SRS0 with a day stamp, also for
// a sender that is another forwarder's SRS address: SRS1 has no stamp, so its addresses would
// never expire and anyone could mint one by sending through a forwarder here. A result whose
// local part passes 64 characters (RFC 5321) keeps the original sender (SPF may then fail).
func srsForward(key []byte, host, sender string, now time.Time) string {
	at := strings.LastIndex(sender, "@")
	if at <= 0 || key == nil {
		return sender
	}
	local, domain := sender[:at], sender[at+1:]
	day := srsDay(now)
	out := "SRS0=" + srsHash(key, day, domain, local) + "=" + day + "=" + domain + "=" + local
	if len(out) > 64 {
		return sender
	}
	return out + "@" + host
}

// srsReverse turns an SRS address at this server back into the one to deliver to. ok is
// false for an address that is not SRS; err for a forged, damaged or expired one.
func srsReverse(key []byte, recipient string, now time.Time) (orig string, ok bool, err error) {
	at := strings.LastIndex(recipient, "@")
	if at <= 0 {
		return "", false, nil
	}
	local := strings.ToLower(recipient[:at])
	switch {
	case strings.HasPrefix(local, "srs0="):
		f := strings.SplitN(local[5:], "=", 4)
		if len(f) != 4 || f[2] == "" || f[3] == "" {
			return "", true, errors.New("damaged SRS address")
		}
		if key == nil || !hmac.Equal([]byte(f[0]), []byte(srsHash(key, f[1], f[2], f[3]))) {
			return "", true, errors.New("SRS hash does not match")
		}
		if srsAgeDays(f[1], now) > srsMaxAgeDays {
			return "", true, errors.New("SRS address expired")
		}
		return f[3] + "@" + f[2], true, nil
	}
	return "", false, nil
}

// srsAgeDays is how many days ago a two-character day stamp was (mod 1024); 9999 if damaged.
func srsAgeDays(stamp string, now time.Time) int {
	const a = "abcdefghijklmnopqrstuvwxyz234567"
	if len(stamp) != 2 {
		return 9999
	}
	hi, lo := strings.IndexByte(a, stamp[0]), strings.IndexByte(a, stamp[1])
	if hi < 0 || lo < 0 {
		return 9999
	}
	then := hi*32 + lo
	today := int(now.Unix()/86400) % 1024
	return (today - then + 1024) % 1024
}

// srsForwardApplies: a message leaving as a forward. The sender is not one of this server's
// domains (those pass SPF as they are), the recipient's domain is not handled here, and the
// mail came from another server without a login (a user's own outgoing mail is not a
// forward).
func srsForwardApplies(payload map[string]any, sender, rcptDomain string) bool {
	if sender == "" || !loadSMTPChecks().SRS {
		return false
	}
	client, ok := payload["client"].(map[string]any)
	if !ok || str(client, "sasl") != "" || localOrigin(str(client, "address")) {
		return false
	}
	senderDomain := strings.ToLower(sender[strings.LastIndex(sender, "@")+1:])
	return !hostedLocally(senderDomain) && !hostedLocally(rcptDomain) && mailRoutingMode(rcptDomain) == "local"
}
