package main

// Server-wide smarthost (mail.relay): all mail for other servers leaves through one relay
// (a provider such as Mailgun, SES or the hoster's relay) that the server signs in to.
// Postfix's relayhost with client SASL; the password lives in a root-only texthash map
// (smtp(8) opens it before dropping privileges) and is never returned.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	relayConfPath = "/etc/otono/mail/relay.json"
	relayAuthMap  = "/etc/postfix/otono-relay-auth"
	// relayTLSMap makes TLS mandatory towards the relay: with smtp_tls_security_level=may a
	// man in the middle could answer STARTTLS with any certificate and read the password.
	// shortcut: encrypt, not verify (a provider's chain is not checked); upgrade to verify
	// with a CA setting per relay.
	relayTLSMap = "/etc/postfix/otono-relay-tls"
)

// relayConf is relay.json; the password is only in relayAuthMap.
type relayConf struct {
	Enabled  bool   `json:"enabled"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
}

// relayKeys are the main.cf keys the relay sets; off removes them (Postfix's defaults).
var relayKeys = []string{"relayhost", "smtp_sasl_auth_enable", "smtp_sasl_password_maps", "smtp_sasl_security_options", "smtp_sasl_tls_security_options", "smtp_tls_policy_maps"}

// relayGuardMu covers the smarthost and mail-from-the-account's-IP saves together, so both
// cannot pass each other's check and end up on at once. Lock order: relayGuardMu before
// masterCfMu and smtpChecksMu.
var relayGuardMu sync.Mutex

// Username and password go into a map line: printable, no spaces, quotes or ";" (and no ":"
// in the username, which Postfix splits at).
var (
	relayUserRE = regexp.MustCompile(`^[\x21\x23-\x26\x28-\x39\x3c-\x7e]{1,256}$`) // printable without " ' : ;
	relayPassRE = regexp.MustCompile(`^[\x21\x23-\x26\x28-\x3a\x3c-\x7e]{1,256}$`) // ":" allowed: Postfix splits at the first
)

func loadRelay() relayConf {
	var c relayConf
	if raw, err := os.ReadFile(relayConfPath); err == nil {
		_ = json.Unmarshal(raw, &c)
	}
	return c
}

// relayNexthop is relayhost: brackets skip the MX lookup (the host is the relay itself).
func relayNexthop(c relayConf) string {
	return "[" + c.Host + "]:" + strconv.Itoa(c.Port)
}

// mailRelay: action status (default) or save {enabled, host, port, username, password};
// an empty password keeps the saved one.
func mailRelay(payload map[string]any) (map[string]any, error) {
	if str(payload, "action") == "save" {
		c := relayConf{Host: strings.ToLower(strings.TrimSpace(str(payload, "host"))), Port: intValue(payload, "port", 587), Username: str(payload, "username")}
		c.Enabled, _ = payload["enabled"].(bool)
		if err := applyRelay(c, str(payload, "password")); err != nil {
			return nil, err
		}
	}
	c := loadRelay()
	_, err := os.Stat(relayAuthMap)
	return map[string]any{"enabled": c.Enabled, "host": c.Host, "port": c.Port, "username": c.Username, "hasPassword": err == nil}, nil
}

func applyRelay(c relayConf, password string) error {
	relayGuardMu.Lock()
	defer relayGuardMu.Unlock()
	if c.Enabled {
		if !domainRE.MatchString(c.Host) && net.ParseIP(c.Host) == nil {
			return errors.New("relay host: a host name or an IP address")
		}
		// SELinux lets Postfix connect to the SMTP ports only; 465 needs implicit TLS, which
		// would apply to every delivery (smtp_tls_wrappermode).
		if c.Port != 25 && c.Port != 587 {
			return errors.New("relay port: 587 (STARTTLS) or 25")
		}
		if !relayUserRE.MatchString(c.Username) {
			return errors.New("relay username: 1 to 256 printable characters, no spaces, quotes, \":\" or \";\"")
		}
		if password != "" && !relayPassRE.MatchString(password) {
			return errors.New("relay password: 1 to 256 printable characters, no spaces, quotes or \";\"")
		}
		if password == "" && !fileExists(relayAuthMap) {
			return errors.New("relay password: required")
		}
		// Mail from the account's IP sends with its own transports, which relayhost does not
		// cover (Postfix gives sender_dependent_default_transport_maps precedence).
		if v, _ := postconfValue(senderIPKey); v != "" {
			return errors.New("mail from the account's IP address is on: turn it off first, mail cannot leave both ways")
		}
		// Client AUTH PLAIN/LOGIN needs the Cyrus plugin (EL ships only the library).
		if !rpmInstalled("cyrus-sasl-plain") {
			if _, err := dnfGuarded(5*time.Minute, scannerInstallSections, "install", "cyrus-sasl-plain"); err != nil {
				return fmt.Errorf("installing cyrus-sasl-plain: %w", err)
			}
		}
	}
	smtpChecksMu.Lock() // the same main.cf area as the SMTP checks
	defer smtpChecksMu.Unlock()
	old := loadRelay()
	prev := map[string]string{}
	for _, k := range relayKeys {
		prev[k], _ = postconfNValue(k)
	}
	oldMap, mapErr := os.ReadFile(relayAuthMap)
	oldTLS, tlsErr := os.ReadFile(relayTLSMap)
	// Ours when relay.json says so or our map is there (relay.json lost, or a snapshot put the
	// keys back): an admin's own relayhost or SASL settings are not ours to replace or remove.
	ours := old.Enabled || mapErr == nil
	if c.Enabled && !ours {
		for k, v := range prev {
			if v != "" {
				return fmt.Errorf("%s is set by hand (%q); remove it before turning the smarthost on", k, v)
			}
		}
	}
	restore := func() {
		for k, v := range prev {
			if v == "" {
				_, _ = runFor(30*time.Second, "postconf", "-X", k)
			} else {
				_, _ = runFor(30*time.Second, "postconf", "-e", k+"="+v)
			}
		}
		if mapErr == nil {
			_ = writeFileAtomic(relayAuthMap, oldMap, 0600)
		} else {
			_ = os.Remove(relayAuthMap)
		}
		if tlsErr == nil {
			_ = writeFileAtomic(relayTLSMap, oldTLS, 0644)
		} else {
			_ = os.Remove(relayTLSMap)
		}
		_ = writeFileAtomic(relayConfPath, mustJSON(old), 0600)
	}
	if c.Enabled {
		secret := password
		if secret == "" { // keep: the old line's password, now under the new host and user
			if f := strings.Fields(string(oldMap)); len(f) == 2 {
				if i := strings.Index(f[1], ":"); i >= 0 {
					secret = f[1][i+1:]
				}
			}
		}
		if secret == "" {
			return errors.New("relay password: required")
		}
		if err := writeFileAtomic(relayAuthMap, []byte(relayNexthop(c)+" "+c.Username+":"+secret+"\n"), 0600); err != nil {
			restore()
			return err
		}
		if err := writeFileAtomic(relayTLSMap, []byte(relayNexthop(c)+" encrypt\n"), 0644); err != nil {
			restore()
			return err
		}
		for _, kv := range []string{
			"relayhost=" + relayNexthop(c),
			"smtp_sasl_auth_enable=yes",
			"smtp_sasl_password_maps=texthash:" + relayAuthMap,
			// No password without TLS: plaintext mechanisms only inside STARTTLS.
			"smtp_sasl_security_options=noanonymous,noplaintext",
			"smtp_sasl_tls_security_options=noanonymous",
			"smtp_tls_policy_maps=texthash:" + relayTLSMap,
		} {
			if out, err := runFor(30*time.Second, "postconf", "-e", kv); err != nil {
				restore()
				return fmt.Errorf("postconf: %s", lastLines(out, 2))
			}
		}
	} else if ours {
		for _, k := range relayKeys {
			if out, err := runFor(30*time.Second, "postconf", "-X", k); err != nil {
				restore()
				return fmt.Errorf("postconf: %s", lastLines(out, 2))
			}
		}
	}
	if out, err := runFor(30*time.Second, "postfix", "check"); err != nil {
		restore()
		return fmt.Errorf("postfix check: %s", lastLines(out, 2))
	}
	if err := os.MkdirAll("/etc/otono/mail", 0750); err != nil {
		restore()
		return err
	}
	if err := writeFileAtomic(relayConfPath, mustJSON(c), 0600); err != nil {
		restore()
		return err
	}
	if err := reloadPostfix(); err != nil {
		restore()
		_ = reloadPostfix()
		return err
	}
	if !c.Enabled {
		_ = os.Remove(relayAuthMap)
		_ = os.Remove(relayTLSMap)
	}
	return nil
}

// postconfNValue is a key's value in main.cf itself ("" when Postfix's default applies).
func postconfNValue(key string) (string, error) {
	out, err := runFor(30*time.Second, "postconf", "-nh", key)
	return strings.TrimSpace(out), err
}
