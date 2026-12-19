package main

// Incoming mail by the country of the sending server, server-wide (admin only): mail from some
// countries is refused at RCPT, from others filed in Junk. Postfix asks over the send-limit
// policy port (greylist.go) with policy_context=country; filing in Junk is done by the delivery
// filter (boxtrapper.go) with the Sieve script of mail filtering.
//
// Never checked: logged-in senders, this server's own and private addresses, the allow list, and
// mail to postmaster@, so a wrongly refused sender can still ask. An address without a known
// country, a missing database or a stopped agent lets the mail through.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/geoip"
)

const (
	mailCountryFile = "/etc/otono/mail/country.json"
	geoipDatabase   = "/var/lib/otono/geoip/dbip-country-lite.mmdb"
	// The timeout is short because smtpd waits for the answer at every recipient.
	mailCountryPolicy = "check_policy_service { inet:" + sendLimitAddr + ", policy_context=country, timeout=5s, default_action=DUNNO }"
)

type mailCountryConf struct {
	Refuse []string `json:"refuse"` // ISO 3166 codes, upper case
	Junk   []string `json:"junk"`
	Allow  []string `json:"allow"` // addresses and CIDR ranges that are never checked
}

var (
	mailCountryDB, _ = geoip.New(geoipDatabase)
	countryCodeRE    = regexp.MustCompile(`^[A-Z]{2}$`)
	mailCountryCache struct {
		sync.Mutex
		conf mailCountryConf
		at   time.Time
	}
)

// mailCountryLoad returns the settings, at most 10 s old. Without a readable file nothing is checked.
func mailCountryLoad() mailCountryConf {
	mailCountryCache.Lock()
	defer mailCountryCache.Unlock()
	if time.Since(mailCountryCache.at) > 10*time.Second {
		var conf mailCountryConf
		if raw, err := os.ReadFile(mailCountryFile); err == nil && json.Unmarshal(raw, &conf) != nil {
			log.Printf("mail by country: %s is damaged, nothing is checked", mailCountryFile)
			conf = mailCountryConf{}
		}
		mailCountryCache.conf, mailCountryCache.at = conf, time.Now()
	}
	return mailCountryCache.conf
}

func mailCountryJunkOn() bool { return len(mailCountryLoad().Junk) > 0 }

// mailCountryOf is the country to judge a client by, or "" when it is not checked or not known.
func mailCountryOf(conf mailCountryConf, client string, lookup func(netip.Addr) (string, bool)) string {
	addr, err := netip.ParseAddr(client)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if localOrigin(client) || addr.IsPrivate() || addr.IsLinkLocalUnicast() || banExempt(conf.Allow, addr) {
		return ""
	}
	country, _ := lookup(addr)
	return country
}

// mailCountryAction answers one policy request of Postfix.
func mailCountryAction(f map[string]string, conf mailCountryConf, lookup func(netip.Addr) (string, bool)) string {
	if f["sasl_username"] != "" || f["protocol_state"] != "RCPT" || len(conf.Refuse) == 0 || strings.HasPrefix(strings.ToLower(f["recipient"]), "postmaster@") {
		return "DUNNO"
	}
	if country := mailCountryOf(conf, f["client_address"], lookup); country != "" && slices.Contains(conf.Refuse, country) {
		return "REJECT 5.7.1 This server does not accept mail from your server's country (" + country + "). Write to postmaster at this domain to be allowed."
	}
	return "DUNNO"
}

// mailCountryJunk: a message for a mailbox here came from a country whose mail goes to Junk.
func mailCountryJunk(payload map[string]any) bool {
	client, _ := payload["client"].(map[string]any)
	conf := mailCountryLoad()
	if len(conf.Junk) == 0 || str(client, "sasl") != "" {
		return false
	}
	country := mailCountryOf(conf, str(client, "address"), mailCountryDB.Lookup)
	return country != "" && slices.Contains(conf.Junk, country)
}

func validMailCountry(conf mailCountryConf) error {
	if len(conf.Refuse)+len(conf.Junk) > 250 {
		return errors.New("too many countries")
	}
	seen := map[string]bool{}
	for _, code := range slices.Concat(conf.Refuse, conf.Junk) {
		if !countryCodeRE.MatchString(code) {
			return fmt.Errorf("invalid country code %q", code)
		}
		if seen[code] {
			return fmt.Errorf("%s is listed twice", code)
		}
		seen[code] = true
	}
	return validBanExempt(conf.Allow)
}

// mailCountry is the mail.country op: {action:"status"} or {action:"save", refuse, junk, allow}.
func mailCountry(payload map[string]any) (map[string]any, error) {
	if str(payload, "action") == "save" {
		var conf mailCountryConf
		raw, _ := json.Marshal(payload)
		if err := json.Unmarshal(raw, &conf); err != nil {
			return nil, errors.New("invalid settings")
		}
		if err := validMailCountry(conf); err != nil {
			return nil, err
		}
		if len(conf.Refuse)+len(conf.Junk) > 0 && mailCountryDB.Status()["available"] != true {
			return nil, errors.New("the country database is not on this server yet: download it on the GeoIP page first")
		}
		if err := mailCountryApply(conf); err != nil {
			return nil, err
		}
	}
	conf := mailCountryLoad()
	for _, list := range []*[]string{&conf.Refuse, &conf.Junk, &conf.Allow} {
		if *list == nil {
			*list = []string{}
		}
	}
	db := mailCountryDB.Status()
	result := map[string]any{"refuse": conf.Refuse, "junk": conf.Junk, "allow": conf.Allow, "database": db["available"]}
	if build, ok := db["buildEpoch"].(uint); ok {
		result["databaseDate"] = time.Unix(int64(build), 0).UTC().Format("2006-01-02")
	}
	return result, nil
}

// mailCountryApply saves the settings and puts Postfix and Dovecot in line with them. When a
// step fails the previous settings come back.
func mailCountryApply(conf mailCountryConf) error {
	// Both locks in the order their other users take them one by one: a save of the SMTP checks
	// writes the same Postfix key, one of mail filtering the same Junk script.
	smtpChecksMu.Lock()
	defer smtpChecksMu.Unlock()
	mailScanCfgMu.Lock()
	defer mailScanCfgMu.Unlock()
	if err := os.MkdirAll("/etc/otono/mail", 0750); err != nil {
		return err
	}
	old, oldErr := os.ReadFile(mailCountryFile)
	if oldErr != nil && !os.IsNotExist(oldErr) {
		return oldErr
	}
	write := func(raw []byte) error {
		defer func() {
			mailCountryCache.Lock()
			mailCountryCache.at = time.Time{}
			mailCountryCache.Unlock()
		}()
		if raw == nil {
			return os.Remove(mailCountryFile)
		}
		return writeFileAtomic(mailCountryFile, raw, 0600)
	}
	before, err := postconfValue("smtpd_recipient_restrictions")
	if err != nil {
		return err
	}
	if err := write(mustJSON(conf)); err != nil {
		return err
	}
	apply := func() error {
		// Both belong to mail filtering too, and stay while either needs them (mailCountryJunkOn).
		filtering := loadScanConfig().Enabled
		if err := headerChecksSetup(filtering); err != nil { // first: a sender must not set the mark
			return fmt.Errorf("postfix header checks: %w", err)
		}
		if err := junkFolderSetup(filtering); err != nil {
			return fmt.Errorf("junk folder: %w", err)
		}
		restrictions := smtpRestrictions(loadSMTPChecks())
		// With an unreadable smtp-checks.json Postfix's current value stays, without this check.
		if len(conf.Refuse) > 0 && !strings.Contains(restrictions, mailCountryPolicy) {
			return errors.New("the saved SMTP checks cannot be read: save them again on the SMTP checks page first")
		}
		for _, kv := range []string{"smtpd_recipient_restrictions=" + restrictions, "smtpd_policy_service_default_action=DUNNO"} {
			if out, err := exec.Command("postconf", "-e", kv).CombinedOutput(); err != nil {
				return fmt.Errorf("postconf: %s", lastLines(string(out), 2))
			}
		}
		if out, err := exec.Command("postfix", "check").CombinedOutput(); err != nil {
			return fmt.Errorf("postfix check: %s", lastLines(string(out), 2))
		}
		return reloadPostfix()
	}
	if err := apply(); err != nil {
		if oldErr != nil {
			old = nil
		}
		_ = write(old)
		// These two read the settings just put back.
		filtering := loadScanConfig().Enabled
		if err := headerChecksSetup(filtering); err != nil {
			log.Printf("mail by country: header checks not put back: %v", err)
		}
		if err := junkFolderSetup(filtering); err != nil {
			log.Printf("mail by country: Junk folder not put back: %v", err)
		}
		_ = exec.Command("postconf", "-e", "smtpd_recipient_restrictions="+before).Run()
		_ = reloadPostfix()
		return err
	}
	return nil
}
