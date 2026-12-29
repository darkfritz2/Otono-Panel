// Package notify sends event notifications: to the administrator contact (monitor
// settings e-mail and webhook) and to individual panel users by e-mail.
package notify

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/webhooks"
)

// Events lists the notifications an administrator can switch off. Unknown keys
// (such as "monitor") are always sent.
var Events = map[string]string{
	"job_failed":           "Admin: a background job failed",
	"panel_update":         "Admin: a panel update is available, installed or rolled back",
	"waf_rules":            "Admin: a new OWASP rule set is available, installed or refused",
	"account_created":      "Admin: a hosting account was created",
	"account_terminated":   "Admin: a hosting account was terminated",
	"account_welcome":      "Owner: welcome e-mail when the account is ready",
	"account_suspended":    "Owner: account suspended or unsuspended",
	"account_over_limit":   "Owner: the account used all of its disk space or monthly bandwidth",
	"password_changed":     "User: their panel password was changed",
	"password_must_change": "User: an administrator requires a new password",
	"security_detection":   "Admin: a site-compromise detection found something critical",
	"malware_summary":      "Admin: summary of the scheduled malware scan, when it found something or failed",
	"malware_found":        "Owner: a malware scan found suspicious files in the account",
}

// offByDefault: events sent only once an administrator switches them on. The billing system
// (WHMCS) usually tells the customer about a suspension or overuse itself.
var offByDefault = map[string]bool{"account_suspended": true, "account_over_limit": true, "malware_found": true}

// SMTPAddr is the local MTA. Submitting over SMTP needs no setgid sendmail, which the
// sandboxed otonod unit (NoNewPrivileges, read-only /var) cannot run.
var SMTPAddr = "127.0.0.1:25"

var (
	sendSlots  = make(chan struct{}, 4) // at most 4 messages in flight
	throttleMu sync.Mutex
	lastSent   = map[string]time.Time{}
	// AddrRE is a plain address: no display names, quotes or brackets.
	AddrRE = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$`)
)

// throttled reports whether key was used within window, and records it otherwise.
func throttled(key string, window time.Duration) bool {
	throttleMu.Lock()
	defer throttleMu.Unlock()
	if t, ok := lastSent[key]; ok && time.Since(t) < window {
		return true
	}
	lastSent[key] = time.Now()
	return false
}

// setting reads one JSON setting into out. It returns false when the key is missing
// or its value does not parse.
func setting(db *sql.DB, key string, out any) bool {
	var raw []byte
	if db.QueryRow("SELECT setting_value FROM settings WHERE setting_key=?", key).Scan(&raw) != nil {
		return false
	}
	return json.Unmarshal(raw, out) == nil
}

// Enabled reports whether an event is switched on; events default to on.
func Enabled(db *sql.DB, event string) bool {
	if _, known := Events[event]; !known {
		return true
	}
	states := map[string]bool{}
	_ = setting(db, "notify.events", &states)
	if on, set := states[event]; set {
		return on
	}
	return !offByDefault[event]
}

// oneLine keeps a value from adding mail headers.
func oneLine(value string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return ' '
		}
		return r
	}, value)
}

// From is the sender address: notify.from, else otono@<mail.hostname>, else otono@<hostname>.
func From(db *sql.DB) string {
	var from string
	if setting(db, "notify.from", &from) && AddrRE.MatchString(from) {
		return from
	}
	var host string
	if !setting(db, "mail.hostname", &host) || host == "" {
		host, _ = os.Hostname()
	}
	return "otono@" + oneLine(host)
}

// sendMail hands one plain-text message to the local MTA. The recipient must be a
// plain address and the subject is cut to one line, so neither can add headers.
func sendMail(db *sql.DB, to, subject, message string) error {
	to = strings.TrimSpace(to)
	if !AddrRE.MatchString(to) {
		return fmt.Errorf("invalid recipient %q", to)
	}
	from := From(db)
	body := fmt.Sprintf("From: Otono Panel <%s>\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		from, to, oneLine(subject), time.Now().Format(time.RFC1123Z), strings.ReplaceAll(message, "\n", "\r\n"))
	conn, err := net.DialTimeout("tcp", SMTPAddr, 10*time.Second)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	host, _, _ := net.SplitHostPort(SMTPAddr)
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer client.Close()
	if err := client.Mail(from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	wc, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := wc.Write([]byte(body)); err != nil {
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return client.Quit()
}

// deliver sends in the background, bounded by sendSlots, and logs failures.
func deliver(db *sql.DB, to, subject, message string) {
	go func() {
		sendSlots <- struct{}{}
		defer func() { <-sendSlots }()
		if err := sendMail(db, to, subject, message); err != nil {
			log.Printf("notify: mail to %s failed: %v", to, err)
		}
	}()
}

// Admin notifies the administrator contact (comma-separated addresses allowed).
// job_failed is limited to one message per 10 minutes.
func Admin(db *sql.DB, event, subject, message string) {
	if !Enabled(db, event) {
		return
	}
	if event == "job_failed" && throttled("admin:"+event, 10*time.Minute) {
		return
	}
	var webhook, email string
	_ = db.QueryRow("SELECT alert_webhook,alert_email FROM monitor_settings WHERE id=1").Scan(&webhook, &email)
	if webhook != "" {
		go func() {
			body, _ := json.Marshal(map[string]string{"event": event, "subject": subject, "message": message, "source": "otono"})
			// The address is an administrator's, as a webhook's is: not to this machine or a private network.
			client := &http.Client{Timeout: 5 * time.Second, Transport: webhooks.Transport}
			resp, err := client.Post(webhook, "application/json", bytes.NewReader(body))
			if err != nil {
				log.Printf("notify: webhook failed: %v", err)
				return
			}
			_ = resp.Body.Close()
		}()
	}
	for _, addr := range strings.Split(email, ",") {
		if addr = strings.TrimSpace(addr); addr != "" {
			deliver(db, addr, "Otono Panel: "+subject, message)
		}
	}
}

// User e-mails one panel user at the addresses on their profile (main and secondary),
// unless they switched the event off, at most once per event per user every 2 minutes
// so a loop cannot flood a mailbox.
func User(db *sql.DB, event string, userID int64, subject, message string) {
	if userID == 0 || !Enabled(db, event) {
		return
	}
	var email, secondary, optout string
	if db.QueryRow("SELECT email,secondary_email,COALESCE(notify_optout,'[]') FROM users WHERE id=?", userID).Scan(&email, &secondary, &optout) != nil || email == "" {
		return
	}
	off := []string{}
	_ = json.Unmarshal([]byte(optout), &off)
	for _, name := range off {
		if name == event {
			return
		}
	}
	if throttled(fmt.Sprintf("user:%d:%s", userID, event), 2*time.Minute) {
		return
	}
	deliver(db, email, subject, message)
	if secondary != "" && !strings.EqualFold(secondary, email) {
		deliver(db, secondary, subject, message)
	}
}

// Address e-mails one address directly (security notices such as an address change).
func Address(db *sql.DB, to, subject, message string) { deliver(db, to, subject, message) }

// AddressLimited is Address at most once per key every 2 minutes, for mail a user can
// trigger to an address that was never confirmed.
func AddressLimited(db *sql.DB, key, to, subject, message string) {
	if throttled(key, 2*time.Minute) {
		return
	}
	deliver(db, to, subject, message)
}

// AccountOwner e-mails the panel user that owns a hosting account.
func AccountOwner(db *sql.DB, event string, accountID int64, subject, message string) {
	var userID sql.NullInt64
	_ = db.QueryRow("SELECT user_id FROM accounts WHERE id=?", accountID).Scan(&userID)
	if userID.Valid {
		User(db, event, userID.Int64, subject, message)
	}
}

// Test sends a test message to an address and waits for the mail server to accept it.
func Test(db *sql.DB, to string) error {
	return sendMail(db, to, "Otono Panel test notification", "This is a test notification from Otono Panel.")
}
