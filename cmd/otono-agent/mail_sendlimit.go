package main

// The hourly limit of mail an account's own programs send: through sendmail (boxtrapper.go: localSendLimit)
// and over local SMTP without a login (mail_localsender.go). Both count under "local:<account>". The
// control plane sends the account's number with account.resources; without one the server-wide number
// of the SMTP checks holds. The counts themselves are in greylist.go (sendStats).

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Variables for the tests, which run on a live server.
var (
	sendLimitDir   = "/etc/otono/mail/send-limits" // one file per account with a number of its own
	sendCountsFile = "/var/lib/otono/send-counts.json"
)

const mailPerHourMax = 1000000

// saveSendLimit stores the account's own limit from an account.resources payload: null takes the
// server-wide number, 0 is no limit. A payload without the field (an older panel) changes nothing.
func saveSendLimit(account string, payload map[string]any) error {
	value, sent := payload["mailPerHour"]
	if !sent {
		return nil
	}
	if !usernameRE.MatchString(account) { // it becomes a file name
		return errors.New("invalid username")
	}
	path := filepath.Join(sendLimitDir, account)
	if value == nil {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	n, ok := value.(float64)
	if !ok || n != float64(int(n)) || n < 0 || n > mailPerHourMax {
		return errors.New("mail limit out of range")
	}
	if err := os.MkdirAll(sendLimitDir, 0700); err != nil {
		return err
	}
	return writeFileAtomic(path, []byte(strconv.Itoa(int(n))+"\n"), 0600)
}

// sendLimitOf is the account's limit an hour, 0 for none: its own, else the server-wide one.
func sendLimitOf(account string, serverWide int) int {
	raw, err := os.ReadFile(filepath.Join(sendLimitDir, account))
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("send limit of %s: %v", account, err)
		}
		return serverWide
	}
	if n, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && n >= 0 {
		return n
	}
	return serverWide
}

// forgetSendLimit drops the limit and the counts of a terminated account: its name may be reused.
func forgetSendLimit(account string) {
	_ = os.Remove(filepath.Join(sendLimitDir, account))
	s, key := sendCounts, "local:"+account
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.domains, key)
	delete(s.rcpts, key)
	delete(s.limited, key)
	s.dirty = true
}

// renameSendLimit gives the limit and this hour's counts of a renamed account its new name.
func renameSendLimit(oldName, newName string) error {
	s, from, to := sendCounts, "local:"+oldName, "local:"+newName
	s.mu.Lock()
	renameKey(s.domains, from, to)
	renameKey(s.rcpts, from, to)
	renameKey(s.limited, from, to)
	s.dirty = true
	s.mu.Unlock()
	return os.Rename(filepath.Join(sendLimitDir, oldName), filepath.Join(sendLimitDir, newName))
}

func renameKey[V any](m map[string]V, from, to string) {
	if v, ok := m[from]; ok {
		m[to] = v
		delete(m, from)
	}
}

// panelAccountOf names the panel account with this user id; "" for root, system services and
// people's own logins, whose mail is never counted.
func panelAccountOf(uid int) string {
	if uid < 1000 {
		return ""
	}
	name := ""
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		name = u.Username
	} else if raw, err := os.ReadFile("/etc/subuid"); err == nil {
		name = subUIDOwner(string(raw), uid)
	}
	if !panelAccount(name) {
		return ""
	}
	return name
}

// subUIDOwner names whose extra user numbers (/etc/subuid, for containers) hold uid: a program can
// take one of them (podman unshare) and would else send uncounted.
func subUIDOwner(table string, uid int) string {
	for _, line := range strings.Split(table, "\n") {
		if f := strings.Split(line, ":"); len(f) == 3 {
			if start := atoiOr(f[1]); start >= 1000 && uid >= start && uid-start < atoiOr(f[2]) {
				return f[0]
			}
		}
	}
	return ""
}

// localSMTPLimit counts a mail that a program of account sends over local SMTP and returns Postfix's
// refusal when it does not fit in the hour, else "". Refused, not kept as sendmail's mail is: the
// program is still connected and sees the answer.
// shortcut: Postfix names the recipient at DATA only when there is one, so a mail to several counts in
// full against the limit but not for the spammer threshold; ask at RCPT too when that matters.
func localSMTPLimit(account string, f map[string]string, c smtpChecks, now time.Time) string {
	limit := sendLimitOf(account, c.SendLimitPerHour)
	if limit <= 0 && c.SpamRcptPerHour <= 0 {
		return ""
	}
	key, n := "local:"+account, max(1, atoiOr(f["recipient_count"]))
	over := sendCounts.count(now, key, key, strings.ToLower(f["recipient"]), n, limit, c.SpamRcptPerHour)
	if sendCounts.spammer(key, c.SpamRcptPerHour) {
		autoHold(account, "", fmt.Sprintf("its programs mailed over %d different recipients this hour", c.SpamRcptPerHour))
	}
	if !over {
		return ""
	}
	if n > limit { // never fits, however long the program waits
		return fmt.Sprintf("REJECT 5.7.1 %s may send %d messages per hour, and this mail has %d recipients", account, limit, n)
	}
	if !fileExists(outholdMarker(account)) {
		// Not waited for: past 5 s Postfix would let the mail through.
		go autoHold(account, "", fmt.Sprintf("its programs reached the limit of %d messages per hour", limit))
	}
	return fmt.Sprintf("DEFER 4.7.1 %s has reached its limit of %d messages per hour, try again later", account, limit)
}

// savedCounts is sendCountsFile. The different recipients of the spammer threshold are left out:
// they are many, and say who mails whom.
type savedCounts struct {
	Hour    int64          `json:"hour"`
	Counts  map[string]int `json:"counts"`
	Limited map[string]int `json:"limited"`
}

// load takes the counts back after a restart, when they are of this hour.
func (s *sendStats) load(now time.Time) {
	var saved savedCounts
	raw, err := os.ReadFile(sendCountsFile)
	if err != nil || json.Unmarshal(raw, &saved) != nil || saved.Hour != now.Unix()/3600 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roll(now)
	maps.Copy(s.domains, saved.Counts)
	maps.Copy(s.limited, saved.Limited)
}

// save writes the counts when they changed since the last save.
func (s *sendStats) save() {
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return
	}
	// Copies: policy answers do not wait for the disk.
	saved := savedCounts{s.hour, maps.Clone(s.domains), maps.Clone(s.limited)}
	s.dirty = false
	s.mu.Unlock()
	raw, _ := json.Marshal(saved)
	if err := writeFileAtomic(sendCountsFile, raw, 0600); err != nil {
		log.Printf("send limit: save: %v", err)
		s.mu.Lock()
		s.dirty = true // tried again at the next save
		s.mu.Unlock()
	}
}

// keepSendCounts loads the counts, before anything asks for them, and saves them every 30 s.
func keepSendCounts() {
	sendCounts.load(time.Now())
	go func() {
		for range time.Tick(30 * time.Second) {
			sendCounts.save()
		}
	}()
}
