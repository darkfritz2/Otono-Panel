package main

// Mailbox quota and removal. A mailbox is one line of Dovecot's passwd-file
// /etc/dovecot/otono-users (user:hash:uid:gid:gecos:home:shell:extra fields), one line of
// Postfix's /etc/postfix/otono-mailboxes, and its maildir /var/vmail/<domain>/<local>.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// mailUpdateQuotaLine sets (quotaMB > 0) or clears the quota rule in the mailbox's
// passwd-file line. The eighth field is replaced whole.
func mailUpdateQuotaLine(email string, quotaMB int) error {
	mailUsersMu.Lock()
	defer mailUsersMu.Unlock()
	path := "/etc/dovecot/otono-users"
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := []string{}
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !strings.HasPrefix(line, email+":") {
			lines = append(lines, line)
			continue
		}
		// SplitN: the extra fields (8th) may hold colons themselves (userdb_mail=maildir:~).
		fields := strings.SplitN(line, ":", 8)
		for len(fields) < 8 {
			fields = append(fields, "")
		}
		var extra []string
		for _, f := range strings.Fields(fields[7]) {
			if !strings.HasPrefix(f, "userdb_quota_rule=") {
				extra = append(extra, f)
			}
		}
		if quotaMB > 0 {
			extra = append(extra, fmt.Sprintf("userdb_quota_rule=*:storage=%dM", quotaMB))
		}
		fields[7] = strings.Join(extra, " ")
		lines = append(lines, strings.Join(fields, ":"))
		found = true
	}
	if !found {
		return errors.New("mailbox not found")
	}
	return writeMailFile(path, strings.Join(lines, "\n")+"\n")
}

// mailMailboxDelete is the mail.mailbox.delete op. It takes the mailbox out of both maps,
// then removes its maildir, its calendar data and its webmail sign-on secret. Errors on the
// way are not reported, except a map that cannot be read or written: the mailbox would stay.
func mailMailboxDelete(payload map[string]any) (map[string]any, error) {
	email := strings.ToLower(str(payload, "email"))
	if !validMailAddress(email) {
		return nil, errors.New("invalid mailbox")
	}
	parts := strings.SplitN(email, "@", 2)
	uid, maildir, err := mailMailboxForget(email)
	if err != nil {
		return nil, err
	}
	unholdMailboxGone(email)
	if parts[0] == mailArchiveLocal {
		mailArchiveForget(parts[1])
	}
	// validMailAddress allows no "/" and no ".." in either part, so the path stays under /var/vmail.
	_ = os.RemoveAll("/var/vmail/" + parts[1] + "/" + parts[0])
	// A mailbox in the account home is removed by the account user: root never deletes in a
	// tree the user controls (mail_home.go).
	if mailInHome(maildir) && filepath.Base(maildir) == parts[0] && filepath.Base(filepath.Dir(maildir)) == parts[1] {
		if owner := mailOwnerFromLine(uid, maildir); owner != nil {
			_, _ = userRun(owner.user, owner.home, 10*time.Minute, "", nil, "rm", "-rf", "--", maildir)
		}
	}
	radicaleDelete(email)
	mailSSOPrune() // its webmail sign-on secret goes with it
	refreshCatchall()
	_ = exec.Command("doveadm", "reload").Run()
	_ = mailReload()
	return map[string]any{"email": email, "deleted": true}, nil
}

// mailMailboxForget takes a mailbox out of both maps and returns its uid and maildir.
func mailMailboxForget(email string) (uid int, maildir string, err error) {
	mailUsersMu.Lock()
	defer mailUsersMu.Unlock()
	users, err := readMailMap(dovecotUsersFile)
	if err != nil {
		return 0, "", err
	}
	// otono-mailboxes first: when it fails, the login line still names the maildir for a retry.
	if err := removeMailKey("/etc/postfix/otono-mailboxes", email); err != nil {
		return 0, "", err
	}
	lines := []string{}
	for _, line := range strings.Split(users, "\n") {
		if strings.HasPrefix(line, email+":") {
			_, uid, maildir, _, _ = mailUserFields(line)
		} else if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return uid, maildir, writeMailFile(dovecotUsersFile, strings.Join(lines, "\n")+"\n")
}

// mailMailboxQuota is the mail.mailbox.quota op; quotaMb 0 means no limit.
func mailMailboxQuota(payload map[string]any) (map[string]any, error) {
	email := strings.ToLower(str(payload, "email"))
	quota := intValue(payload, "quotaMb", 0)
	if !validMailAddress(email) || quota < 0 {
		return nil, errors.New("invalid mailbox quota")
	}
	if err := mailUpdateQuotaLine(email, quota); err != nil {
		return nil, err
	}
	_ = exec.Command("doveadm", "reload").Run()
	return map[string]any{"email": email, "quotaMb": quota}, nil
}
