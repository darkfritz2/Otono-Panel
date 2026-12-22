package main

// Mailboxes in the account's home, as on cPanel: ~/mail/<domain>/<local>/ (Maildir),
// owned by the account user, so the File Manager shows the mail and it counts toward the
// account's disk use. Dovecot delivers and serves IMAP as that user: each otono-users line
// carries the account's uid/gid, the maildir as home, and per-user mail and sieve locations
// (the global mail_location still points to /var/vmail for mailboxes not yet moved).
//
// SELinux: ~/mail is mail_home_rw_t, a file-context rule this file adds once
// (semanage fcontext, labelling only: no boolean, module or port). Dovecot may write that
// type in homes (tested 2026-12-10: delivery, IMAP, no AVC).
//
// Root never writes inside the home itself: folders are made by the user (userRun) and
// only labelled by root (restorecon does not follow links). See docs/MAIL.md.

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const mailHomeContext = "/home[^/]*/[^/]+/mail(/.*)?"

// mailOwner is the account a mailbox belongs to.
type mailOwner struct {
	user     string
	home     string
	uid, gid int
}

// mailOwnerFrom reads username and homeDir from a payload; nil when the payload has none
// (an older panel): the mailbox then stays in /var/vmail.
func mailOwnerFrom(payload map[string]any) (*mailOwner, error) {
	username := str(payload, "username")
	if username == "" {
		return nil, nil
	}
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil || !usernameRE.MatchString(username) {
		return nil, errors.New("invalid mailbox owner")
	}
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	account, err := user.Lookup(username)
	if err != nil {
		return nil, err
	}
	uid, _ := strconv.Atoi(account.Uid)
	gid, _ := strconv.Atoi(account.Gid)
	if uid < 1000 {
		return nil, errors.New("invalid mailbox owner")
	}
	return &mailOwner{user: username, home: home, uid: uid, gid: gid}, nil
}

// mailOwnerFromLine finds the owner of a mailbox already in a home from its otono-users
// uid, or nil when that uid is not an account whose home holds the maildir.
func mailOwnerFromLine(uid int, maildir string) *mailOwner {
	account, err := user.LookupId(strconv.Itoa(uid))
	if err != nil || uid < 1000 {
		return nil
	}
	home, err := cleanManagedHome(account.HomeDir)
	if err != nil || !strings.HasPrefix(maildir, home+"/mail/") {
		return nil
	}
	gid, _ := strconv.Atoi(account.Gid)
	return &mailOwner{user: account.Username, home: home, uid: uid, gid: gid}
}

func (o *mailOwner) maildir(domain, local string) string {
	return filepath.Join(o.home, "mail", domain, local)
}

var mailHomeLabelOnce sync.Once

// ensureMailHomeLabel adds the file-context rule for ~/mail once per agent start.
func ensureMailHomeLabel() {
	mailHomeLabelOnce.Do(func() {
		if !fileExists("/sys/fs/selinux/enforce") {
			return
		}
		out, _ := exec.Command("semanage", "fcontext", "-l", "-C").Output()
		if strings.Contains(string(out), mailHomeContext) {
			return
		}
		if out, err := runFor(2*time.Minute, "semanage", "fcontext", "-a", "-t", "mail_home_rw_t", mailHomeContext); err != nil {
			fmt.Fprintf(os.Stderr, "mail home label: %s\n", lastLines(out, 2))
		}
	})
}

// mailHomeMode is ~/mail's mode and its folders', like the home's logs and tmp: the group is
// the account's own, with no other member. Dovecot copies the mail root's mode to the
// folders and files it makes below (files without x: 0640).
const mailHomeMode = "0750"

// mailModesMarker records that sweepMailModes ran: it runs once per server.
const mailModesMarker = "/var/lib/otono-agent/mail-modes-0750.done"

// sweepMailModes moves every account's existing ~/mail from 0700/0600 to 0750/0640 once
// (older builds made it 0700). Accounts are found as /home*/<user>/mail whose owner's home is
// that folder's parent; find and chmod run as that user (no symlink is followed, -xdev), and
// only the exact old modes change.
func sweepMailModes() {
	if fileExists(mailModesMarker) {
		return
	}
	roots, _ := filepath.Glob("/home*/*/mail")
	failed := false
	for _, root := range roots {
		info, err := os.Lstat(root)
		if err != nil || !info.IsDir() {
			continue
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid < 1000 {
			continue
		}
		u, err := user.LookupId(strconv.Itoa(int(st.Uid)))
		if err != nil || filepath.Clean(u.HomeDir) != filepath.Dir(root) || panelUserHome(u.Username, u.HomeDir) != nil {
			continue
		}
		if out, err := userRun(u.Username, u.HomeDir, 10*time.Minute, "", nil, "find", root, "-xdev",
			"(", "-type", "d", "-perm", "0700", "-exec", "chmod", "0750", "{}", "+", ")", "-o",
			"(", "-type", "f", "-perm", "0600", "-exec", "chmod", "0640", "{}", "+", ")"); err != nil {
			log.Printf("mail modes %s: %s", u.Username, lastLines(out, 2))
			failed = true
		}
	}
	if !failed {
		_ = os.MkdirAll(filepath.Dir(mailModesMarker), 0700)
		_ = os.WriteFile(mailModesMarker, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0600)
	}
}

// mailHomeMkdir makes a folder below ~/mail as the account user and labels ~/mail. A ~/mail
// that is a link or a file is refused: mail must not land somewhere the user pointed to.
func mailHomeMkdir(o *mailOwner, dir string) error {
	root := filepath.Join(o.home, "mail")
	if rel, err := filepath.Rel(root, dir); err != nil || strings.HasPrefix(rel, "..") {
		return errors.New("invalid mail folder")
	}
	if info, err := os.Lstat(root); err == nil && !info.IsDir() {
		return fmt.Errorf("%s is not a folder; move it away first", root)
	}
	if out, err := userRun(o.user, o.home, 30*time.Second, "", nil, "mkdir", "-p", "-m", mailHomeMode, root); err != nil {
		return fmt.Errorf("mkdir: %s", lastLines(out, 2))
	}
	if out, err := userRun(o.user, o.home, 30*time.Second, "", nil, "chmod", mailHomeMode, root); err != nil {
		return fmt.Errorf("chmod: %s", lastLines(out, 2))
	}
	// Label ~/mail only, never -R: restorecon works on path names, and a user swapping a
	// folder for a link mid-walk could get a root file relabelled. Folders the user makes
	// below inherit mail_home_rw_t from their parent. The home itself is root's /home entry,
	// so only "mail" is the user's, and restorecon does not follow a link there.
	ensureMailHomeLabel()
	_, _ = runFor(time.Minute, "restorecon", root)
	if dir != root {
		if out, err := userRun(o.user, o.home, 30*time.Second, "", nil, "mkdir", "-p", "-m", mailHomeMode, dir); err != nil {
			return fmt.Errorf("mkdir: %s", lastLines(out, 2))
		}
	}
	return nil
}

// mailHomeLine is the otono-users line of a mailbox in the account home. extra holds
// further userdb fields (the quota rule), space separated.
func mailHomeLine(email, hash string, o *mailOwner, maildir, extra string) string {
	fields := "userdb_mail=maildir:~ userdb_sieve=~/sieve/dovecot.sieve"
	if extra = strings.TrimSpace(extra); extra != "" {
		fields += " " + extra
	}
	return fmt.Sprintf("%s:%s:%d:%d::%s::%s", email, hash, o.uid, o.gid, maildir, fields)
}

// mailUserFields splits an otono-users line: hash, uid, home and the extra fields.
func mailUserFields(line string) (hash string, uid int, home, extra string, ok bool) {
	f := strings.SplitN(line, ":", 8)
	if len(f) < 8 {
		return "", 0, "", "", false
	}
	uid, _ = strconv.Atoi(f[2])
	return f[1], uid, f[5], f[7], true
}

// mailUserLine returns the current otono-users line of a mailbox, or "".
func mailUserLine(email string) string {
	raw, _ := os.ReadFile(dovecotUsersFile)
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, email+":") {
			return line
		}
	}
	return ""
}

// mailInHome is true when the mailbox's maildir is inside an account home.
func mailInHome(maildir string) bool {
	return strings.HasPrefix(maildir, "/home/") || strings.HasPrefix(maildir, "/home2/")
}

// mailExtraWithoutLocation drops the per-user mail and sieve fields (they are written anew).
func mailExtraWithoutLocation(extra string) string {
	var kept []string
	for _, f := range strings.Fields(extra) {
		if !strings.HasPrefix(f, "userdb_mail=") && !strings.HasPrefix(f, "userdb_sieve=") {
			kept = append(kept, f)
		}
	}
	return strings.Join(kept, " ")
}

// mailUsersMu serialises every read-modify-write of otono-users: without it two edits at
// once (a password change during a move, a quota change) would drop one of them.
var mailUsersMu sync.Mutex

// mailReplaceLine swaps a mailbox's otono-users line.
func mailReplaceLine(email, line string) error {
	mailUsersMu.Lock()
	defer mailUsersMu.Unlock()
	return mailReplaceLineLocked(email, line)
}

func mailReplaceLineLocked(email, line string) error {
	text, err := readMailMap(dovecotUsersFile)
	if err != nil {
		return err
	}
	var lines []string
	for _, existing := range strings.Split(text, "\n") {
		if strings.TrimSpace(existing) == "" || strings.HasPrefix(existing, email+":") {
			continue
		}
		lines = append(lines, existing)
	}
	lines = append(lines, line)
	return writeMailFile(dovecotUsersFile, strings.Join(lines, "\n")+"\n")
}

var mailMoving sync.Map // email -> true while mailHomeMove runs

// mailHomeMove moves a mailbox from /var/vmail into the account home: root copies it to a
// staging folder and hands it to the user, the user copies it into ~/mail, then the
// otono-users line switches and a second pass brings new/ (mail delivered meanwhile; only
// new/, so messages read or deleted in between are not copied twice). Flag changes and
// deletions in the minutes of the first pass are lost; see docs/MAIL.md. The old maildir is
// kept as /var/vmail/.moved/<domain>/<local>-<time> (delete it after checking).
func mailHomeMove(payload map[string]any) (map[string]any, error) {
	email := strings.ToLower(str(payload, "email"))
	if !validMailAddress(email) {
		return nil, errors.New("invalid mailbox email")
	}
	if _, running := mailMoving.LoadOrStore(email, true); running {
		return nil, errors.New("a move of this mailbox is running")
	}
	defer mailMoving.Delete(email)
	o, err := mailOwnerFrom(payload)
	if err != nil || o == nil {
		return nil, errors.New("invalid mailbox owner")
	}
	parts := strings.SplitN(email, "@", 2)
	local, domain := parts[0], parts[1]
	line := mailUserLine(email)
	_, _, oldDir, _, ok := mailUserFields(line)
	if !ok {
		return nil, errors.New("mailbox not found")
	}
	dest := o.maildir(domain, local)
	vmailDir := filepath.Join("/var/vmail", domain, local)
	// resume: an earlier move switched the mailbox to the home and failed before it fetched the
	// mail that came in during the copy. That mail still waits in /var/vmail.
	resume := false
	if mailInHome(oldDir) {
		if info, err := os.Lstat(vmailDir); oldDir != dest || err != nil || !info.IsDir() {
			return map[string]any{"email": email, "maildir": oldDir, "moved": false}, nil
		}
		resume, oldDir = true, vmailDir
	}
	if oldDir != vmailDir {
		return nil, errors.New("unexpected maildir " + oldDir)
	}
	if _, err := os.Lstat(dest); err == nil && !resume {
		return nil, fmt.Errorf("%s exists already", dest)
	}
	if err := mailHomeMkdir(o, filepath.Dir(dest)); err != nil {
		return nil, err
	}
	stageRoot := "/var/lib/otono-mailmove" // not below /var/lib/otono (0750): the user must pass through
	if err := os.MkdirAll(stageRoot, 0711); err != nil {
		return nil, err
	}
	_ = os.Chmod(stageRoot, 0711) // the user passes through to its own staging folder only
	clock := clockOf(payload)
	copyPass := func(sub string, ignoreExisting bool) error {
		stage, err := os.MkdirTemp(stageRoot, "box-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stage)
		if out, err := copyOutput(clock, copyQuiet, "cp", "-a", filepath.Join(oldDir, sub)+"/.", stage); err != nil {
			return fmt.Errorf("copy: %s", lastLines(string(out), 2))
		}
		if out, err := runFor(10*time.Minute, "chown", "-R", fmt.Sprintf("%d:%d", o.uid, o.gid), stage); err != nil {
			return fmt.Errorf("chown: %s", lastLines(out, 2))
		}
		_ = os.Chmod(stage, 0700)
		// -R -P -p, not -a: -a copies xattrs, the SELinux label among them. These copies take
		// mail_home_rw_t from ~/mail instead of /var/vmail's mail_spool_t (no restorecon -R).
		args := []string{"cp", "-R", "-P", "-p", "-T"}
		if ignoreExisting {
			args = []string{"cp", "-R", "-P", "-p", "-n", "-T"}
		}
		out := &cappedBuffer{limit: 4096}
		if err := userCopy(clock, copyQuiet, o.user, o.home, nil, out, out, append(args, stage, filepath.Join(dest, sub))...); err != nil {
			return fmt.Errorf("copy into home: %s", lastLines(out.String(), 2))
		}
		return nil
	}
	if !resume {
		if err := copyPass("", false); err != nil {
			return nil, err
		}
		// Re-read the line under the lock: a password or quota change during the copy stays.
		mailUsersMu.Lock()
		hash, _, nowDir, extra, ok := mailUserFields(mailUserLine(email))
		if !ok || nowDir != oldDir {
			mailUsersMu.Unlock()
			return nil, errors.New("mailbox changed during the move; run it again")
		}
		err = mailReplaceLineLocked(email, mailHomeLine(email, hash, o, dest, mailExtraWithoutLocation(extra)))
		mailUsersMu.Unlock()
		if err != nil {
			return nil, err
		}
		_, _ = runFor(30*time.Second, "doveadm", "kick", email)
		if err := mailReload(); err != nil {
			return nil, err
		}
	}
	if err := copyPass("new", true); err != nil { // mail delivered between the first pass and the switch
		return nil, err
	}
	_, _ = runFor(time.Minute, "doveadm", "quota", "recalc", "-u", email)
	kept := filepath.Join("/var/vmail/.moved", domain, local+"-"+time.Now().UTC().Format("20060102T150405Z"))
	if err := os.MkdirAll(filepath.Dir(kept), 0700); err == nil {
		_ = os.Rename(oldDir, kept)
	}
	return map[string]any{"email": email, "maildir": dest, "moved": true, "old": kept}, nil
}
