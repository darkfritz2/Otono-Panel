package main

// Repair of a mailbox's files: owner, mode and SELinux label, then Dovecot's index and quota.
//
// The folder belongs to the account, whose user can change it while root works in it. So every
// file is opened first, relative to its already open folder and never through a link, and only
// the open descriptor is changed. A path name is never used twice.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	mailRepairItems = 200 // lines in a report; the counts are complete
	mailRepairDepth = 16
)

type mailRepairReport struct {
	Email   string   `json:"email"`
	Running bool     `json:"running"`
	Checked int      `json:"checked"`
	Owner   int      `json:"owner"`
	Mode    int      `json:"mode"`
	Label   int      `json:"label"`
	Skipped int      `json:"skipped"`
	Items   []string `json:"items"`
	Index   string   `json:"index"` // "" when Dovecot rebuilt it, else why not
	Error   string   `json:"error"`
	at      time.Time
}

func (r *mailRepairReport) note(path, what string) {
	if len(r.Items) < mailRepairItems {
		r.Items = append(r.Items, path+": "+what)
	}
}

// mailFixer is what the files of one mailbox should look like.
type mailFixer struct {
	uid, gid int
	dirOff   uint32 // permission bits nobody should have
	fileOff  uint32
	label    string // SELinux type, "" without SELinux
	takeFrom func(uid int) bool
	report   *mailRepairReport
}

// one puts a single open file or folder right. name is for the report only.
func (f *mailFixer) one(fd int, name string, st *unix.Stat_t) error {
	r := f.report
	r.Checked++
	dir := st.Mode&unix.S_IFMT == unix.S_IFDIR
	if int(st.Uid) != f.uid && (!f.takeFrom(int(st.Uid)) || !dir && st.Nlink > 1) {
		// Another account's file, or a second name of a file kept elsewhere: taking it over
		// would hand somebody's data to this account.
		r.Skipped++
		r.note(name, "left alone, it belongs to another user")
		return nil
	}
	if !dir && int(st.Uid) != f.uid && st.Uid != 5000 && !mailRepairContent(fd, filepath.Base(name), st.Size) {
		r.Skipped++
		r.note(name, "left alone, it belongs to the system and does not look like mail")
		return nil
	}
	if int(st.Uid) != f.uid || int(st.Gid) != f.gid {
		if err := unix.Fchown(fd, f.uid, f.gid); err != nil {
			return err
		}
		r.Owner++
		r.note(name, "owner corrected")
	}
	mode := st.Mode & 07777
	want := (mode | 0600) &^ f.fileOff & 0777
	if dir {
		want = (mode | 0700) &^ f.dirOff & 0777
	} else if strings.HasPrefix(filepath.Base(name), "dovecot-uidvalidity.") {
		want = mode // Dovecot makes these read-only for everyone
	}
	if want != mode {
		if err := unix.Fchmod(fd, want); err != nil {
			return err
		}
		r.Mode++
		r.note(name, fmt.Sprintf("permissions %03o to %03o", mode, want))
	}
	if f.label == "" {
		return nil
	}
	buf := make([]byte, 256)
	n, err := unix.Fgetxattr(fd, "security.selinux", buf)
	if err == nil {
		if parts := strings.Split(strings.TrimRight(string(buf[:n]), "\x00"), ":"); len(parts) > 2 && parts[2] == f.label {
			return nil
		}
	}
	if err := unix.Fsetxattr(fd, "security.selinux", []byte("system_u:object_r:"+f.label+":s0\x00"), 0); err != nil {
		return err
	}
	r.Label++
	r.note(name, "security label corrected")
	return nil
}

var (
	mailHeaderRE = regexp.MustCompile(`(?i)^(return-path|received|from|to|subject|date|message-id|delivered-to|mime-version):`)
	// What Dovecot's own text files start with.
	mailControlREs = map[string]*regexp.Regexp{
		"dovecot-uidlist":     regexp.MustCompile(`^(3 V[0-9]|1 [0-9]+ [0-9]+\n)`),
		"dovecot-uidvalidity": regexp.MustCompile(`^[0-9a-f]{8}\n?$`),
		"dovecot-keywords":    regexp.MustCompile(`^[0-9]+ \S+\n`),
		"subscriptions":       regexp.MustCompile(`^V\t[0-9]+\n`),
		"maildirsize":         regexp.MustCompile(`^([0-9]+[SC],?)+\n`),
	}
)

// mailRepairContent: an open file of root (or of a deleted user) is mail or one of Dovecot's
// files. The customer can move and rename a file of root that lies in a folder of theirs, so
// neither place nor name says that: without this look a repair would hand them its content.
// shortcut: a folder of root is taken over whatever it holds, which shows the names in it and
// the files that everybody may read. Look into it first if the panel ever keeps such a folder
// in a place the customer can write to.
func mailRepairContent(fd int, base string, size int64) bool {
	if size == 0 {
		return true
	}
	buf := make([]byte, 64<<10)
	n, err := unix.Pread(fd, buf, 0)
	if err != nil || n <= 0 {
		return false
	}
	head := string(buf[:n])
	if strings.HasPrefix(base, "dovecot.index") || strings.HasPrefix(base, "dovecot.list.index") || base == "dovecot.mailbox.log" {
		return head[0] < 9 // the binary version number these start with; no text or key file has it
	}
	if re := mailControlREs[base]; re != nil {
		return re.MatchString(head)
	}
	// A message: header lines, two of them that every mail program writes.
	known := 0
	for i, line := range strings.Split(head, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			break
		}
		if mailHeaderRE.MatchString(line) {
			known++
		} else if name, _, ok := strings.Cut(line, ":"); i == 0 && (!ok || strings.ContainsAny(name, " \t")) {
			return false
		}
	}
	return known >= 2
}

// walk repairs everything below the open folder dir. It closes dir.
func (f *mailFixer) walk(dir *os.File, name string, depth int) error {
	defer dir.Close()
	if depth > mailRepairDepth {
		f.report.Skipped++
		f.report.note(name, "left alone, too many folders inside each other")
		return nil
	}
	for {
		names, err := dir.Readdirnames(1000)
		for _, entry := range names {
			path := filepath.Join(name, entry)
			var st unix.Stat_t
			if err := unix.Fstatat(int(dir.Fd()), entry, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				continue // gone: mail moves while we look
			}
			kind := st.Mode & unix.S_IFMT
			if kind != unix.S_IFDIR && kind != unix.S_IFREG {
				f.report.Skipped++
				f.report.note(path, "left alone, not a file or folder (a link?)")
				continue
			}
			flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
			if kind == unix.S_IFDIR {
				flags |= unix.O_DIRECTORY
			}
			fd, err := unix.Openat(int(dir.Fd()), entry, flags, 0)
			if err != nil {
				continue
			}
			// Asked again of what was opened: it may no longer be what Fstatat saw.
			if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != kind {
				unix.Close(fd)
				continue
			}
			if err := f.one(fd, path, &st); err != nil {
				unix.Close(fd)
				return fmt.Errorf("%s: %w", path, err)
			}
			if kind == unix.S_IFREG {
				unix.Close(fd)
				continue
			}
			if int(st.Uid) != f.uid && !f.takeFrom(int(st.Uid)) {
				unix.Close(fd) // another user's folder: nothing in it is the mailbox's
				continue
			}
			if err := f.walk(os.NewFile(uintptr(fd), path), path, depth+1); err != nil {
				return err
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
}

// mailRepairTake: files of root, of the old mail user and of users that no longer exist are what
// copies and restores leave behind; anything else in the folder is somebody's.
func mailRepairTake(uid int) bool {
	if uid == 0 || uid == 5000 {
		return true
	}
	_, err := user.LookupId(strconv.Itoa(uid))
	var unknown user.UnknownUserIdError
	return errors.As(err, &unknown)
}

func mailRepairRun(email string, report *mailRepairReport) error {
	_, uid, maildir, _, ok := mailUserFields(mailUserLine(email))
	if !ok {
		return errors.New("this mailbox is not set up on the server: change its password to create it again")
	}
	domain := email[strings.LastIndex(email, "@")+1:]
	local := strings.TrimSuffix(email, "@"+domain)
	if mailDomainSuspended(domain) {
		return errors.New("the account is suspended")
	}
	selinux := fileExists("/sys/fs/selinux/enforce")
	var root string // the folder above, which is not the mailbox's to change
	fix := &mailFixer{report: report, takeFrom: mailRepairTake}
	if mailInHome(maildir) {
		owner := mailOwnerFromLine(uid, maildir)
		if owner == nil {
			return errors.New("mailbox owner not found")
		}
		root = owner.home
		fix.uid, fix.gid, fix.dirOff, fix.fileOff = owner.uid, owner.gid, 0026, 0137
		if selinux {
			fix.label = "mail_home_rw_t"
		}
	} else {
		if maildir != filepath.Join("/var/vmail", domain, local) {
			return errors.New("unexpected mailbox folder")
		}
		if err := vmailDomainDir(domain); err != nil {
			return err
		}
		root = "/var/vmail"
		fix.uid, fix.gid, fix.dirOff, fix.fileOff = 5000, 5000, 0007, 0117
		if selinux {
			fix.label = "mail_spool_t"
		}
	}
	// The folders on the way down, themselves only: ~/mail, ~/mail/<domain>.
	rel, err := filepath.Rel(root, maildir)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return errors.New("unexpected mailbox folder")
	}
	parts := strings.Split(rel, "/")
	for i := 1; i <= len(parts); i++ {
		name := filepath.Join(parts[:i]...)
		dir, err := openDirNoFollow(root, filepath.Join(root, name))
		if errors.Is(err, syscall.ENOENT) {
			break // made below
		}
		if err != nil {
			return err
		}
		var st unix.Stat_t
		if err = unix.Fstat(int(dir.Fd()), &st); err == nil {
			if int(st.Uid) != fix.uid && !mailRepairTake(int(st.Uid)) {
				err = errors.New(name + " belongs to another user")
			} else {
				err = fix.one(int(dir.Fd()), name, &st)
			}
		}
		dir.Close()
		if err != nil {
			return err
		}
	}
	for _, sub := range []string{"cur", "new", "tmp"} {
		path := filepath.Join(maildir, sub)
		if _, err := os.Lstat(path); err == nil {
			continue
		}
		if mailInHome(maildir) {
			err = mailHomeMkdir(mailOwnerFromLine(uid, maildir), path)
		} else {
			err = os.MkdirAll(path, 0770) // only vmail and root can write here; the walk sets the owner
		}
		if err != nil {
			return err
		}
		report.note(sub, "missing folder created")
	}
	dir, err := openDirNoFollow(root, maildir)
	if err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil || int(st.Uid) != fix.uid && mailInHome(maildir) {
		dir.Close()
		return errors.New("the mailbox folder changed during the repair: try again")
	}
	if !mailInHome(maildir) {
		if err := fix.one(int(dir.Fd()), rel, &st); err != nil { // just created above
			dir.Close()
			return err
		}
	}
	if err := fix.walk(dir, "", 0); err != nil {
		return err
	}
	if out, err := runFor(time.Hour, "doveadm", "force-resync", "-u", email, "*"); err != nil {
		report.Index = "Dovecot could not rebuild the index: " + lastLines(out, 2)
		return nil
	}
	_, _ = runFor(time.Hour, "doveadm", "quota", "recalc", "-u", email) // fails for a mailbox without a size limit
	return nil
}

var mailRepairs = struct {
	sync.Mutex
	one     sync.Mutex // one repair at a time: each reads every file of a mailbox
	reports map[string]*mailRepairReport
}{reports: map[string]*mailRepairReport{}}

// mailRepair is the mail.repair op. {email} starts a repair in the background: a large mailbox
// takes longer than a web request may. {email, status:true} returns its report.
func mailRepair(payload map[string]any) (map[string]any, error) {
	email := strings.ToLower(str(payload, "email"))
	if !validMailAddress(email) {
		return nil, errors.New("invalid mailbox address")
	}
	mailRepairs.Lock()
	defer mailRepairs.Unlock()
	last := mailRepairs.reports[email]
	if boolValue(payload, "status") {
		if last == nil {
			return nil, errors.New("no repair of this mailbox is known: the agent was restarted, start it again")
		}
		if last.Running { // the repair is writing in it
			return map[string]any{"report": mailRepairReport{Email: email, Running: true}}, nil
		}
		return map[string]any{"report": *last}, nil
	}
	if last == nil || !last.Running {
		for key, r := range mailRepairs.reports {
			if !r.Running && time.Since(r.at) > time.Hour {
				delete(mailRepairs.reports, key)
			}
		}
		report := &mailRepairReport{Email: email, Running: true, Items: []string{}}
		mailRepairs.reports[email] = report
		go func() {
			mailRepairs.one.Lock()
			defer mailRepairs.one.Unlock()
			err := mailRepairRun(email, report)
			mailRepairs.Lock()
			defer mailRepairs.Unlock()
			if err != nil {
				report.Error = err.Error()
			}
			report.Running, report.at = false, time.Now()
		}()
	}
	return map[string]any{"report": mailRepairReport{Email: email, Running: true}}, nil
}
