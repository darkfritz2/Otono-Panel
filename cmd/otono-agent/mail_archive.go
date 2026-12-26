package main

// Mail archive per domain: after a message was delivered or sent, a copy goes to the mailbox
// mail-archive@<domain>, in the folder Incoming, Outgoing or Internal. The account owner opens it
// like any mailbox; it counts in the account's quota and old copies are deleted by age.
//
// The copy is made after the original and in the background: a full or broken archive, or a
// stopped Dovecot, loses copies and never delays or refuses mail. The mailbox is not in Postfix's
// maps, so nobody can write to it by mail. Settings: /etc/otono/mail/archive.json.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	mailArchiveLocal    = "mail-archive"
	mailArchiveFile     = "/etc/otono/mail/archive.json"
	mailArchiveQueueMax = 64 << 20 // bytes of copies waiting in memory
)

var mailArchiveFolders = []string{"Incoming", "Outgoing", "Internal"}

type mailArchiveConf struct {
	Incoming bool `json:"incoming"`
	Outgoing bool `json:"outgoing"`
	Internal bool `json:"internal"`
	Days     int  `json:"days"`
}

type mailArchiveJob struct{ domain, folder, message string }

var mailArchive struct {
	sync.Mutex
	mod     time.Time
	conf    map[string]mailArchiveConf // replaced whole, never changed in place
	queued  int                        // bytes
	seen    map[[32]byte]time.Time
	failed  map[string]string // domain to the last failure, until a copy works again
	jobs    chan mailArchiveJob
	started sync.Once
}

// mailArchiveLoad returns the settings by domain, read again when the file changed.
func mailArchiveLoad() map[string]mailArchiveConf {
	info, err := os.Stat(mailArchiveFile)
	if err != nil {
		return nil
	}
	mailArchive.Lock()
	defer mailArchive.Unlock()
	if !info.ModTime().Equal(mailArchive.mod) {
		conf := map[string]mailArchiveConf{}
		if raw, err := os.ReadFile(mailArchiveFile); err != nil || json.Unmarshal(raw, &conf) != nil {
			return mailArchive.conf
		}
		mailArchive.mod, mailArchive.conf = info.ModTime(), conf
	}
	return mailArchive.conf
}

var mailArchiveWriteMu sync.Mutex

func mailArchiveChange(change func(map[string]mailArchiveConf)) error {
	mailArchiveWriteMu.Lock()
	defer mailArchiveWriteMu.Unlock()
	conf := map[string]mailArchiveConf{}
	raw, err := os.ReadFile(mailArchiveFile)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil {
		if err := json.Unmarshal(raw, &conf); err != nil {
			return fmt.Errorf("%s: %w", mailArchiveFile, err)
		}
	}
	change(conf)
	if err := os.MkdirAll(filepath.Dir(mailArchiveFile), 0755); err != nil {
		return err
	}
	raw, _ = json.MarshalIndent(conf, "", "  ")
	return writeFileAtomic(mailArchiveFile, raw, 0600)
}

// isMailArchive reports whether a mailbox holds a domain's archive.
func isMailArchive(email string) bool {
	domain, ok := strings.CutPrefix(email, mailArchiveLocal+"@")
	if !ok {
		return false
	}
	_, ok = mailArchiveLoad()[domain]
	return ok
}

// mailArchiveTargets says which archives want a message, as domain and folder. from is the
// domain that really sent it ("" for mail from outside, whatever sender it claims).
func mailArchiveTargets(conf map[string]mailArchiveConf, from, to string) [][2]string {
	if from == to {
		if conf[to].Internal {
			return [][2]string{{to, "Internal"}}
		}
		return nil
	}
	var out [][2]string
	if conf[from].Outgoing {
		out = append(out, [2]string{from, "Outgoing"})
	}
	if conf[to].Incoming {
		out = append(out, [2]string{to, "Incoming"})
	}
	return out
}

// mailArchiveOrigin is the domain a message was really sent from: that of the mailbox that signed
// in, or the sender's when a program of the same account handed it over. Anything else could
// name any sender and would put forged mail among the domain's sent mail.
func mailArchiveOrigin(payload map[string]any, sender, message string) string {
	client, _ := payload["client"].(map[string]any)
	if login := strings.ToLower(str(client, "sasl")); login != "" {
		return login[strings.LastIndex(login, "@")+1:]
	}
	domain := sender[strings.LastIndex(sender, "@")+1:]
	if uid, ok := pickupUID(message); ok && uid >= 1000 && str(client, "address") == "" {
		if _, owner, _, _, found := mailUserFields(mailUserLine(mailArchiveLocal + "@" + domain)); found && owner == uid {
			return domain
		}
	}
	return ""
}

// mailFilter is the mail.filter op: filterMessage (boxtrapper.go), then the archive copy.
func mailFilter(payload map[string]any) (map[string]any, error) {
	result, err := mailFilterDeliver(payload)
	// Taken, but kept until the account is unsuspended (suspendSpool): the log must not say delivered.
	recipient := strings.ToLower(str(payload, "recipient"))
	if action := str(result, "action"); err == nil && (action == "delivered" || action == "delivered-junk") && mailDomainSuspended(recipient[strings.LastIndex(recipient, "@")+1:]) {
		result["action"] = "held-suspended"
	}
	return result, err
}

func mailFilterDeliver(payload map[string]any) (map[string]any, error) {
	result, err := filterMessage(payload)
	if err != nil || len(mailArchiveLoad()) == 0 {
		return result, err
	}
	// Only what was delivered, sent on or handed to a list or program. A message given back to
	// Postfix comes through here again.
	switch str(result, "action") {
	case "delivered", "delivered-junk", "piped", "distributed":
		message := str(payload, "message")
		if b64 := str(payload, "messageB64"); b64 != "" {
			raw, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				return result, nil
			}
			message = string(raw)
		}
		recipient := strings.ToLower(str(payload, "recipient"))
		if pipeAliasRE.MatchString(recipient) {
			recipient = pipeSource(recipient)
		}
		mailArchiveCopy(payload, strings.ToLower(str(payload, "sender")), recipient, message)
	}
	return result, nil
}

// mailArchiveCopy queues the copies of one delivered message. It never blocks and never fails.
func mailArchiveCopy(payload map[string]any, sender, recipient, message string) {
	conf := mailArchiveLoad()
	if len(conf) == 0 {
		return
	}
	// The original is already delivered: a crash here would make Postfix deliver it again.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("mail archive: %v (message not copied)", r)
		}
	}()
	from, to := mailArchiveOrigin(payload, sender, message), recipient[strings.LastIndex(recipient, "@")+1:]
	ownList := mailArchiveListCopy(payload, sender, to, message)
	for _, target := range mailArchiveTargets(conf, from, to) {
		if ownList && target[0] == to { // the post itself is already there
			continue
		}
		if mailDomainSuspended(target[0]) { // its home is closed
			continue
		}
		mailArchiveQueue(mailArchiveJob{target[0], target[1], message})
	}
}

// mailArchiveListCopy: the message is a member's copy from a mailing list of domain to. root's
// sendmail makes those (handleListMessage); the bounce address alone could be anybody's claim.
func mailArchiveListCopy(payload map[string]any, sender, to, message string) bool {
	client, _ := payload["client"].(map[string]any)
	uid, ok := pickupUID(message)
	return ok && uid == 0 && str(client, "address") == "" && strings.HasSuffix(sender, "@"+to) && listForBounce(sender) != nil &&
		!strings.Contains(headerBlock(message), resubmitHeader) // mail kept for a suspended account, with any sender
}

func mailArchiveQueue(job mailArchiveJob) {
	mailArchive.started.Do(func() {
		mailArchive.jobs = make(chan mailArchiveJob, 500)
		go func() {
			for job := range mailArchive.jobs {
				err := mailArchiveSave(job)
				mailArchive.Lock()
				mailArchive.queued -= len(job.message)
				mailArchive.Unlock()
				mailArchiveNote(job.domain, err)
			}
		}()
	})
	// The filter runs once per recipient with the same bytes: one copy per message is enough.
	key := sha256.Sum256([]byte(job.domain + "\n" + job.folder + "\n" + job.message))
	now := time.Now()
	mailArchive.Lock()
	if mailArchive.seen == nil || len(mailArchive.seen) > 20000 {
		mailArchive.seen = map[[32]byte]time.Time{}
	}
	known := now.Sub(mailArchive.seen[key]) < 6*time.Hour
	full := mailArchive.queued+len(job.message) > mailArchiveQueueMax
	if !known && !full {
		select {
		case mailArchive.jobs <- job:
			mailArchive.seen[key] = now
			mailArchive.queued += len(job.message)
		default:
			full = true
		}
	}
	mailArchive.Unlock()
	if !known && full {
		mailArchiveNote(job.domain, errors.New("not copied: too many copies are waiting"))
	}
}

// mailArchiveNote keeps the last failure for the panel and logs the first of a row.
func mailArchiveNote(domain string, err error) {
	mailArchive.Lock()
	defer mailArchive.Unlock()
	if err == nil {
		delete(mailArchive.failed, domain)
		return
	}
	if mailArchive.failed[domain] == "" {
		log.Printf("mail archive %s: %v", domain, err)
	}
	if mailArchive.failed == nil {
		mailArchive.failed = map[string]string{}
	}
	mailArchive.failed[domain] = time.Now().UTC().Format("2006-01-02 15:04") + " UTC: " + err.Error()
}

func mailArchiveSave(job mailArchiveJob) error {
	box := mailArchiveLocal + "@" + job.domain
	_, uid, maildir, _, ok := mailUserFields(mailUserLine(box))
	if !ok {
		return errors.New("the archive mailbox does not exist yet")
	}
	if owner := mailOwnerFromLine(uid, maildir); owner != nil && !homeHasRoom(owner.home, owner.uid, int64(len(job.message))) {
		return errors.New("not copied: the disk space is almost full, and the mailboxes need the rest")
	}
	save := func() (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "doveadm", "save", "-u", box, "-m", job.folder)
		cmd.Stdin = strings.NewReader(job.message)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := save()
	if err != nil && strings.Contains(out, "doesn't exist") {
		_, _ = runFor(time.Minute, "doveadm", "mailbox", "create", "-u", box, job.folder)
		out, err = save()
	}
	if err == nil {
		return nil
	}
	if strings.Contains(strings.ToLower(out), "quota") {
		return errors.New("the archive mailbox is full: make it larger or keep the mail for fewer days")
	}
	log.Printf("mail archive %s: %s", job.domain, lastLines(out, 2))
	return errors.New("the copy could not be saved")
}

// homeHasRoom: size more bytes leave the account 5% of its disk quota, and the disk 1 GB. An
// account without a quota, or a kernel that cannot say, has room.
func homeHasRoom(home string, uid int, size int64) bool {
	var fs syscall.Statfs_t
	if syscall.Statfs(home, &fs) == nil && int64(fs.Bavail)*int64(fs.Bsize) < size+1<<30 {
		return false
	}
	dir, err := os.Open(home)
	if err != nil {
		return true
	}
	defer dir.Close()
	// struct if_dqblk of linux/quota.h; the limits are in KB, the space used in bytes.
	var q struct {
		hard, soft, used, ihard, isoft, inodes, btime, itime uint64
		valid, _                                             uint32
	}
	const getUserQuota = 0x800007 << 8 // QCMD(Q_GETQUOTA, USRQUOTA)
	if _, _, errno := unix.Syscall6(unix.SYS_QUOTACTL_FD, dir.Fd(), getUserQuota, uintptr(uid), uintptr(unsafe.Pointer(&q)), 0, 0); errno != 0 {
		return true
	}
	limit := q.hard
	if q.soft != 0 && (limit == 0 || q.soft < limit) {
		limit = q.soft
	}
	return limit == 0 || q.used+uint64(size) < limit*1024/100*95
}

// mailArchiveOp is the mail.archive op: {domain, incoming, outgoing, internal, days} sets one
// domain's archive; {status:true} returns the last failure by domain.
func mailArchiveOp(payload map[string]any) (map[string]any, error) {
	if boolValue(payload, "status") {
		mailArchive.Lock()
		defer mailArchive.Unlock()
		failed := map[string]string{}
		for domain, message := range mailArchive.failed {
			failed[domain] = message
		}
		return map[string]any{"failed": failed}, nil
	}
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid mail domain")
	}
	conf := mailArchiveConf{Incoming: boolValue(payload, "incoming"), Outgoing: boolValue(payload, "outgoing"), Internal: boolValue(payload, "internal"), Days: intValue(payload, "days", 0)}
	if conf.Days < 1 || conf.Days > 3650 {
		return nil, errors.New("days must be 1..3650")
	}
	if err := mailArchiveChange(func(all map[string]mailArchiveConf) { all[domain] = conf }); err != nil {
		return nil, err
	}
	// A mailbox of that name that took mail until now (a restored backup) stops doing so.
	if err := removeMailKey("/etc/postfix/otono-mailboxes", mailArchiveLocal+"@"+domain); err != nil {
		return nil, err
	}
	refreshCatchall()
	return map[string]any{"domain": domain}, mailReload()
}

// mailArchiveForget ends the archive of a domain whose archive mailbox or mail is removed.
func mailArchiveForget(domain string) {
	if _, ok := mailArchiveLoad()[domain]; !ok {
		return
	}
	if err := mailArchiveChange(func(all map[string]mailArchiveConf) { delete(all, domain) }); err != nil {
		log.Printf("mail archive %s: %v", domain, err)
	}
	mailArchiveNote(domain, nil)
}

// mailArchiveClean expunges copies older than each domain's limit; housekeeping runs it hourly.
// Only the three folders: mail the owner files elsewhere in the mailbox stays.
func mailArchiveClean() {
	for domain, conf := range mailArchiveLoad() {
		box := mailArchiveLocal + "@" + domain
		if conf.Days < 1 || mailUserLine(box) == "" || mailDomainSuspended(domain) {
			continue
		}
		for _, folder := range mailArchiveFolders {
			out, err := runFor(10*time.Minute, "doveadm", "expunge", "-u", box, "mailbox", folder, "before", fmt.Sprintf("%dd", conf.Days))
			if err != nil && !strings.Contains(out, "doesn't exist") {
				log.Printf("mail archive %s: clean-up: %s", domain, lastLines(out, 1))
			}
		}
	}
}
