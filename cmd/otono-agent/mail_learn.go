package main

// Junk-folder training: moving a message into Junk (webmail's Spam button, or any IMAP client)
// teaches SpamAssassin it is spam; moving it out of Junk, except to Trash, teaches ham. Dovecot's
// IMAPSieve runs a pipe script as the mail user, which drops a copy into a spool; the agent picks
// it up, applies the same rules as quarantine training (admin switch, daily limit per domain) and
// runs sa-learn. Installed while mail filtering is on (applyScanConfig).

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	// root:vmail 0770 in root's /var/spool: the IMAP process (vmail) adds files but cannot swap the
	// folder itself for a link, so root never follows a path the mail user controls.
	learnSpool    = "/var/spool/otono-learn"
	learnOldSpool = "/var/vmail/.otono-learn" // first version, inside the mail user's own tree
	learnPipeDir  = "/usr/libexec/dovecot/sieve-pipe"
	learnPipe     = learnPipeDir + "/otono-learn"
	// After 99-otono.conf, whose global mail_plugins would otherwise not reach the imap block.
	learnDovecot = "/etc/dovecot/conf.d/99-zz-otono-learn.conf"
	learnSieve   = "/etc/dovecot/sieve/otono-report-"
	learnMaxSize = 2000000 // bytes of a message kept for training
)

var learnScripts = map[string]string{
	"spam": `require ["vnd.dovecot.pipe", "copy", "imapsieve", "environment", "variables"];
if environment :matches "imap.user" "*" { set "user" "${1}"; }
pipe :copy "otono-learn" ["spam", "${user}"];
`,
	// Junk to Trash is deleting spam, not "this is ham".
	"ham": `require ["vnd.dovecot.pipe", "copy", "imapsieve", "environment", "variables"];
if environment :matches "imap.mailbox" "*" { set "mailbox" "${1}"; }
if string "${mailbox}" ["Trash", "Junk"] { stop; }
if environment :matches "imap.user" "*" { set "user" "${1}"; }
pipe :copy "otono-learn" ["ham", "${user}"];
`,
}

const learnPipeScript = `#!/bin/sh
# Otono Panel: a message moved into or out of Junk, for the agent to learn from (mail_learn.go).
case "$1" in spam|ham) ;; *) exit 0 ;; esac
d=` + learnSpool + `
# A mailbox in an account home (mail_home.go) runs as the account user, who cannot write the
# shared spool: its files go in the mailbox's own folder, inside the account's quota.
case "$HOME" in /home*/*/mail/*/*) d="$HOME/otono-learn"; mkdir -p -m 0750 "$d" 2>/dev/null || exit 0 ;; esac
[ "$(ls -A "$d" 2>/dev/null | wc -l)" -lt 2000 ] || exit 0
f=$(mktemp "$d/.tmp.XXXXXXXX") || exit 0
head -c ` + "2000000" + ` > "$f"
mv "$f" "$d/$1.$(date +%s).$$.$(printf %s "$2" | tr -cd 'a-zA-Z0-9@._-' | head -c 200)"
exit 0
`

const learnDovecotConf = `# Otono Panel: moving mail into or out of Junk trains the spam filter (mail_learn.go).
protocol imap {
  mail_plugins = $mail_plugins imap_sieve
}
plugin {
  sieve_plugins = sieve_imapsieve sieve_extprograms
  sieve_global_extensions = +vnd.dovecot.pipe +vnd.dovecot.environment
  sieve_pipe_bin_dir = ` + learnPipeDir + `
  imapsieve_mailbox1_name = Junk
  imapsieve_mailbox1_causes = COPY
  imapsieve_mailbox1_before = file:` + learnSieve + `spam.sieve
  imapsieve_mailbox2_name = *
  imapsieve_mailbox2_from = Junk
  imapsieve_mailbox2_causes = COPY
  imapsieve_mailbox2_before = file:` + learnSieve + `ham.sieve
}
`

// learnSetup installs (on) or removes (off) Junk-folder training. A Dovecot that rejects the
// config gets none of it, and mail keeps working.
func learnSetup(on bool) error {
	if !on {
		if _, err := os.Stat(learnDovecot); err != nil {
			return nil
		}
		if err := os.Remove(learnDovecot); err != nil {
			return err
		}
		return exec.Command("systemctl", "reload", "dovecot").Run()
	}
	if err := os.MkdirAll(filepath.Dir(learnSieve), 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(learnPipeDir, 0755); err != nil {
		return err
	}
	if err := os.Chmod(learnPipeDir, 0755); err != nil {
		return err
	} // agent umask 0077: the mail user runs the script
	if err := os.Mkdir(learnSpool, 0770); err != nil && !os.IsExist(err) {
		return err
	}
	if info, err := os.Lstat(learnSpool); err != nil || !info.IsDir() {
		return fmt.Errorf("%s is not a folder", learnSpool)
	}
	// The IMAP process of a /var/vmail mailbox runs as vmail (uid/gid 5000). Account users
	// get no write here (they could fill the root filesystem or train for another domain):
	// a mailbox in a home spools into its own folder (learnHomeRun).
	if err := os.Lchown(learnSpool, 0, 5000); err != nil {
		return err
	}
	if err := os.Chmod(learnSpool, 0770); err != nil {
		return err
	}
	_ = os.RemoveAll(learnOldSpool)
	// Dovecot writes mail_spool_t (the label of /var/vmail); not -R: only the folder itself.
	if out, err := exec.Command("chcon", "-t", "mail_spool_t", learnSpool).CombinedOutput(); err != nil && fileExists("/sys/fs/selinux/enforce") {
		return fmt.Errorf("chcon: %s", lastLines(string(out), 1))
	}
	// The imap_sieve plugin must exist: doveconf does not load plugins, so a missing one would
	// only show as failing IMAP logins after the reload.
	if out, err := exec.Command("doveconf", "-h", "mail_plugin_dir").Output(); err == nil && !fileExists(filepath.Join(strings.TrimSpace(string(out)), "lib95_imap_sieve_plugin.so")) {
		return errors.New("the Dovecot imap_sieve plugin is not installed (dovecot-pigeonhole)")
	}
	if err := writeFileAtomic(learnPipe, []byte(learnPipeScript), 0755); err != nil {
		return err
	}
	if err := os.Chmod(learnPipe, 0755); err != nil {
		return err
	} // agent umask 0077
	// The scripts compile against the config, so it goes in first; it is taken out on failure.
	if err := writeFileAtomic(learnDovecot, []byte(learnDovecotConf), 0644); err != nil {
		return err
	}
	_ = os.Chmod(learnDovecot, 0644)
	fail := func(err error) error { _ = os.Remove(learnDovecot); return err }
	for kind, script := range learnScripts {
		path := learnSieve + kind + ".sieve"
		if err := writeFileAtomic(path, []byte(script), 0644); err != nil {
			return fail(err)
		}
		if out, err := exec.Command("sievec", path).CombinedOutput(); err != nil {
			return fail(fmt.Errorf("sievec: %s", lastLines(string(out), 2)))
		}
		for _, p := range []string{path, strings.TrimSuffix(path, ".sieve") + ".svbin"} {
			if err := os.Chmod(p, 0644); err != nil {
				return fail(err)
			}
		}
	}
	_ = exec.Command("restorecon", "-R", learnPipeDir, filepath.Dir(learnSieve), learnDovecot).Run()
	if out, err := exec.Command("doveconf", "-n").CombinedOutput(); err != nil {
		return fail(fmt.Errorf("doveconf: %s", lastLines(string(out), 2)))
	}
	if err := exec.Command("systemctl", "reload", "dovecot").Run(); err != nil {
		return fail(fmt.Errorf("dovecot reload: %w", err))
	}
	return nil
}

// learnSpoolRun learns from each queued message once and removes it, also when it is not
// learned (training off, limit reached, spam filter missing): nothing piles up.
func learnSpoolRun() {
	entries, err := os.ReadDir(learnSpool)
	if err != nil {
		return
	}
	// Oldest first: a message moved into Junk and back out again ends as ham.
	mtime := func(e os.DirEntry) int64 {
		if i, err := e.Info(); err == nil {
			return i.ModTime().UnixNano()
		}
		return 0
	}
	sort.SliceStable(entries, func(i, j int) bool { return mtime(entries[i]) < mtime(entries[j]) })
	cfg := loadScanConfig()
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".tmp.") {
			if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > time.Hour {
				_ = os.Remove(filepath.Join(learnSpool, name))
			}
			continue
		}
		path := filepath.Join(learnSpool, name)
		if e.IsDir() {
			_ = os.RemoveAll(path)
			continue
		} // not from the pipe script
		if err := learnOne(cfg, name, path); err != nil {
			log.Printf("junk training %s: %v", name, err)
		}
		_ = os.Remove(path) // a link is removed, never what it points to
	}
	learnHomeRun(cfg)
}

var learnHomeNameRE = regexp.MustCompile(`^(spam|ham)\.[0-9]+\.[0-9]+\.[A-Za-z0-9@._-]{0,200}$`)

// learnHomeRun trains from the otono-learn folder of each mailbox in an account home. The
// folder is opened one component at a time without following links (openDirNoFollow), and
// the mailbox, not the file name, says which domain's daily limit counts. At most 50 files
// per mailbox and run; the rest wait (they count toward the account's own quota).
func learnHomeRun(cfg scanConfig) {
	raw, _ := os.ReadFile(dovecotUsersFile)
	for _, line := range strings.Split(string(raw), "\n") {
		email, _, _ := strings.Cut(line, ":")
		_, uid, maildir, _, ok := mailUserFields(line)
		if !ok || !mailInHome(maildir) || !validMailAddress(email) {
			continue
		}
		if _, err := os.Lstat(filepath.Join(maildir, "otono-learn")); err != nil {
			continue // the common case: nothing queued
		}
		owner := mailOwnerFromLine(uid, maildir)
		if owner == nil {
			continue
		}
		dir, err := openDirNoFollow(owner.home, filepath.Join(maildir, "otono-learn"))
		if err != nil {
			continue
		}
		names, _ := dir.Readdirnames(200)
		sort.Strings(names) // kind.time...: oldest first within a second's resolution
		domain := email[strings.LastIndex(email, "@")+1:]
		done := 0
		for _, name := range names {
			if done >= 50 {
				break
			}
			if strings.HasPrefix(name, ".tmp.") || !learnHomeNameRE.MatchString(name) {
				continue
			}
			done++
			kind := name[:strings.IndexByte(name, '.')]
			fd, err := syscall.Openat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
			if err == nil {
				f := os.NewFile(uintptr(fd), name)
				if err := learnFile(cfg, kind, domain, f); err != nil {
					log.Printf("junk training %s: %v", email, err)
				}
				f.Close()
			}
			_ = syscall.Unlinkat(int(dir.Fd()), name) // removes a link itself, never its target
		}
		dir.Close()
	}
}

// learnOne trains from one spool file named kind.time.pid.user. The domain of user is the
// one whose daily limit counts.
func learnOne(cfg scanConfig, name, path string) error {
	parts := strings.SplitN(name, ".", 4) // kind.time.pid.user
	if len(parts) != 4 || (parts[0] != "spam" && parts[0] != "ham") || !validMailAddress(parts[3]) {
		return errors.New("bad name")
	}
	if !cfg.Enabled || cfg.NoUserLearn || !spamFilterOn() {
		return nil
	}
	domain := strings.ToLower(parts[3][strings.LastIndex(parts[3], "@")+1:])
	// No links, and a FIFO must not block the agent.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return learnFile(cfg, parts[0], domain, f)
}

// learnFile trains spam or ham from an opened spool file, counted for domain.
func learnFile(cfg scanConfig, kind, domain string, f *os.File) error {
	if !cfg.Enabled || cfg.NoUserLearn || !spamFilterOn() {
		return nil
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("not a file")
	}
	body, err := io.ReadAll(io.LimitReader(f, learnMaxSize))
	if err != nil {
		return err
	}
	if !learnAllowed(domain) {
		return fmt.Errorf("daily limit reached for %s", domain)
	}
	if err := saLearn(kind, string(body)); err != nil {
		return err
	}
	learnCounted(domain)
	return nil
}
