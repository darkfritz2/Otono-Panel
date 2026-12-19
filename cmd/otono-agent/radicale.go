package main

// CalDAV/CardDAV logins: a mailbox's own password hash is mirrored into Radicale's htpasswd
// file (htpasswd_encryption = autodetect, deploy/radicale.sh). The mailbox keeps one
// password and no plaintext is kept: a new password, an imported hash and mailboxes made
// before Radicale (radicale.sync) all log in without a reset.

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

const radicaleUsers = "/etc/radicale/users"

// radicaleCollections holds one folder of calendars and contacts per login.
const radicaleCollections = "/var/lib/radicale/collections/collection-root"

// radicaleHashRE: the SHA-crypt hashes Radicale's autodetect recognises (16-character
// salt). Nothing else may be written: autodetect compares a hash it does not recognise as a
// plaintext password, so the hash itself would log in. cPanel's $1$ and short salts stay out.
var radicaleHashRE = regexp.MustCompile(`^(\$5\$(rounds=[1-9][0-9]{3,4}\$)?[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{43}|\$6\$(rounds=[1-9][0-9]{3,4}\$)?[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{86})$`)

// radicaleMu serialises changes to the users file: each change rewrites the whole file.
var radicaleMu sync.Mutex

// radicaleHashFromDovecot returns the hash of an otono-users password field when Radicale
// can check it, else "".
func radicaleHashFromDovecot(field string) string {
	for _, scheme := range []string{"{SHA512-CRYPT}", "{SHA256-CRYPT}", "{CRYPT}"} {
		field = strings.TrimPrefix(field, scheme)
	}
	if radicaleHashRE.MatchString(field) {
		return field
	}
	return ""
}

// radicaleWriteLocked rewrites the users file without the logins drop matches and with the
// lines of add appended. A suspended account has no login there, whoever writes the file: its
// hash comes back from otono-users on unsuspend. It does nothing when Radicale is not installed.
func radicaleWriteLocked(drop func(login string) bool, add []string) error {
	raw, err := os.ReadFile(radicaleUsers)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	lines := radicaleLines(string(raw), drop, add, suspendedMailDomains())
	group, err := user.LookupGroup("radicale")
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return err
	}
	// Atomic, and root:radicale 0640 before the rename: Radicale re-reads the file when it
	// changes and must never see half of it or a copy it cannot read.
	temp := radicaleUsers + ".otono-tmp"
	_ = os.Remove(temp)
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0640)
	if err != nil {
		return err
	}
	_, err = f.WriteString(strings.Join(lines, "\n") + "\n")
	if err == nil {
		err = f.Sync() // a crash must not leave an empty file: every login would be gone
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(temp, 0640) // the agent's umask is 0077
	}
	if err == nil {
		err = os.Chown(temp, 0, gid)
	}
	if err == nil {
		err = os.Rename(temp, radicaleUsers)
	}
	if err != nil {
		_ = os.Remove(temp)
	}
	return err
}

func radicaleLines(old string, drop func(login string) bool, add []string, suspended map[string]string) []string {
	lines := []string{}
	keep := func(line string, drop func(string) bool) {
		login, _, _ := strings.Cut(line, ":")
		if _, off := suspended[login[strings.LastIndex(login, "@")+1:]]; off || strings.TrimSpace(line) == "" || drop(login) {
			return
		}
		lines = append(lines, line)
	}
	for _, line := range strings.Split(old, "\n") {
		keep(line, drop)
	}
	for _, line := range add {
		keep(line, func(string) bool { return false })
	}
	return lines
}

// radicaleSuspendSync brings the calendar logins in line with the suspended accounts.
func radicaleSuspendSync() error {
	if !fileExists(radicaleUsers) || !fileExists(dovecotUsersFile) {
		return nil
	}
	_, err := radicaleSync(nil)
	return err
}

// radicaleSet gives a login the mailbox's password hash; an empty hash removes the login
// (its calendars stay) until the mailbox gets a hash Radicale can check.
func radicaleSet(email, hash string) error {
	if !validMailAddress(email) || email != strings.ToLower(email) || hash != "" && !radicaleHashRE.MatchString(hash) {
		return errors.New("invalid calendar login")
	}
	add := []string{}
	if hash != "" {
		add = append(add, email+":"+hash)
	}
	radicaleMu.Lock()
	defer radicaleMu.Unlock()
	return radicaleWriteLocked(func(login string) bool { return login == email }, add)
}

// radicaleSync is the radicale.sync op: it copies the mailboxes' password hashes from
// otono-users into Radicale's users file, so mailboxes made before Radicale was installed,
// or imported before this mirror existed, log in with their password. payload "email"
// limits it to one mailbox. A mailbox with a hash Radicale cannot check ($1$, short salt)
// loses its calendar login (an old one must not outlive the mailbox password); a mailbox of
// a suspended account has none until the unsuspend. Both are named.
func radicaleSync(payload map[string]any) (map[string]any, error) {
	only := strings.ToLower(str(payload, "email"))
	if only != "" && !validMailAddress(only) {
		return nil, errors.New("invalid mailbox")
	}
	if _, err := os.Stat(radicaleUsers); err != nil {
		return nil, errors.New("Radicale is not installed")
	}
	// mailUsersMu until Radicale is written: a password change in between must not be
	// overwritten with the old hash (mailMailbox takes the same locks in the same order).
	mailUsersMu.Lock()
	defer mailUsersMu.Unlock()
	raw, err := os.ReadFile(dovecotUsersFile)
	if err != nil {
		return nil, err
	}
	suspended := suspendedMailDomains()
	hashes := map[string]string{}
	drop := map[string]bool{}
	noHash, onSuspended := []string{}, []string{}
	for _, line := range strings.Split(string(raw), "\n") {
		email, rest, ok := strings.Cut(line, ":")
		if !ok || !validMailAddress(email) || email != strings.ToLower(email) || only != "" && email != only {
			continue
		}
		field, _, _ := strings.Cut(rest, ":")
		hash := radicaleHashFromDovecot(field)
		if _, ok := suspended[email[strings.LastIndex(email, "@")+1:]]; ok {
			onSuspended = append(onSuspended, email)
			continue
		}
		drop[email] = true
		if hash == "" {
			noHash = append(noHash, email)
			delete(hashes, email)
			continue
		}
		hashes[email] = hash
	}
	add := []string{}
	for email, hash := range hashes {
		add = append(add, email+":"+hash)
	}
	radicaleMu.Lock()
	defer radicaleMu.Unlock()
	if err := radicaleWriteLocked(func(login string) bool { return drop[login] }, add); err != nil {
		return nil, err
	}
	return map[string]any{"synced": len(add), "needNewPassword": noHash, "suspended": onSuspended}, nil
}

// radicaleGone: login belongs to target, a mailbox address or "@domain" (every mailbox of
// the domain).
func radicaleGone(login, target string) bool {
	return login == target || strings.HasPrefix(target, "@") && strings.HasSuffix(login, target)
}

// radicaleDelete removes the login of a deleted mailbox, or of every mailbox of a deleted
// domain ("@domain"), and its calendars and contacts: a mailbox made later with the same
// address must not find them.
func radicaleDelete(target string) {
	if !validMailAddress(target) && !(strings.HasPrefix(target, "@") && domainRE.MatchString(target[1:])) {
		return
	}
	radicaleDropShares(target)
	radicaleMu.Lock()
	defer radicaleMu.Unlock()
	if radicaleWriteLocked(func(login string) bool { return radicaleGone(login, target) }, nil) != nil {
		return
	}
	if err := radicaleDropCollections(radicaleCollections, target); err != nil {
		log.Printf("radicale: calendars of %s not removed: %v", target, err)
	}
}

// radicaleDropCollections deletes the collection folders of target's logins under root.
// The folders belong to the radicale user, who could swap any of them for a symlink: root
// is opened without following one on the way, and os.Root keeps every removal inside it
// without following symlinks. Only plain directories named like a mail address go.
func radicaleDropCollections(root, target string) error {
	dir, err := openDirNoFollow("/", root)
	if err != nil {
		return err
	}
	defer dir.Close()
	pinned, err := os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", dir.Fd()))
	if err != nil {
		return err
	}
	defer pinned.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	var first error // one folder that will not go must not keep the others
	for _, e := range entries {
		if e.Type().IsDir() && validMailAddress(e.Name()) && radicaleGone(e.Name(), target) {
			if err := pinned.RemoveAll(e.Name()); err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}
