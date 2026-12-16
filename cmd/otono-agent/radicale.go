package main

// CalDAV/CardDAV logins: mailbox passwords are mirrored into Radicale's htpasswd file.

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

// radicaleUpsert sets the bcrypt password of a login. It does nothing when Radicale is not installed.
func radicaleUpsert(email, password string) error {
	path := "/etc/radicale/users"
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	radicaleMu.Lock()
	defer radicaleMu.Unlock()
	cmd := exec.Command("htpasswd", "-B", "-C", "10", "-i", path, email)
	cmd.Stdin = strings.NewReader(password + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return errors.New(strings.TrimSpace(string(out)))
	}
	if err := os.Chmod(path, 0640); err != nil {
		return err
	}
	return exec.Command("chown", "root:radicale", path).Run()
}

// radicaleMu serialises changes to /etc/radicale/users: a delete rewrites the whole file
// and would lose a login htpasswd adds at the same time.
var radicaleMu sync.Mutex

// radicaleCollections holds one folder of calendars and contacts per login.
const radicaleCollections = "/var/lib/radicale/collections/collection-root"

// radicaleGone: login belongs to target, a mailbox address or "@domain" (every mailbox of
// the domain).
func radicaleGone(login, target string) bool {
	return login == target || strings.HasPrefix(target, "@") && strings.HasSuffix(login, target)
}

// radicaleDelete removes the login of a deleted mailbox, or of every mailbox of a deleted
// domain ("@domain"), and its calendars and contacts: a mailbox made later with the same
// address must not find them.
func radicaleDelete(email string) {
	radicaleMu.Lock()
	defer radicaleMu.Unlock()
	path := "/etc/radicale/users"
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	lines := []string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if login, _, _ := strings.Cut(line, ":"); strings.TrimSpace(line) == "" || radicaleGone(login, email) {
			continue
		}
		lines = append(lines, line)
	}
	// Atomic: Radicale re-reads the file when it changes and must never see half of it.
	if writeFileAtomic(path, []byte(strings.Join(lines, "\n")+"\n"), 0640) != nil {
		return
	}
	_ = exec.Command("chown", "root:radicale", path).Run()
	radicaleDropCollections(email)
}

// radicaleDropCollections deletes the collection folders of target's logins. Radicale's
// own folder: only plain directories named like a mail address are removed, and RemoveAll
// does not follow symlinks below them.
func radicaleDropCollections(target string) {
	entries, err := os.ReadDir(radicaleCollections)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Type().IsDir() && validMailAddress(e.Name()) && radicaleGone(e.Name(), target) {
			_ = os.RemoveAll(filepath.Join(radicaleCollections, e.Name()))
		}
	}
}
