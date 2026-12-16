package main

// Convert Addon Domain to Account (panel worker/convert.go, docs/ACCOUNT_TOOLS.md): the
// agent side. Three operations, each safe to run twice:
//
//   - account.convert.copy copies a folder from one account's home to another's. The source
//     user runs `tar -c` and the target user runs `tar -x`, joined by a pipe: root opens no
//     file in either home, so a link the user planted reaches only what that user could
//     read or write anyway. Files belong to the target user (no --same-owner) and get the
//     SELinux label of the folder they land in (no --selinux or --xattrs).
//   - account.convert.mail switches the Dovecot lines of the moved domains' mailboxes in
//     the source home to the target home (uid, gid, maildir).
//   - account.convert.release drops the source account's PHP pools and layout files of the
//     moved sites and moves the copied folders aside to ~/.otono-converted/<stamp>/, as the
//     source user: nothing is deleted.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/layout"
)

// convertSide is one account of a conversion, checked: a panel user and its home.
type convertSide struct{ user, home string }

func convertSideFrom(payload map[string]any, prefix string) (convertSide, error) {
	user := str(payload, prefix+"User")
	home, err := cleanManagedHome(str(payload, prefix+"Home"))
	if err != nil || !usernameRE.MatchString(user) || reservedAccountNames[user] {
		return convertSide{}, errors.New("invalid " + prefix + " account")
	}
	if err := panelUserHome(user, home); err != nil {
		return convertSide{}, err
	}
	return convertSide{user, home}, nil
}

func convertSides(payload map[string]any) (convertSide, convertSide, error) {
	from, err := convertSideFrom(payload, "from")
	if err != nil {
		return from, from, err
	}
	to, err := convertSideFrom(payload, "to")
	if err != nil {
		return from, to, err
	}
	if from.user == to.user || from.home == to.home {
		return from, to, errors.New("the two accounts must differ")
	}
	return from, to, nil
}

// convertPathRE is a relative path of plain names; convertRel rejects "." and "..".
var convertPathRE = regexp.MustCompile(`^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$`)

// convertReserved are home folders that are never a site folder to copy or move aside.
var convertReserved = map[string]bool{"mail": true, "logs": true, "tmp": true, ".ssh": true, "etc": true, ".trash": true, ".otono-converted": true, "public_ftp": true}

// convertRel checks a path relative to a home. kind "web": a site folder (not public_html
// itself as a source, never a service folder); "mail": exactly mail/<domain>.
func convertRel(p, kind string, source bool) error {
	if len(p) > 400 || !convertPathRE.MatchString(p) {
		return fmt.Errorf("invalid path %q", p)
	}
	for _, part := range strings.Split(p, "/") {
		if part == "." || part == ".." {
			return fmt.Errorf("invalid path %q", p)
		}
	}
	first, rest, _ := strings.Cut(p, "/")
	if kind == "mail" {
		if first != "mail" || !domainRE.MatchString(rest) || strings.Contains(rest, "/") {
			return fmt.Errorf("invalid mail path %q", p)
		}
		return nil
	}
	if convertReserved[first] || (source && p == "public_html") {
		return fmt.Errorf("%s is not a site folder", p)
	}
	return nil
}

// convertCopying holds the target accounts with a copy running: a retried job must not
// write into the same tree as a copy still in flight.
var convertCopying sync.Map

func accountConvertCopy(payload map[string]any) (map[string]any, error) {
	from, to, err := convertSides(payload)
	if err != nil {
		return nil, err
	}
	kind := str(payload, "kind")
	if kind != "web" && kind != "mail" {
		return nil, errors.New("invalid copy kind")
	}
	fromRel, toRel := str(payload, "fromPath"), str(payload, "toPath")
	if err := convertRel(fromRel, kind, true); err != nil {
		return nil, err
	}
	if err := convertRel(toRel, kind, false); err != nil {
		return nil, err
	}
	if kind == "mail" && fromRel != toRel {
		return nil, errors.New("mail keeps its path")
	}
	newOnly := boolValue(payload, "newOnly")
	// A retried job (otonod restarted mid-copy) waits for the copy still in flight.
	for deadline := time.Now().Add(6 * time.Hour); ; time.Sleep(5 * time.Second) {
		if _, busy := convertCopying.LoadOrStore(to.user, true); !busy {
			break
		}
		if time.Now().After(deadline) {
			return nil, errors.New("a copy into this account is still running")
		}
	}
	defer convertCopying.Delete(to.user)
	fromAbs, toAbs := filepath.Join(from.home, fromRel), filepath.Join(to.home, toRel)
	if absent, err := convertMissing(from, fromAbs); err != nil {
		return nil, err
	} else if absent {
		if kind == "mail" {
			return map[string]any{"copied": false}, nil // no mailbox of this domain in the home
		}
		return nil, fmt.Errorf("%s is not a folder", fromRel)
	}
	if kind == "mail" {
		o, err := mailOwnerFrom(map[string]any{"username": to.user, "homeDir": to.home})
		if err != nil || o == nil {
			return nil, errors.New("invalid mail owner")
		}
		if err := mailHomeMkdir(o, toAbs); err != nil { // labels ~/mail mail_home_rw_t
			return nil, err
		}
	} else if out, err := userRun(to.user, to.home, 30*time.Second, "", nil, "mkdir", "-p", toAbs); err != nil {
		return nil, fmt.Errorf("mkdir: %s", lastLines(out, 2))
	}
	if kind == "web" && toRel == "public_html" && !newOnly {
		// The new account's placeholder page would shadow the site's index.php.
		index := filepath.Join(toAbs, "index.html")
		if raw, err := userRead(to.user, index); err == nil && len(raw) < 1024 && bytes.Contains(raw, []byte("<p>Hosted by Otono Panel v3.</p>")) {
			_, _ = userRun(to.user, to.home, 30*time.Second, "", nil, "rm", "-f", "--", index)
		}
	}
	// --mode on the reading side: the archive carries no setuid, setgid or sticky bit and no
	// group or world write, so the source user keeps no way into the new account's files.
	// Mail is also closed to others (0750/0640, as mailHomeMode).
	mode := "--mode=u-s,g-s,o-t,go-w"
	if kind == "mail" {
		mode += ",o-rwx"
	}
	create := []string{"tar", "-C", fromAbs, mode, "--warning=no-file-changed", "--warning=no-file-removed"}
	extract := []string{"tar", "-C", toAbs, "-xpf", "-", "--no-same-owner"}
	if newOnly {
		// Mail delivered since the first pass lands in new/; cur/ and tmp/ were copied then.
		create = append(create, "--exclude=cur", "--exclude=tmp")
		extract = append(extract, "--skip-old-files")
	}
	create = append(create, "-cf", "-", ".")
	pr, pw := io.Pipe()
	createOut := &cappedBuffer{limit: 4096}
	created := make(chan error, 1)
	go func() {
		err := userRunIO(from.user, from.home, 6*time.Hour, nil, nil, pw, createOut, create...)
		_ = pw.Close() // EOF, not the error: the reader would report it as its own
		created <- err
	}()
	extractOut := &cappedBuffer{limit: 4096}
	extractErr := userRunIO(to.user, to.home, 6*time.Hour, nil, pr, io.Discard, extractOut, extract...)
	_ = pr.CloseWithError(io.ErrClosedPipe) // a writer still blocked stops
	createErr := <-created
	// GNU tar exits 1 when a file changed while it read it (mail being delivered): the copy
	// is complete apart from that file. 2 is a real failure, and its message is the cause
	// when the unpacking side failed too.
	var exitErr *exec.ExitError
	if createErr != nil && !(errors.As(createErr, &exitErr) && exitErr.ExitCode() == 1) {
		return nil, fmt.Errorf("read %s: %s", fromRel, lastLines(createOut.String(), 3))
	}
	if extractErr != nil {
		return nil, fmt.Errorf("unpack into %s: %s", toRel, lastLines(extractOut.String(), 3))
	}
	return map[string]any{"copied": true}, nil
}

// convertMissing reports whether dir is not a folder for the account user: test's exit 1.
// Any other failure (a timeout, the slice at its process limit) is an error, never "absent".
func convertMissing(side convertSide, dir string) (bool, error) {
	out, err := userRun(side.user, side.home, 30*time.Second, "", nil, "test", "-d", dir)
	var exitErr *exec.ExitError
	if err == nil {
		return false, nil
	}
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return true, nil
	}
	return false, fmt.Errorf("check %s: %v %s", filepath.Base(dir), err, lastLines(out, 2))
}

// accountConvertMail points the Dovecot lines of the domains' mailboxes in the source home
// at the same maildirs in the target home, with the target's uid and gid. Mailboxes still in
// /var/vmail or already switched are left as they are.
func accountConvertMail(payload map[string]any) (map[string]any, error) {
	from, to, err := convertSides(payload)
	if err != nil {
		return nil, err
	}
	domains := map[string]bool{}
	for _, d := range stringList(payload["domains"]) {
		d = strings.ToLower(d)
		if !domainRE.MatchString(d) {
			return nil, errors.New("invalid domain")
		}
		domains[d] = true
	}
	o, err := mailOwnerFrom(map[string]any{"username": to.user, "homeDir": to.home})
	if err != nil || o == nil {
		return nil, errors.New("invalid mail owner")
	}
	switched := []string{}
	mailUsersMu.Lock()
	raw, err := os.ReadFile(dovecotUsersFile)
	if err != nil && !os.IsNotExist(err) {
		mailUsersMu.Unlock()
		return nil, err
	}
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		email, _, _ := strings.Cut(line, ":")
		_, domain, ok := strings.Cut(email, "@")
		if !ok || !domains[domain] {
			continue
		}
		hash, _, home, extra, ok := mailUserFields(line)
		prefix := filepath.Join(from.home, "mail", domain) + "/"
		if !ok || !strings.HasPrefix(home, prefix) {
			continue
		}
		local := strings.TrimPrefix(home, prefix)
		if local == "" || strings.Contains(local, "/") || local == ".." {
			continue
		}
		// Only to a maildir the copy made: never point a mailbox at an empty folder.
		if absent, err := convertMissing(to, o.maildir(domain, local)); err != nil || absent {
			mailUsersMu.Unlock()
			if err == nil {
				err = fmt.Errorf("%s has no copied maildir in %s", email, to.home)
			}
			return nil, err
		}
		lines[i] = mailHomeLine(email, hash, o, o.maildir(domain, local), mailExtraWithoutLocation(extra))
		switched = append(switched, email)
	}
	err = nil
	if len(switched) > 0 {
		err = writeMailFile(dovecotUsersFile, strings.Join(lines, "\n"))
	}
	mailUsersMu.Unlock()
	if err != nil {
		return nil, err
	}
	for _, email := range switched {
		_, _ = runFor(30*time.Second, "doveadm", "kick", email)
	}
	if len(switched) > 0 {
		if err := mailReload(); err != nil {
			return nil, err
		}
	}
	return map[string]any{"switched": len(switched)}, nil
}

var convertStampRE = regexp.MustCompile(`^[0-9]{1,20}$`)

// accountConvertRelease runs after the moved sites are applied as the new account: the
// source's pools and layout files of those sites go, and the copied folders move aside.
func accountConvertRelease(payload map[string]any) (map[string]any, error) {
	from, err := convertSideFrom(payload, "from")
	if err != nil {
		return nil, err
	}
	stamp := str(payload, "stamp")
	if !convertStampRE.MatchString(stamp) {
		return nil, errors.New("invalid stamp")
	}
	domains := stringList(payload["domains"])
	for _, d := range domains {
		if !domainRE.MatchString(d) {
			return nil, errors.New("invalid domain")
		}
	}
	paths := stringList(payload["paths"])
	for _, p := range paths {
		kind := "web"
		if strings.HasPrefix(p, "mail/") {
			kind = "mail"
		}
		if err := convertRel(p, kind, true); err != nil {
			return nil, err
		}
	}
	for _, d := range domains {
		removeSitePools(from.user+"-"+strings.ReplaceAll(d, ".", "_"), "")
		_ = layout.Default().RemoveDomain(from.user, d)
	}
	aside := filepath.Join(".otono-converted", stamp)
	run := func(args ...string) error {
		if out, err := userRun(from.user, from.home, 10*time.Minute, "", nil, args...); err != nil {
			return fmt.Errorf("%s: %s", args[0], lastLines(out, 2))
		}
		return nil
	}
	if err := run("mkdir", "-p", "-m", "0700", filepath.Join(from.home, ".otono-converted")); err != nil {
		return nil, err
	}
	moved := 0
	for _, p := range paths {
		src := filepath.Join(from.home, p)
		// Gone already (a retry), or never there (a domain without mail in the home).
		if _, err := userRun(from.user, from.home, 30*time.Second, "", nil, "sh", "-c", `test -e "$1" || test -L "$1"`, "probe", src); err != nil {
			continue
		}
		dest := filepath.Join(from.home, aside, p)
		if err := run("mkdir", "-p", filepath.Dir(dest)); err != nil {
			return nil, err
		}
		// mv -T moves a link as the link: a folder the user swapped for one is not followed.
		if err := run("mv", "-T", "--", src, dest); err != nil {
			return nil, err
		}
		moved++
	}
	return map[string]any{"aside": aside, "moved": moved}, nil
}
