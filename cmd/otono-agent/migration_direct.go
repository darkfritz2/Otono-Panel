package main

// Copying a cPanel account straight from its server over SSH, as root: nothing is backed up
// there first, so neither server needs room for a second copy. The transfer (migration_transfer.go)
// streams the account's settings here (pkgacct --stdout-archive, without home and database
// contents); once the panel has made the account, the restore (migration.go) pipes the home into tar,
// which runs as the account's user, and each database into MariaDB. The old server is not trusted:
// nothing it sends is written by root outside a staging folder.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// settingsArchiveSuffix marks an archive without home and databases: it is of use only to the
// restore that follows, and never listed for Restore archive.
const settingsArchiveSuffix = ".settings.tar.gz"

var (
	directHomeRE    = regexp.MustCompile(`^/[A-Za-z0-9][A-Za-z0-9._/-]*$`)
	directKnownHost = "/var/lib/otono-agent/migration_known_hosts"
	directAskpass   = "/var/lib/otono-agent/migration-askpass"
)

type directSource struct {
	host, port, password, account string
	insecure                      bool
	knownHosts                    string // holds the one key the administrator confirmed
}

// sshFingerprintRE: a key's fingerprint as ssh-keygen -l prints it.
var sshFingerprintRE = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// sshHostKey is one key a server offers.
type sshHostKey struct{ Type, SHA256, line string }

// sshKeyOrder: the key shown first, and pinned when several match.
var sshKeyOrder = map[string]int{"ssh-ed25519": 0, "ecdsa-sha2-nistp256": 1, "ecdsa-sha2-nistp384": 2, "ecdsa-sha2-nistp521": 3, "rsa-sha2-512": 4, "ssh-rsa": 5}

// parseHostKeys reads ssh-keyscan's lines ("host type base64"; "[host]:port" for another port).
func parseHostKeys(scan string) []sshHostKey {
	var keys []sshHostKey
	for _, line := range strings.Split(scan, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || strings.HasPrefix(f[0], "#") {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(f[2])
		if _, known := sshKeyOrder[f[1]]; err != nil || !known {
			continue
		}
		sum := sha256.Sum256(blob)
		keys = append(keys, sshHostKey{Type: f[1], SHA256: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), line: strings.Join(f, " ")})
	}
	sort.SliceStable(keys, func(i, j int) bool { return sshKeyOrder[keys[i].Type] < sshKeyOrder[keys[j].Type] })
	return keys
}

// sshHostKeys asks a server for its keys. Nothing is sent to it but the question.
func sshHostKeys(host, port string) ([]sshHostKey, error) {
	if !transferHostRE.MatchString(host) || !transferPortRE.MatchString(port) {
		return nil, errors.New("host or SSH port is not valid")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ssh-keyscan", "-T", "10", "-p", port, "--", host).Output()
	keys := parseHostKeys(string(out))
	if len(keys) == 0 {
		if err == nil {
			err = errors.New("no answer")
		}
		return nil, fmt.Errorf("no SSH key from %s port %s (%v): check the SSH port and that server's firewall", host, port, err)
	}
	return keys, nil
}

// pin makes the known-hosts file ssh is held to: the one key whose fingerprint the administrator
// confirmed in the panel. Without it ssh would take whatever key answers first and then send
// root's password to it.
func (s *directSource) pin(fingerprint string) error {
	if !sshFingerprintRE.MatchString(fingerprint) {
		return errors.New("the SSH key of " + s.host + " is not confirmed: start the transfer from the list of accounts, which shows the key's fingerprint")
	}
	keys, err := sshHostKeys(s.host, s.port)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if key.SHA256 == fingerprint {
			sum := sha256.Sum256([]byte(key.line))
			s.knownHosts = directKnownHost + "." + hex.EncodeToString(sum[:8])
			_, err := writeFileIfChanged(s.knownHosts, []byte(key.line+"\n"), 0600)
			return err
		}
	}
	return fmt.Errorf("the SSH key of %s is not the one that was confirmed (it has %s now); the password was not sent. If that server was reinstalled, start the transfer again and compare the new fingerprint", s.host, keys[0].SHA256)
}

// newDirectSource reads host, sshPort, password (of root), cpanelUser, sshSha256 and insecure.
func newDirectSource(payload map[string]any) (*directSource, error) {
	s := &directSource{host: str(payload, "host"), port: str(payload, "sshPort"), password: str(payload, "password"), account: strings.ToLower(str(payload, "cpanelUser"))}
	s.insecure, _ = payload["insecure"].(bool)
	if s.port == "" {
		s.port = "22"
	}
	if !transferHostRE.MatchString(s.host) || !transferPortRE.MatchString(s.port) || !cpmoveRootRE.MatchString("cpmove-"+s.account) {
		return nil, errors.New("host, SSH port or cPanel user is not valid")
	}
	if s.password == "" || strings.ContainsAny(s.password, "\r\n\x00") {
		return nil, errors.New("the root password of the cPanel server is required")
	}
	if !s.insecure {
		if err := s.pin(str(payload, "sshSha256")); err != nil {
			return nil, err
		}
	}
	// ssh takes a password only from a terminal or from this program; the password itself is in
	// the environment of the ssh process (readable by root only), never in a file or argument.
	const script = "#!/bin/sh\nprintf '%s\\n' \"$OTONO_SSH_PASSWORD\"\n"
	if now, _ := os.ReadFile(directAskpass); string(now) != script {
		// By rename: another transfer may be running it.
		part := directAskpass + "." + randomAgentPassword()[:12]
		if err := os.WriteFile(part, []byte(script), 0700); err != nil {
			return nil, err
		}
		if err := renameSynced(part, directAskpass); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *directSource) options() []string {
	// Only the confirmed key (pin); "insecure" is the administrator's own choice to take any.
	hosts, check := s.knownHosts, "yes"
	if s.insecure {
		hosts, check = "/dev/null", "no"
	}
	options := []string{"-F", "/dev/null", "-p", s.port}
	for _, o := range []string{"StrictHostKeyChecking=" + check, "UserKnownHostsFile=" + hosts, "GlobalKnownHostsFile=/dev/null", "PubkeyAuthentication=no", "PreferredAuthentications=password,keyboard-interactive",
		"NumberOfPasswordPrompts=1", "ConnectTimeout=20", "ServerAliveInterval=30", "ServerAliveCountMax=6", "ClearAllForwardings=yes", "LogLevel=ERROR"} {
		options = append(options, "-o", o)
	}
	return options
}

// run runs one command on the cPanel server. script holds only values this file has checked.
func (s *directSource) run(ctx context.Context, out io.Writer, script string, sshArgs ...string) error {
	args := append(s.options(), sshArgs...)
	cmd := exec.CommandContext(ctx, "ssh", append(args, "root@"+s.host, "--", script)...)
	cmd.Env = append(os.Environ(), "SSH_ASKPASS="+directAskpass, "SSH_ASKPASS_REQUIRE=force", "OTONO_SSH_PASSWORD="+s.password)
	cmd.WaitDelay = 5 * time.Second
	var problems bytes.Buffer
	kept := &keptError{w: out}
	cmd.Stdout, cmd.Stderr = kept, &problems
	err := cmd.Run()
	if kept.err != nil {
		return kept.err
	}
	return s.explain(err, problems.String())
}

// explain turns ssh's own failures into what to do about them.
func (s *directSource) explain(err error, stderr string) error {
	switch {
	case err == nil:
		return nil
	case strings.Contains(stderr, "root@"+s.host+": Permission denied"):
		return errors.New("the cPanel server refused root's password over SSH (wrong password, or root may not sign in with one): allow it there, or use a WHM API token, which makes a full backup on that server first")
	case strings.Contains(stderr, "Host key verification failed"):
		return errors.New("the SSH key of " + s.host + " changed while the transfer ran; the password was not sent again. Start the transfer again and compare the new fingerprint")
	case strings.Contains(stderr, "ssh: connect to host"):
		return errors.New("no SSH connection to " + s.host + " port " + s.port + ": check the SSH port and that server's firewall, or use a WHM API token, which makes a full backup on that server first")
	}
	if text := lastLines(stderr, 1); text != "" {
		return errors.New("cPanel server: " + text)
	}
	return err
}

// directSizes is what a direct copy brings: the home folder and the databases.
type directSizes struct {
	home                 string
	homeBytes, databases int64
}

// measure asks for the home folder, its size without cPanel's own backups in it, and the
// size of the databases.
func (s *directSource) measure() (directSizes, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour) // du of millions of files is silent
	defer cancel()
	var out bytes.Buffer
	err := s.run(ctx, &out, `h=$(getent passwd `+s.account+` | cut -d: -f6); echo "$h"; du -sxb --exclude='backup-*_`+s.account+`.tar.gz' -- "$h" | cut -f1; uapi --output=json --user=`+s.account+` Mysql list_databases`)
	if err != nil {
		return directSizes{}, err
	}
	return parseDirectSizes(out.String())
}

func parseDirectSizes(text string) (directSizes, error) {
	var sizes directSizes
	lines := strings.SplitN(text, "\n", 3)
	if len(lines) < 3 || !directHomeRE.MatchString(lines[0]) || strings.Contains(lines[0], "..") || strings.Count(lines[0], "/") < 2 {
		return sizes, errors.New("the cPanel server did not name the account's home folder")
	}
	sizes.home = strings.TrimRight(lines[0], "/")
	var err error
	if sizes.homeBytes, err = strconv.ParseInt(strings.TrimSpace(lines[1]), 10, 64); err != nil || sizes.homeBytes < 0 {
		return sizes, errors.New("the cPanel server did not give the size of the home folder")
	}
	var reply struct {
		Result struct {
			Status json.Number
			Data   []struct {
				DiskUsage json.Number `json:"disk_usage"`
			}
		}
	}
	// An account or server without MySQL answers with an error: no databases to make room for.
	if json.Unmarshal([]byte(lines[2]), &reply) == nil {
		for _, db := range reply.Result.Data {
			if n, err := db.DiskUsage.Float64(); err == nil && n > 0 {
				sizes.databases += int64(n)
			}
		}
	}
	return sizes, nil
}

func (d directSizes) fits() error {
	return diskFits([]diskNeed{{"/home", d.homeBytes}, {"/var/lib/mysql", d.databases}})
}

// fetchSettings streams the account's settings into target. pkgacct writes no archive there.
func (s *directSource) fetchSettings(target string) error {
	sizes, err := s.measure()
	if err != nil {
		return err
	}
	if err := sizes.fits(); err != nil {
		return err
	}
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	if err := s.run(ctx, &cappedWriter{w: out, max: directSettingsMax}, "/usr/local/cpanel/scripts/pkgacct --skiphomedir --skiplogs --skipbwdata --dbbackup=name --stdout-archive "+s.account); err != nil {
		_ = os.Remove(target)
		return err
	}
	return nil
}

// directSettingsMax bounds what is taken before the account exists: normally a few KB.
const directSettingsMax = 1 << 30

// pipe runs script on the cPanel server and feeds its output to into. Output cut off reaches
// into as an error, never as its end. counter sees every byte.
func (s *directSource) pipe(ctx context.Context, counter io.Writer, script string, into func(io.Reader) error, sshArgs ...string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	reader, writer := io.Pipe()
	sent := make(chan error, 1)
	go func() {
		err := s.run(ctx, io.MultiWriter(writer, counter), script, sshArgs...)
		sent <- err
		_ = writer.CloseWithError(err)
	}()
	err := into(reader)
	if err == nil {
		_, err = io.Copy(io.Discard, reader) // tar stops reading at the end mark, before the last zeros
	}
	select {
	case sendErr := <-sent: // the server's side ended first: its reason says more than "unexpected end"
		if sendErr != nil {
			return sendErr
		}
	default:
		_ = reader.CloseWithError(errors.New("the receiving side stopped"))
		cancel()
		<-sent
	}
	return err
}

// watched is pipe without a time limit: it ends when no data came for quiet.
func (s *directSource) watched(clock *copyClock, quiet time.Duration, counter *stepWriter, script string, into func(io.Reader) error, sshArgs ...string) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := clock.guard(quiet, nil, cancel) // counter tells the clock what came
	err := s.pipe(ctx, counter, script, into, sshArgs...)
	if why := stop(); why != nil && err != nil {
		return errors.New(counter.label + ": " + why.Error())
	}
	if err == nil {
		jobStep(counter.payload, "%s: done", counter.label)
	}
	return err
}

// keptError remembers why out refused data: ssh's exit status hides it.
type keptError struct {
	w   io.Writer
	err error
}

func (k *keptError) Write(p []byte) (int, error) {
	n, err := k.w.Write(p)
	if err != nil {
		k.err = err
	}
	return n, err
}

// fetchParts brings the few files of the home that the import reads (mailbox passwords,
// autoresponders, whether public_html has its own start page) into the unpacked archive, and
// an empty dump for each database, which importDatabase fills from the server.
func (s *directSource) fetchParts(source, home string) error {
	dir := filepath.Join(source, "homedir")
	// public_html also without its index.html: then the start page of the new account goes.
	if err := os.MkdirAll(filepath.Join(dir, "public_html"), 0700); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	counter := &cappedWriter{w: io.Discard, max: directSettingsMax}
	script := "cd " + home + " || exit 2; ls -d etc .autorespond public_html/index.html 2>/dev/null | tar -cf - -T -"
	if err := s.pipe(ctx, counter, script, func(r io.Reader) error {
		cmd := exec.CommandContext(ctx, "tar", "--no-same-owner", "-xf", "-", "-C", dir)
		cmd.Stdin, cmd.WaitDelay = r, 5*time.Second
		if out, err := cmd.CombinedOutput(); err != nil {
			return errors.New("unpack: " + strings.TrimSpace(lastLines(string(out), 1)+" "+err.Error()))
		}
		return nil
	}); err != nil {
		return err
	}
	entries, err := os.ReadDir(filepath.Join(source, "mysql"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, entry := range entries {
		if db, ok := strings.CutSuffix(entry.Name(), ".create"); ok {
			if err := os.WriteFile(filepath.Join(source, "mysql", db+".sql"), nil, 0600); err != nil {
				return err
			}
		}
	}
	return nil
}

// copyHome copies the home straight into the new account's, written by the account's own user:
// whatever names or links the old server sends, they reach no further than that user does.
func (s *directSource) copyHome(payload map[string]any, sizes directSizes, username, home string) error {
	clock := clockOf(payload)
	jobStep(payload, "copying the files")
	counter := newStepWriter(payload, clock, "copying the files", sizes.homeBytes, 30, 60)
	// tar ends with 1 when a file changed or vanished while it was read: the site is live.
	script := "cd " + sizes.home + " || exit 2; tar --warning=no-file-changed --warning=no-file-removed --warning=no-file-ignored --one-file-system --exclude='./backup-*_" + s.account + ".tar.gz' -cf - . ; [ $? -le 1 ]"
	return s.watched(clock, copyQuiet, counter, script, func(r io.Reader) error {
		problems := &cappedBuffer{limit: 1 << 16}
		// The folders the panel made keep their own modes and labels.
		err := userCopy(clock, copyQuiet, username, home, r, io.Discard, problems, "tar", "-xpf", "-", "--no-overwrite-dir", "-C", home)
		if err != nil {
			return errors.New("writing the files as " + username + ": " + strings.TrimSpace(lastLines(problems.String(), 2)+" "+err.Error()))
		}
		return nil
	})
}

// directDump is the command that writes a database on the cPanel server. Without --hex-blob, which
// doubles binary data: a file of 9 MB in a row would pass the 16 MB that MariaDB takes in one statement
// by default. mysqldump itself stops at 24 MB for a row unless it is told more.
func directDump(db string) string {
	return "mysqldump --single-transaction --quick --routines --triggers --events --no-tablespaces --default-character-set=utf8mb4 --max-allowed-packet=1G " + db
}

// importDatabase pipes one database from the cPanel server into the local one of that name.
func (s *directSource) importDatabase(payload map[string]any, db string) error {
	if !databaseIdent(db) {
		return errors.New("invalid database name")
	}
	jobStep(payload, "copying the database %s", db)
	jobPercent(payload, 65)
	clock := clockOf(payload)
	counter := newStepWriter(payload, clock, "copying the database "+db, 0, 0, 0)
	return s.watched(clock, workQuiet, counter, directDump(db),
		func(r io.Reader) error { return importSQL(clock, db, db, r) }, "-C")
}

// stepWriter counts a stream into the job's log: a line now and then, and the percentage between
// from and to when the total is known. What it counts is activity for the clock.
type stepWriter struct {
	payload  map[string]any
	clock    *copyClock
	label    string
	total    int64
	from, to int64
	shown    int64
	done     atomic.Int64
}

// newStepWriter makes the counter of a copy and shows it as the operation's status; total 0: unknown.
func newStepWriter(payload map[string]any, clock *copyClock, label string, total, from, to int64) *stepWriter {
	w := &stepWriter{payload: payload, clock: clock, label: label, total: total, from: from, to: to}
	clock.show(w)
	return w
}

func (w *stepWriter) Write(p []byte) (int, error) {
	done := w.done.Add(int64(len(p)))
	w.clock.add(int64(len(p)))
	// The log has room for 500 lines, whatever the size of the copy.
	if done-w.shown >= max(100<<20, w.total/100, done/20) {
		w.shown = done
		if j := jobOfExisting(w.payload); j != nil {
			j.step("%s", w.status()) // not jobStep: that ends the status
		}
		if w.total > 0 {
			jobPercent(w.payload, int(w.from+(w.to-w.from)*min(done, w.total)/w.total))
		}
	}
	return len(p), nil
}

func (w *stepWriter) status() string {
	done := w.done.Load()
	if w.total > 0 {
		return fmt.Sprintf("%s: %s of %s", w.label, humanBytes(min(done, w.total)), humanBytes(w.total)) // tar adds its own headers
	}
	return fmt.Sprintf("%s: %s", w.label, humanBytes(done))
}
