package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// A backup normally copies the home to this server's disk first and is sent to the destinations from
// there. An account that does not fit is written straight to an NFS or local folder destination: the
// snapshot folder here then holds the manifest and offsiteMarker only.

// offsiteMarker names the destination that holds the backup, in the snapshot folder of one that is not here.
const offsiteMarker = "stored-offsite"

// backupSize is what a backup of an account takes: added on this disk (files that did not change are
// links into the previous snapshot), whole as one archive.
type backupSize struct{ added, whole, dumps int64 }

var rsyncStatRE = regexp.MustCompile(`(?m)^Total (transferred )?file size: ([\d,.]+) bytes`)

// parseRsyncSizes reads "Total file size" and "Total transferred file size" of rsync --stats.
func parseRsyncSizes(out string) (whole, added int64, err error) {
	found := 0
	for _, m := range rsyncStatRE.FindAllStringSubmatch(out, -1) {
		n, err := strconv.ParseInt(strings.NewReplacer(",", "", ".", "").Replace(m[2]), 10, 64)
		if err != nil {
			return 0, 0, err
		}
		if found++; m[1] == "" {
			whole = n
		} else {
			added = n
		}
	}
	if found != 2 {
		return 0, 0, errors.New("rsync gave no sizes")
	}
	return whole, added, nil
}

// measureBackup finds out what the backup will take, before anything is copied.
func measureBackup(payload map[string]any, username, home, snapshot, previous string, restic bool) (backupSize, error) {
	var size backupSize
	fresh := previous == ""
	if restic {
		// restic stores only what is new, but how much that is shows only while it runs.
		fresh = !fileExists(filepath.Join(resticRepo(username), "config"))
		out, err := outFor(30*time.Minute, "du", "-s", "-B1", "--apparent-size", "-x", "-P", "--", home)
		if fields := strings.Fields(string(out)); len(fields) > 0 {
			size.whole, _ = strconv.ParseInt(fields[0], 10, 64)
		}
		if size.whole == 0 {
			return size, fmt.Errorf("cannot measure the home: %v", err)
		}
		if fresh {
			size.added = size.whole
		}
	} else {
		args := append([]string{"--dry-run", "--stats", "--no-human-readable"}, homeCopyArgs(payload, username, home, snapshot, previous)...)
		out, err := copyOutput(clockOf(payload), copyQuiet, "rsync", args...)
		if err != nil && !rsyncPartial(err) {
			return size, fmt.Errorf("measure the home: %s", lastLines(strings.TrimSpace(string(out)), 3))
		}
		if size.whole, size.added, err = parseRsyncSizes(string(out)); err != nil {
			return size, err
		}
	}
	databases, _ := payload["databases"].([]any)
	for _, raw := range databases {
		name, _ := raw.(string)
		if !databaseIdent(name) {
			continue
		}
		s, err := serverOf(name)
		if err != nil {
			return size, err
		}
		rows, err := s.query("mysql", "SELECT CAST(COALESCE(SUM(data_length),0) AS UNSIGNED) FROM information_schema.tables WHERE table_schema='"+name+"';")
		if err == nil && len(rows) == 1 && len(rows[0]) == 1 {
			n, _ := strconv.ParseInt(rows[0][0], 10, 64)
			size.dumps += n
		}
	}
	size.added, size.whole = size.added+size.dumps, size.whole+size.dumps
	for _, domain := range vmailDomains(payload) {
		n := folderSize(filepath.Join("/var/vmail", domain))
		if size.whole += n; fresh {
			size.added += n
		}
	}
	return size, nil
}

// vmailDomains are the account's mail domains with mail in /var/vmail.
func vmailDomains(payload map[string]any) []string {
	list, _ := payload["mailDomains"].([]any)
	found := []string{}
	for _, raw := range list {
		domain, _ := raw.(string)
		if info, err := os.Lstat(filepath.Join("/var/vmail", domain)); domainRE.MatchString(domain) && err == nil && info.IsDir() {
			found = append(found, domain)
		}
	}
	return found
}

// backupRoom is the space that running backups were promised, by file system: two that start together
// must not both count the same free space.
var backupRoom = struct {
	sync.Mutex
	promised map[uint64]int64
}{promised: map[uint64]int64{}}

func takeBackupRoom(dir string, need int64) (release func(), err error) {
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		return nil, err
	}
	dev := uint64(st.Dev)
	backupRoom.Lock()
	defer backupRoom.Unlock()
	if err := diskFits([]diskNeed{{dir, backupRoom.promised[dev] + need}}); err != nil {
		return nil, err
	}
	backupRoom.promised[dev] += need
	return func() {
		backupRoom.Lock()
		backupRoom.promised[dev] -= need
		backupRoom.Unlock()
	}, nil
}

// archiveSizeDir holds, by account, what its last compressed backup was: the size of the content and
// that of the archive. The archives themselves are pruned, and restic keeps none here.
const archiveSizeDir = "/var/lib/otono-agent/archive-sizes"

func rememberArchiveSize(username string, whole, archive int64) {
	if os.MkdirAll(archiveSizeDir, 0700) == nil {
		_ = writeFileAtomic(filepath.Join(archiveSizeDir, username), fmt.Appendf(nil, "%d %d\n", whole, archive), 0600)
	}
}

// expectedArchive is the size to reserve for a compressed archive of whole bytes: that of the last one
// and a fifth, with everything new since then in full, as it may be video. Unknown: all of it.
func expectedArchive(whole, added, lastWhole, lastArchive int64) int64 {
	if lastArchive <= 0 {
		return whole
	}
	if added >= whole { // a full copy, with no earlier snapshot to compare with: only the growth is known
		added = 0
	}
	return min(whole, lastArchive+lastArchive/5+max(added, whole-lastWhole))
}

// offsite is a destination that a backup can be written to as a file.
type offsite struct {
	ID     int64
	Type   string
	Name   string
	Config map[string]any
}

// offsiteTargets are the destinations the worker offers for a backup that does not fit here.
func offsiteTargets(payload map[string]any) []offsite {
	list, _ := payload["offsite"].([]any)
	targets := []offsite{}
	for _, raw := range list {
		d, _ := raw.(map[string]any)
		config, _ := d["config"].(map[string]any)
		if t := (offsite{ID: int64(intValue(d, "id", 0)), Type: str(d, "type"), Name: str(d, "name"), Config: config}); t.Type == "nfs" || t.Type == "local" {
			targets = append(targets, t)
		}
	}
	return targets
}

// placeBackup decides where the backup goes. A nil target: here, as always. release gives the promised
// space back.
func placeBackup(payload map[string]any, size backupSize, username, snapshot string, restic bool) (target *offsite, release func(), err error) {
	archive := size.whole
	if portable, _ := payload["portable"].(bool); restic && !portable {
		archive = 0
	}
	if archive > 0 && payload["compressed"] != false {
		var lastWhole, lastArchive int64
		if raw, err := os.ReadFile(filepath.Join(archiveSizeDir, username)); err == nil {
			_, _ = fmt.Sscan(string(raw), &lastWhole, &lastArchive)
		} else if !restic {
			// Made before the sizes were kept: added alone says what is new.
			lastWhole, lastArchive = size.whole, newestFile(filepath.Join("/var/backups/otono/archives", username, "cpmove-"+username+"-*.tar.gz"))
		}
		archive = expectedArchive(size.whole, size.added, lastWhole, lastArchive)
	}
	copies := int64(1)
	if encrypt, _ := payload["encrypt"].(bool); encrypt {
		copies = 2 // the archive and its encrypted copy
	}
	whole := size.added
	if mode := str(payload, "databaseMode"); mode == "all" || mode == "both" {
		whole += copies * folderSize("/var/lib/mysql") // the encrypted copy holds it too
	}
	release, tight := takeBackupRoom(snapshot, whole+copies*archive)
	if tight == nil {
		return nil, release, nil
	}
	reasons := ""
	for _, t := range offsiteTargets(payload) {
		folder, done, err := localDestination(t.Type, t.Config, true)
		var releaseThere func()
		if err == nil {
			releaseThere, err = takeBackupRoom(folder, size.whole)
			done()
		}
		if err != nil {
			reasons += fmt.Sprintf("; %s: %v", t.Name, err)
			continue
		}
		releaseHere, err := takeBackupRoom(snapshot, size.dumps)
		if err != nil {
			releaseThere()
			return nil, nil, fmt.Errorf("no room for the database dumps: %w", err)
		}
		return &t, func() { releaseHere(); releaseThere() }, nil
	}
	return nil, nil, fmt.Errorf("the backup was not started: %w. Free some space, or add an NFS or local folder destination: a backup that does not fit here is written straight to it%s", tight, reasons)
}

func newestFile(pattern string) int64 {
	files, _ := filepath.Glob(pattern) // names end in the time: the last is the newest
	if len(files) == 0 {
		return 0
	}
	info, err := os.Stat(files[len(files)-1])
	if err != nil {
		return 0
	}
	return info.Size()
}

// write streams the account to the destination: the parts in the snapshot folder, the mail in
// /var/vmail and the home, in the layout of createPortableArchive. The name appears only when the file
// is whole and was read back.
func (t offsite) write(payload map[string]any, snapshot, username, home string, whole int64) (map[string]any, error) {
	clock := clockOf(payload)
	jobStep(payload, "not enough room on this server: writing straight to destination %s", t.Name)
	folder, done, err := localDestination(t.Type, t.Config, true)
	if err != nil {
		return nil, err
	}
	defer done()
	encrypt, _ := payload["encrypt"].(bool)
	key := ""
	if encrypt {
		if key, err = backupKey(); err != nil {
			return nil, err
		}
	}
	prefix := "cpmove-" + username
	name, format := prefix+"-"+filepath.Base(snapshot)+".tar", "tar"
	compressed := payload["compressed"] != false
	if compressed {
		name, format = name+".gz", "tar.gz"
	}
	if encrypt {
		name += sealedSuffix
	}
	// Left by a run that was cut off. A day: another server may be writing one of that name now.
	old, _ := filepath.Glob(filepath.Join(folder, "."+prefix+"-*.part*"))
	for _, path := range old {
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && time.Since(info.ModTime()) > 24*time.Hour {
			_ = os.Remove(path)
		}
	}
	final := filepath.Join(folder, name)
	part := filepath.Join(folder, "."+name+".part")
	finished := false
	defer func() {
		if !finished {
			_, _ = os.Remove(part), os.Remove(backupMACPath(part))
		}
	}()
	file, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	sum := sha256.New()
	stored := &countingWriter{w: io.MultiWriter(file, sum)}
	disk := bufio.NewWriterSize(stored, 1<<20)

	var out io.Writer = disk
	closeSeal := func() error { return nil }
	if encrypt {
		pr, pw := io.Pipe()
		stderr := &cappedBuffer{limit: 4096}
		cmd := exec.Command("openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-salt", "-pass", "file:"+key)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = pr, disk, stderr
		wait, err := startCopy(clock, copyQuiet, cmd)
		if err != nil {
			return nil, err
		}
		ended := make(chan error, 1)
		go func() {
			err := wait()
			if err != nil {
				err = fmt.Errorf("encrypt: %v: %s", err, lastLines(stderr.String(), 2))
			}
			pr.CloseWithError(errors.Join(errors.New("openssl ended"), err))
			ended <- err
		}()
		out = pw
		var once sync.Once
		var sealErr error
		closeSeal = func() error { once.Do(func() { pw.Close(); sealErr = <-ended }); return sealErr }
		defer func() { _ = closeSeal() }() // before the file is closed
	}
	plain := out
	var gz *gzip.Writer
	if compressed {
		gz = gzip.NewWriter(out)
		plain = gz
	}
	shown := 0
	progress := &countingWriter{w: plain, seen: func(n int64) {
		if percent := int(n * 90 / max(whole, 1)); percent > shown && percent <= 90 {
			shown = percent
			jobPercent(payload, percent)
		}
	}}
	tw := tar.NewWriter(progress)
	warning, err := writeAccountTar(clock, tw, snapshot, username, home, prefix, vmailDomains(payload), payload["ownBackups"] == true)
	if err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			return nil, err
		}
	}
	if err := closeSeal(); err != nil {
		return nil, err
	}
	if err := errors.Join(disk.Flush(), file.Sync()); err != nil {
		return nil, err
	}
	jobStep(payload, "checking the copy (%s)", humanBytes(stored.n))
	// Read back from the destination, not from this server's memory.
	_ = unix.Fadvise(int(file.Fd()), 0, 0, unix.FADV_DONTNEED)
	if err := file.Close(); err != nil {
		return nil, err
	}
	want := hex.EncodeToString(sum.Sum(nil))
	if got, err := fileSum(clock, part); err != nil || got != want {
		return nil, fmt.Errorf("the copy at the destination differs from what was written (%v)", err)
	}
	if encrypt {
		if err := writeBackupMAC(part, key); err != nil {
			return nil, err
		}
		if err := renameSynced(backupMACPath(part), backupMACPath(final)); err != nil {
			return nil, err
		}
	}
	if err := renameSynced(part, final); err != nil {
		_ = os.Remove(backupMACPath(final))
		return nil, err
	}
	finished = true
	if compressed {
		rememberArchiveSize(username, whole, stored.n)
	}
	jobPercent(payload, 100)
	result := map[string]any{"path": snapshot, "archiveFormat": "offsite", "sizeMb": float64(stored.n) / 1024 / 1024, "checksum": "sha256:" + want, "kind": "full", "format": format,
		"offsite": map[string]any{"id": t.ID, "remotePath": "dest:" + folder + "/" + name}}
	if warning != "" {
		result["warning"] = "some files were not readable by the account and are not in the backup: " + warning
	}
	return result, nil
}

// countingWriter counts what went through; seen, when set, gets the sum.
type countingWriter struct {
	w    io.Writer
	n    int64
	seen func(int64)
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if c.n += int64(n); c.seen != nil {
		c.seen(c.n)
	}
	return n, err
}

func fileSum(clock *copyClock, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, clockReader{f, clock}); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// offsiteParts are the parts that the snapshot folder holds only until they are at the destination.
var offsiteParts = []string{"mysql", "mysql.sql", "ssl", "dns", "cron", "logs"}

// writeAccountTar writes the archive's content. The manifest comes first: whose backup it is must not
// take reading all of it. unreadable names files the account cannot read itself.
func writeAccountTar(clock *copyClock, tw *tar.Writer, snapshot, username, home, prefix string, mail []string, ownBackups bool) (unreadable string, err error) {
	for _, name := range append([]string{"manifest.json", "panel.json", "metadata.json", "homedir_paths", "mysql_host_notes.json", "nobodyfiles"}, offsiteParts...) {
		if err := writeDirTar(tw, filepath.Join(snapshot, name), prefix+"/"+name); err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
	}
	for _, domain := range mail {
		_, err := pipeTar(tw, prefix+"/mail/"+domain, func(stdout, stderr io.Writer) error {
			// Root can read all mail: a file that it cannot read is a fault, not a warning.
			cmd := exec.Command("tar", append(tarReadArgs(), "-C", filepath.Join("/var/vmail", domain), ".")...)
			cmd.Stdout, cmd.Stderr = stdout, stderr
			return runCopy(clock, copyQuiet, cmd)
		})
		if err != nil {
			return "", fmt.Errorf("mail of %s: %w", domain, err)
		}
	}
	args := append(tarReadArgs(), "--ignore-failed-read")
	if !ownBackups {
		args = append(args, "--exclude=./"+homeBackupArchives)
	}
	if containerStoreOut() {
		args = append(args, "--exclude=./"+containerStore)
	}
	unreadable, err = pipeTar(tw, prefix+"/homedir", func(stdout, stderr io.Writer) error {
		// As the account: root never walks a live home.
		return userCopy(clock, copyQuiet, username, home, strings.NewReader(""), stdout, stderr, append(append([]string{"tar"}, args...), "-C", home, ".")...)
	})
	if err != nil {
		err = fmt.Errorf("read home: %w", err)
	}
	return unreadable, err
}

// tarReadArgs reads a folder in use: files that change or go meanwhile are no error.
func tarReadArgs() []string {
	return []string{"-cf", "-", "--warning=no-file-changed", "--warning=no-file-removed", "--warning=no-file-ignored", "--anchored", "--no-wildcards-match-slash"}
}

// pipeTar copies the tar that run writes into tw, its "./" as prefix. It returns what run complained about.
// The account can tamper with a tar that runs as itself: a name with ".." fails here, not at the restore.
func pipeTar(tw *tar.Writer, prefix string, run func(stdout, stderr io.Writer) error) (string, error) {
	pr, pw := io.Pipe()
	stderr := &cappedBuffer{limit: 4096}
	ended := make(chan error, 1)
	go func() {
		err := run(pw, stderr)
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			err = nil // "some files differ": they changed while they were read
		}
		if err != nil {
			err = fmt.Errorf("%v: %s", err, lastLines(stderr.String(), 2))
		}
		pw.CloseWithError(err)
		ended <- err
	}()
	entry := func(name string) string {
		return prefix + "/" + strings.TrimPrefix(name, "./")
	}
	copyErr := func() error {
		tr := tar.NewReader(pr)
		for entries := 0; ; entries++ {
			hdr, err := tr.Next()
			if err == io.EOF && entries == 0 {
				return errors.New("nothing was read") // tar always writes "./": it did not start
			}
			if err == io.EOF {
				_, err = io.Copy(io.Discard, pr) // the padding after the end mark
				return err
			}
			if err != nil {
				return err
			}
			hdr.Name = entry(hdr.Name)
			names := hdr.Name
			if hdr.Typeflag == tar.TypeLink {
				hdr.Linkname = entry(hdr.Linkname)
				names += "/" + hdr.Linkname
			}
			if slices.Contains(strings.Split(names, "/"), "..") {
				return fmt.Errorf("a file name leaves the folder: %q", hdr.Name)
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if _, err := io.Copy(tw, tr); err != nil {
				return err
			}
		}
	}()
	pr.CloseWithError(errors.New("stopped"))
	if err := <-ended; err != nil && copyErr == nil {
		return "", err
	}
	return lastLines(strings.TrimSpace(stderr.String()), 3), copyErr
}

// offsiteOnly refuses an operation that reads a backup which is not on this server.
func offsiteOnly(op string, payload map[string]any) error {
	switch op {
	case "backup.restore", "backup.account.restore", "backup.browse", "backup.panel", "backup.partial", "backup.archive":
	case "backup.destination":
		if action := str(payload, "action"); action != "" && action != "upload" {
			return nil
		}
	default:
		return nil
	}
	path := str(payload, "path")
	if !strings.HasPrefix(path, "/var/backups/otono/snapshots/") || filepath.Clean(path) != path {
		return nil // the operation checks its path itself
	}
	raw, err := os.ReadFile(filepath.Join(path, offsiteMarker))
	if err != nil {
		return nil
	}
	return fmt.Errorf("this backup is only at the destination %s, as it did not fit on this server: use Restore from destination", strings.TrimSpace(string(raw)))
}
