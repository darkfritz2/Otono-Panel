package main

// restic engine for the home folder of account backups (backup_settings.engine = restic).
// The snapshot folder keeps everything else (dumps, mail, certificates, zones, cron); its
// homedir.restic file names the restic snapshot that holds the home. restic skips unchanged
// files by their metadata and stores data deduplicated in a few large files, so a home with
// millions of files backs up faster than with rsync and does not add one inode per file and
// copy (docs/BACKUPS.md has the measurements).
//
// Security: restic runs as root and reads the live home, which root must never walk by
// path: a folder the tenant swaps for a link mid-backup would lead root into /etc. So the
// home is bind-mounted onto itself in a private mount namespace, read-only and nosymfollow:
// every link on that mount fails to resolve (tested: "Too many levels of symbolic links"),
// links are still stored as links, and the mount is invisible outside the backup process.
// Root also reads files the account cannot; restic records each file's owner, and every
// way out of a restic home (restore, download, archive) keeps only the account's own files.
//
// One repository per account, root-only (/var/backups/otono/restic/<user>, 0700), so
// accounts share no data and terminate removes it. No password (--insecure-no-password,
// restic 0.17 and later): like an rsync snapshot folder, a repository must restore on a
// rebuilt server with nothing but the files themselves; a key that could be lost with
// the server would make every backup useless. Root-only permissions protect it, as they
// protect the rsync folders.

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	resticRepoRoot  = "/var/backups/otono/restic"
	resticCacheRoot = "/var/cache/otono-restic"
	resticMarker    = "homedir.restic"
	resticStageRoot = "/var/backups/otono/restic-stage" // dumps, certificates, zones, cron on their way in
	resticMailRoot  = "/var/vmail"
	resticHost      = "otono" // fixed: a new hostname would make restic read every file again
)

var resticIDRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// resticLocks: one lock per account around backup, dump and forget, so retention's
// forget --prune (an exclusive repository lock) and a backup or restore of the same
// account wait for each other instead of failing on restic's lock.
var resticLocks sync.Map // username -> *sync.Mutex

// Waiting for it counts as activity: the operation that holds it has its own limit.
func resticLock(clock *copyClock, username string) func() {
	v, _ := resticLocks.LoadOrStore(username, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	for !mu.TryLock() {
		clock.touch()
		time.Sleep(time.Second)
	}
	return mu.Unlock
}

// resticActivity counts what a restic backup got done, not the status lines that it also writes
// while it hangs. The returned function is called with each line and its bytes_done.
func resticActivity(clock *copyClock) func(line string, done int64) {
	seen := int64(0)
	return func(line string, done int64) {
		clock.add(max(0, done-seen) - int64(len(line)+1))
		seen = max(seen, done)
	}
}

// resticRef is homedir.restic: which restic snapshot holds the backup and where its parts
// were read from: the home, the stage folder (database dumps, grants, certificates, zones,
// cron) and the mail folders of Mail's domains.
type resticRef struct {
	Engine   string   `json:"engine"`
	Snapshot string   `json:"snapshot"`
	Home     string   `json:"home"`
	UID      int      `json:"uid"`
	Stage    string   `json:"stage"`
	Mail     []string `json:"mail,omitempty"`
}

func resticStage(username string) string { return filepath.Join(resticStageRoot, username) }

func readResticRef(snapshot string) (*resticRef, bool) {
	raw, err := os.ReadFile(filepath.Join(snapshot, resticMarker))
	if err != nil {
		return nil, false
	}
	var ref resticRef
	// The folder is /var/backups/otono/snapshots/<user>/<stamp>: the stage must be that user's.
	username := filepath.Base(filepath.Dir(filepath.Clean(snapshot)))
	if json.Unmarshal(raw, &ref) != nil || ref.Engine != "restic" || !resticIDRE.MatchString(ref.Snapshot) || ref.UID < 1000 ||
		(!strings.HasPrefix(ref.Home, "/home/") && !strings.HasPrefix(ref.Home, "/home2/")) || filepath.Clean(ref.Home) != ref.Home ||
		!usernameRE.MatchString(username) || ref.Stage != resticStage(username) {
		return nil, false
	}
	for _, domain := range ref.Mail {
		if !domainRE.MatchString(domain) {
			return nil, false
		}
	}
	return &ref, true
}

func resticRepo(username string) string { return filepath.Join(resticRepoRoot, username) }

// resticNoPassword goes before every restic command: the repositories have no password.
const resticNoPassword = "--insecure-no-password"

// resticEnv: a fixed environment, so nothing of the agent's (a RESTIC_PASSWORD) leaks in.
func resticEnv(username string) []string {
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "RESTIC_REPOSITORY=" + resticRepo(username),
		"RESTIC_CACHE_DIR=" + filepath.Join(resticCacheRoot, username)}
}

func resticRun(username string, timeout time.Duration, args ...string) (string, error) {
	cmd := exec.Command("restic", append([]string{resticNoPassword}, args...)...)
	cmd.Env = resticEnv(username)
	return runCmdFor(cmd, timeout)
}

// runCmdFor runs a prepared command with a time limit and returns its combined output
// (the first MiB), unless the caller set Stdout itself.
func runCmdFor(cmd *exec.Cmd, timeout time.Duration) (string, error) {
	buf := &cappedBuffer{limit: 1 << 20}
	if cmd.Stdout == nil {
		cmd.Stdout, cmd.Stderr = buf, buf
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return buf.String(), err
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		<-done
		return buf.String(), fmt.Errorf("timed out after %s", timeout)
	}
}

// resticEnsure installs restic (EPEL) when it is missing: only when the administrator
// chooses the engine (backup.engine), never from a backup run.
func resticEnsure() (string, error) {
	if _, err := exec.LookPath("restic"); err != nil {
		// No weak dependencies: fuse is only for restic mount, which is never used, and is setuid.
		if _, err := dnfGuarded(10*time.Minute, installSections, "--setopt=install_weak_deps=False", "install", "restic"); err != nil {
			return "", fmt.Errorf("install restic (EPEL): %v", err)
		}
	}
	out, err := exec.Command("restic", "version").Output()
	if err != nil {
		return "", errors.New("restic does not run")
	}
	return strings.TrimSpace(string(out)), nil
}

// resticInit creates the account's repository on its first backup.
func resticInit(username string) error {
	for _, d := range []string{resticRepoRoot, resticCacheRoot, filepath.Join(resticCacheRoot, username)} {
		if err := os.MkdirAll(d, 0700); err != nil {
			return err
		}
		_ = os.Chmod(d, 0700)
	}
	if fileExists(filepath.Join(resticRepo(username), "config")) {
		return nil
	}
	if out, err := resticRun(username, 2*time.Minute, "init"); err != nil {
		return fmt.Errorf("restic init: %s", lastLines(out, 2))
	}
	return nil
}

// resticCleanStart removes what a killed agent left: stage folders and restore extractions
// (dumps, keys, mail). Nothing runs yet when the agent starts.
func resticCleanStart() {
	_ = os.RemoveAll(resticStageRoot)
	leftovers, _ := filepath.Glob("/var/backups/otono/restore-*")
	for _, dir := range leftovers {
		_ = os.RemoveAll(dir)
	}
}

// resticReady refuses a restic backup before anything is written.
func resticReady() error {
	if _, err := exec.LookPath("restic"); err != nil {
		return errors.New("restic is not installed: save the backup engine as restic again to install it")
	}
	// The owner filter on the way out relies on a tenant being unable to hard-link a file
	// it cannot read into its home.
	if raw, _ := os.ReadFile("/proc/sys/fs/protected_hardlinks"); strings.TrimSpace(string(raw)) != "1" {
		return errors.New("fs.protected_hardlinks is not 1: restic backups are refused")
	}
	return nil
}

// resticBackup backs up the home and the other paths (stage, mail folders) as one restic
// snapshot and returns its id, the bytes it read and a warning when some files could not
// be read (restic exit 3: the snapshot exists). The caller holds resticLock.
//
// ownBackups: the account's own backups (homeBackupArchives) are copied too, for a move to another server.
//
// onStatus, when set, gets restic's progress (percent done, bytes done, bytes in total)
// about every two seconds.
func resticBackup(clock *copyClock, username, home string, paths []string, ownBackups bool, onStatus func(percent float64, done, total int64)) (id string, processed int64, warning string, err error) {
	if err := resticInit(username); err != nil {
		return "", 0, "", err
	}
	_, _ = resticRun(username, 2*time.Minute, "unlock") // locks of a killed run; live ones stay
	// The paths are arguments, never part of the script text; only the home ($1), the
	// tenant's, is read through the read-only nosymfollow mount. The stage and /var/vmail
	// are root's and vmail's: no tenant writes there. --one-file-system: a mount inside
	// the home (another disk, a jail bind mount) is not walked. The paths stay the same
	// from one backup to the next (the stage is a fixed folder), so restic finds its
	// previous snapshot and reads only changed files.
	storeOut := ""
	if !ownBackups {
		storeOut = `--exclude "$1/` + homeBackupArchives + `"`
	}
	if containerStoreOut() {
		storeOut += ` --exclude "$1/` + containerStore + `"`
	}
	script := `mount --bind "$1" "$1" && mount -o remount,bind,ro,nosymfollow "$1" && exec restic ` + resticNoPassword + ` backup --json --host ` + resticHost + ` --tag otono --one-file-system ` + storeOut + ` "$@"`
	cmd := exec.Command("unshare", append([]string{"-m", "--propagation", "private", "sh", "-c", script, "sh", home}, paths...)...)
	// A status line every two seconds (restic's default without a terminal is one a minute).
	cmd.Env = append(resticEnv(username), "RESTIC_PROGRESS_FPS=0.5")
	// stdout is read line by line as it comes (status lines, then the summary), so a long
	// run's status lines never fill a buffer; the errors of unreadable files go to stderr.
	activity := resticActivity(clock)
	stdout := &lineWriter{onLine: func(line string) {
		var msg struct {
			Type       string  `json:"message_type"`
			ID         string  `json:"snapshot_id"`
			Processed  int64   `json:"total_bytes_processed"`
			Percent    float64 `json:"percent_done"`
			BytesDone  int64   `json:"bytes_done"`
			TotalBytes int64   `json:"total_bytes"`
		}
		err := json.Unmarshal([]byte(line), &msg)
		activity(line, msg.BytesDone)
		if err != nil {
			return
		}
		switch {
		case msg.Type == "summary" && resticIDRE.MatchString(msg.ID):
			id, processed = msg.ID, msg.Processed
		case msg.Type == "status" && onStatus != nil:
			onStatus(msg.Percent, msg.BytesDone, msg.TotalBytes)
		}
	}}
	stderr := &cappedBuffer{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	runErr := runCopy(clock, workQuiet, cmd)
	stdout.flush()
	if runErr != nil {
		var exit *exec.ExitError
		if id != "" && errors.As(runErr, &exit) && exit.ExitCode() == 3 {
			// The stage holds the dumps: a file of it missing is a failed backup, not a note.
			if strings.Contains(stderr.String(), resticStage(username)) {
				return "", 0, "", fmt.Errorf("restic backup: database dumps or settings could not be read: %s", lastLines(strings.TrimSpace(stderr.String()), 3))
			}
			// Mostly mail moved from new/ to cur/ while restic read it; the next backup has it.
			return id, processed, "some files changed or could not be read while the backup ran and are not in it: " + lastLines(strings.TrimSpace(stderr.String()), 2), nil
		}
		return "", 0, "", fmt.Errorf("restic backup: %s", lastLines(strings.TrimSpace(stderr.String()+"\n"+runErr.Error()), 3))
	}
	if id == "" {
		return "", 0, "", errors.New("restic backup: no snapshot id in its output")
	}
	return id, processed, "", nil
}

// resticRel returns a name in restic's dump of base relative to base; base itself,
// anything outside it and names with . or .. parts are refused.
func resticRel(name, base string) (string, bool) {
	prefix := strings.TrimPrefix(base, "/") + "/"
	name = strings.TrimPrefix(name, "/")
	if !strings.HasPrefix(name, prefix) {
		return "", false
	}
	rel := strings.TrimPrefix(name, prefix)
	if strings.TrimSuffix(rel, "/") == "" {
		return "", false
	}
	for _, part := range strings.Split(strings.TrimSuffix(rel, "/"), "/") {
		if part == ".." || part == "." || part == "" {
			return "", false
		}
	}
	return rel, true
}

// resticHomeName maps a name in restic's dump of the home to prefix+"homedir/<rel>".
func resticHomeName(name, home, prefix string) (string, bool) {
	rel, ok := resticRel(name, home)
	if !ok {
		return "", false
	}
	return prefix + "homedir/" + rel, true
}

// resticKeep: root read the home, so an entry leaves a restic backup only when the account
// could read it itself: its own, or readable by everyone (the home is the account's, so it
// could reach it). Anything else (a root-only file in the home) stays in the repository.
func resticKeep(hdr *tar.Header, uid int) bool {
	return hdr.Uid == uid || hdr.Mode&0o004 != 0
}

// writeResticHome copies the home of a restic snapshot into tw as prefix+"homedir/...".
// Entries the account could not read are left out and counted.
func writeResticHome(clock *copyClock, tw *tar.Writer, username string, ref *resticRef, prefix string) (int, error) {
	return writeResticTree(clock, tw, username, ref.Snapshot, ref.Home,
		func(rel string) (string, bool) { return prefix + "homedir/" + rel, true },
		func(hdr *tar.Header) bool { return resticKeep(hdr, ref.UID) }, true)
}

// writeResticTree copies src of restic snapshot id into tw. rename gives an entry's name
// in tw from its path below src (false: not copied); keep, when set, leaves entries out
// and counts them. Only folders, files and hard links pass, and symbolic links when
// symlinks is set (the root-made parts have none: one there is not followed or kept).
func writeResticTree(clock *copyClock, tw *tar.Writer, username, id, src string, rename func(rel string) (string, bool), keep func(*tar.Header) bool, symlinks bool) (skipped int, err error) {
	defer resticLock(clock, username)()
	cmd := exec.Command("restic", resticNoPassword, "dump", "--archive", "tar", id, src)
	cmd.Env = resticEnv(username)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	stderr := &cappedBuffer{limit: 4096}
	cmd.Stderr = stderr
	wait, err := startCopy(clock, workQuiet, cmd)
	if err != nil {
		return 0, err
	}
	left := map[string]bool{}
	copyErr := func() error {
		tr := tar.NewReader(stdout)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			rel, ok := resticRel(hdr.Name, src)
			if !ok {
				continue
			}
			name, ok := rename(rel)
			if !ok {
				continue
			}
			switch hdr.Typeflag {
			case tar.TypeDir, tar.TypeReg, tar.TypeLink:
			case tar.TypeSymlink:
				if !symlinks {
					continue
				}
			default:
				continue // devices, fifos
			}
			if keep != nil && !keep(hdr) {
				left[name] = true
				skipped++
				continue
			}
			hdr.Name = name
			if hdr.Typeflag == tar.TypeLink {
				// A hard link to an entry left out would fail the extraction.
				target, ok := resticRel(hdr.Linkname, src)
				if !ok {
					continue
				}
				if hdr.Linkname, ok = rename(target); !ok || left[hdr.Linkname] {
					continue
				}
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if _, err := io.Copy(tw, tr); err != nil {
				return err
			}
		}
	}()
	_, _ = io.Copy(io.Discard, stdout)
	waitErr := wait()
	if copyErr != nil {
		return skipped, copyErr
	}
	if waitErr != nil {
		return skipped, fmt.Errorf("restic dump: %s", lastLines(stderr.String()+"\n"+waitErr.Error(), 2))
	}
	return skipped, nil
}

// writeDirTar adds a root-made part of the snapshot (dumps, mail copies, certificates, a
// single file) to tw under prefix. Links are stored as links and never followed.
func writeDirTar(tw *tar.Writer, root, prefix string) error {
	if _, err := os.Lstat(root); err != nil {
		return nil
	}
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		link := ""
		if info.Mode()&os.ModeSymlink != 0 {
			link, _ = os.Readlink(path)
		}
		hdr, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return nil // sockets and the like
		}
		hdr.Name = prefix
		if rel != "." {
			hdr.Name = strings.TrimSuffix(prefix, "/") + "/" + filepath.ToSlash(rel)
		}
		if info.IsDir() {
			hdr.Name = strings.TrimSuffix(hdr.Name, "/") + "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
			if err != nil {
				return err
			}
			_, err = io.CopyN(tw, f, info.Size())
			f.Close()
			return err
		}
		return nil
	})
}

// writeResticSnapshotTar writes the components and top-level files of a restic-engine
// backup as one tar under prefix, in the layout of an rsync snapshot folder: the home,
// mail and the stage's parts from the repository, the rest (mysql-data, manifest) from the
// folder. It returns how many home entries were left out.
func writeResticSnapshotTar(clock *copyClock, w io.Writer, snapshot, username string, ref *resticRef, prefix string, components, files []string) (int, error) {
	tw := tar.NewWriter(w)
	skipped := 0
	staged := map[string]bool{}
	for _, c := range components {
		var err error
		switch c {
		case "homedir":
			skipped, err = writeResticHome(clock, tw, username, ref, prefix)
		case "mysql", "ssl", "dns", "cron", "logs":
			staged[c] = true
		case "mail":
			for _, domain := range ref.Mail {
				_, err = writeResticTree(clock, tw, username, ref.Snapshot, filepath.Join(resticMailRoot, domain),
					func(rel string) (string, bool) { return prefix + "mail/" + domain + "/" + rel, true }, nil, false)
				if err != nil {
					break
				}
			}
		default:
			err = writeDirTar(tw, filepath.Join(snapshot, c), prefix+c+"/")
		}
		if err != nil {
			return skipped, err
		}
	}
	if len(staged) > 0 || slices.Contains(files, "mysql.sql") {
		staged["mysql.sql"] = slices.Contains(files, "mysql.sql")
		_, err := writeResticTree(clock, tw, username, ref.Snapshot, ref.Stage, func(rel string) (string, bool) {
			top, _, _ := strings.Cut(strings.TrimSuffix(rel, "/"), "/")
			return prefix + rel, staged[top]
		}, nil, false)
		if err != nil {
			return skipped, err
		}
	}
	for _, name := range files {
		if name == "mysql.sql" {
			continue // from the stage
		}
		path := filepath.Join(snapshot, name)
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
			if err := writeDirTar(tw, path, prefix+name); err != nil {
				return skipped, err
			}
		}
	}
	return skipped, tw.Close()
}

// resticTarReader streams writeResticSnapshotTar to a reader (restore); wait reports how
// the writing ended and how many home entries were left out. The reader must be read to
// its end (or closed) before wait.
func resticTarReader(clock *copyClock, snapshot, username string, ref *resticRef, components, files []string) (*io.PipeReader, func() (int, error)) {
	pr, pw := io.Pipe()
	type end struct {
		skipped int
		err     error
	}
	done := make(chan end, 1)
	go func() {
		skipped, err := writeResticSnapshotTar(clock, pw, snapshot, username, ref, "", components, files)
		pw.CloseWithError(err)
		done <- end{skipped, err}
	}()
	return pr, func() (int, error) { e := <-done; return e.skipped, e.err }
}

// resticSkippedNote words the files a restic restore or download left out.
func resticSkippedNote(skipped int) string {
	return fmt.Sprintf("%d file(s) in the backup are not the account's and only root could read them: they were left out", skipped)
}

// writeResticTarFile writes a restic-engine snapshot to a tar or tar.gz file (0640 root).
func writeResticTarFile(clock *copyClock, path, snapshot, username string, ref *resticRef, prefix string, components, files []string, compressed bool) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0640)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(f, 1<<20)
	var w io.Writer = bw
	var gz *gzip.Writer
	if compressed {
		gz = gzip.NewWriter(bw)
		w = gz
	}
	skipped, err := writeResticSnapshotTar(clock, w, snapshot, username, ref, prefix, components, files)
	if skipped > 0 {
		log.Printf("restic %s: %s (%s)", username, resticSkippedNote(skipped), path)
	}
	if gz != nil {
		if cerr := gz.Close(); err == nil {
			err = cerr
		}
	}
	if ferr := bw.Flush(); err == nil {
		err = ferr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

var resticSnapshotFiles = []string{"mysql.sql", "homedir_paths", "mysql_host_notes.json", "nobodyfiles", "metadata.json", "manifest.json", "panel.json"}

// createPortableArchiveRestic is createPortableArchive for a restic-engine snapshot: the
// same cpmove layout, the home streamed from the repository.
func createPortableArchiveRestic(clock *copyClock, snapshot, username string, ref *resticRef, compressed bool) (string, string, float64, error) {
	archiveRoot := filepath.Join("/var/backups/otono/archives", username)
	if err := os.MkdirAll(archiveRoot, 0750); err != nil {
		return "", "", 0, err
	}
	if out, err := exec.Command("chown", "root:otono", archiveRoot).CombinedOutput(); err != nil {
		return "", "", 0, fmt.Errorf("archive ownership: %s", strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(archiveRoot, 0750)
	archivePath := filepath.Join(archiveRoot, "cpmove-"+username+"-"+filepath.Base(snapshot)+".tar")
	format := "tar"
	if compressed {
		archivePath += ".gz"
		format = "tar.gz"
	}
	// Never mysql-data: the account owner can download this archive (createPortableArchive).
	components := []string{"homedir", "mysql", "mail", "ssl", "dns", "cron", "logs"}
	if err := writeResticTarFile(clock, archivePath, snapshot, username, ref, "cpmove-"+username+"/", components, resticSnapshotFiles, compressed); err != nil {
		return "", "", 0, fmt.Errorf("archive: %v", err)
	}
	if out, err := exec.Command("chown", "root:otono", archivePath).CombinedOutput(); err != nil {
		return "", "", 0, fmt.Errorf("archive ownership: %s", strings.TrimSpace(string(out)))
	}
	info, err := os.Stat(archivePath)
	if err != nil {
		return "", "", 0, err
	}
	return archivePath, format, float64(info.Size()) / 1024 / 1024, nil
}

// encryptFile writes an account's archive encrypted with the server's backup key to
// /var/backups/otono/encrypted/<user>/<archive>.enc, as encryptBackupSnapshot does.
func encryptFile(clock *copyClock, path, username string) (string, float64, error) {
	key, err := backupKey()
	if err != nil {
		return "", 0, err
	}
	root := filepath.Join("/var/backups/otono/encrypted", username)
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", 0, err
	}
	target := filepath.Join(root, filepath.Base(path)+sealedSuffix)
	if err := sealFile(clock, path, target, key); err != nil {
		return "", 0, err
	}
	info, err := os.Stat(target)
	if err != nil {
		return "", 0, err
	}
	return target, float64(info.Size()) / 1024 / 1024, nil
}

// resticForget makes the account's repository match its snapshot folders: restic
// snapshots no folder refers to any more are forgotten and their data pruned; a repository
// left with none is removed with its cache. Snapshots younger than 7 hours stay: a backup
// that just ended has not written its folder yet (one that runs holds resticLock). Called after folders are
// removed (retention, terminate).
// With terminate, the account is gone: the age guard does not apply and the repository
// is removed once no folder refers to it.
func resticForget(clock *copyClock, username string, terminate bool) {
	if !usernameRE.MatchString(username) {
		return
	}
	defer resticLock(clock, username)()
	if terminate {
		_ = os.RemoveAll(resticStage(username)) // a crashed backup's dumps and keys
	}
	if !fileExists(filepath.Join(resticRepo(username), "config")) {
		return
	}
	keep := map[string]bool{}
	folders, _ := filepath.Glob(filepath.Join("/var/backups/otono/snapshots", username, "*"))
	for _, f := range folders {
		ref, ok := readResticRef(f)
		if !ok && fileExists(filepath.Join(f, resticMarker)) {
			// A marker that does not parse still protects something: forget nothing.
			log.Printf("restic %s: unreadable %s, nothing forgotten", username, filepath.Join(f, resticMarker))
			return
		}
		if ok {
			keep[ref.Snapshot] = true
		}
	}
	_, _ = resticRun(username, 2*time.Minute, "unlock")
	out, err := resticRun(username, 10*time.Minute, "snapshots", "--json", "--quiet")
	if err != nil {
		log.Printf("restic %s: snapshots: %s", username, lastLines(out, 2))
		return
	}
	var snaps []struct {
		ID   string    `json:"id"`
		Time time.Time `json:"time"`
	}
	if err := json.Unmarshal([]byte(out), &snaps); err != nil {
		log.Printf("restic %s: snapshots: %v", username, err)
		return
	}
	var forget []string
	left := 0
	for _, s := range snaps {
		if !keep[s.ID] && (terminate || time.Since(s.Time) > 7*time.Hour) && resticIDRE.MatchString(s.ID) {
			forget = append(forget, s.ID)
		} else {
			left++
		}
	}
	if left == 0 && (len(forget) > 0 || terminate) {
		_ = os.RemoveAll(resticRepo(username))
		_ = os.RemoveAll(filepath.Join(resticCacheRoot, username))
		_ = os.RemoveAll(resticStage(username))
		return
	}
	if len(forget) == 0 {
		return
	}
	args := append([]string{"forget", "--quiet", "--prune"}, forget...)
	cmd := exec.Command("restic", append([]string{resticNoPassword}, args...)...)
	cmd.Env = resticEnv(username)
	if out, err := copyCmdOutput(clock, workQuiet, cmd); err != nil {
		log.Printf("restic %s: forget: %s", username, lastLines(string(out), 2))
	}
}

// backupEngine is the backup.engine op: {"engine":"restic"} installs restic when it is
// missing and reports its version; rsync needs nothing.
func backupEngine(payload map[string]any) (map[string]any, error) {
	switch str(payload, "engine") {
	case "rsync":
		return map[string]any{"engine": "rsync"}, nil
	case "restic":
		version, err := resticEnsure()
		if err != nil {
			return nil, err
		}
		return map[string]any{"engine": "restic", "version": version}, nil
	}
	return nil, errors.New("engine must be rsync or restic")
}
