package main

// Account backups in the account's own home: ~/backups/backup-<time>.tar.gz, owned by the
// account user, so the file shows in the File Manager and counts toward the account's disk
// space. The archive holds homedir/ (the home without ~/backups) and mysql/<db>.sql.
//
// Root never writes in the home and never trusts a file the user can change:
//   - the home is read by tar run as the user; the agent re-writes its entries under
//     homedir/ into a new archive it builds itself, and a process of the user writes the
//     bytes into ~/backups;
//   - the database dumps are made by root into a root-only folder and added by the agent;
//   - the sha256 of the bytes the agent produced is stored by the panel. A restore copies
//     the file out as the user, checks that sum, and only then imports the dumps as root:
//     an edited archive (SQL the user wrote) is refused.
//
// The size limit is the package's disk space: the archive stops when the home plus the
// archive would pass it. See docs/BACKUPS.md "Account backups in the home".

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var homeBackupName = regexp.MustCompile(`^backup-[0-9]{8}T[0-9]{6}Z\.tar\.gz$`)

// homeBackupFileName is a file of ~/backups that can be restored: the names above and a
// downloaded copy uploaded again (api/account_portal.go homeBackupFileRE).
var homeBackupFileName = regexp.MustCompile(`^backup-[A-Za-z0-9._() -]{1,100}\.tar\.gz$`)

var homeBackupBusy sync.Map // username -> true while a backup or restore runs

// homeBackupAccount validates username and homeDir and takes the account's lock.
func homeBackupAccount(payload map[string]any) (string, string, func(), error) {
	username := str(payload, "username")
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil || !usernameRE.MatchString(username) {
		return "", "", nil, errors.New("invalid account")
	}
	if err := panelUserHome(username, home); err != nil {
		return "", "", nil, err
	}
	if _, busy := homeBackupBusy.LoadOrStore(username, true); busy {
		return "", "", nil, errors.New("a backup or restore of this account is running")
	}
	return username, home, func() { homeBackupBusy.Delete(username) }, nil
}

// homeBackupDatabases returns the payload's database names that are valid identifiers.
func homeBackupDatabases(payload map[string]any) []string {
	var names []string
	list, _ := payload["databases"].([]any)
	for _, raw := range list {
		if name, _ := raw.(string); databaseIdent(name) {
			names = append(names, name)
		}
	}
	return names
}

// cappedWriter fails once more than max bytes were written (max < 0: no limit).
type cappedWriter struct {
	w        io.Writer
	n, max   int64
	exceeded bool
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	if c.max >= 0 && c.n+int64(len(p)) > c.max {
		c.exceeded = true
		return 0, errors.New("disk space limit reached")
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// homeEntryName maps a member of the user's tar ("./a/b") to "homedir/a/b"; "" skips it.
func homeEntryName(name string) string {
	clean := path.Clean("/" + strings.TrimPrefix(name, "./"))
	if clean == "/" {
		return "homedir/"
	}
	if clean == "/backups" || strings.HasPrefix(clean, "/backups/") {
		return ""
	}
	return "homedir" + clean
}

// backupHome is the backup.home operation.
func backupHome(payload map[string]any) (map[string]any, error) {
	username, home, unlock, err := homeBackupAccount(payload)
	if err != nil {
		return nil, err
	}
	defer unlock()
	databases := homeBackupDatabases(payload)
	limitMB := int64(intValue(payload, "limitMb", 0))

	backupsDir := filepath.Join(home, "backups")
	if out, err := userRun(username, home, 30*time.Second, "", nil, "mkdir", "-p", "-m", "0700", backupsDir); err != nil {
		return nil, fmt.Errorf("backups folder: %s", lastLines(out, 2))
	}
	// ~/backups must be a real folder: a link to a folder outside the home would put the
	// archive outside the measured disk space. The home is root's /home entry, so Lstat of
	// its "backups" sees what the user made; it is checked again after the write.
	realFolder := func() bool { info, err := os.Lstat(backupsDir); return err == nil && info.IsDir() }
	if !realFolder() {
		return nil, errors.New("~/backups must be a folder, not a link; rename it first")
	}
	// Room left in the package's disk space, from the home's real use now (older backups count).
	max := int64(-1)
	if limitMB > 0 {
		out, err := outFor(10*time.Minute, "du", "-s", "-k", "-x", "-P", "--", home)
		if err != nil {
			return nil, errors.New("cannot measure the home")
		}
		usedKB, _ := strconv.ParseInt(strings.Fields(string(out) + " 0")[0], 10, 64)
		max = limitMB*1024*1024 - usedKB*1024
		if max <= 0 {
			return nil, fmt.Errorf("no disk space left for a backup: the account uses %d MB of %d MB", usedKB/1024, limitMB)
		}
	}
	// Uncompressed data read or dumped: 4 times the room left (text and zeros compress),
	// so a huge sparse file or database cannot keep root compressing for hours.
	rawMax := int64(-1)
	if max > 0 {
		rawMax = 4 * max
	}

	staging, err := os.MkdirTemp("/var/lib/otono-agent", "homebackup-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(staging)
	dumped := int64(0)
	clock := clockOf(payload)
	for _, name := range databases {
		file, err := os.OpenFile(filepath.Join(staging, name+".sql"), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			return nil, err
		}
		left := int64(-1)
		if rawMax > 0 {
			left = rawMax - dumped
		}
		dump := &cappedWriter{w: file, max: left}
		s, err := serverOf(name)
		if err != nil {
			file.Close()
			return nil, err
		}
		cmd := s.command(context.Background(), "mariadb-dump", "--single-transaction", "--routines", "--events", "--triggers", name)
		cmd.Stdout = dump
		err = runCopy(clock, workQuiet, cmd)
		file.Close()
		dumped += dump.n
		if dump.exceeded {
			return nil, fmt.Errorf("the database %s does not fit in the account's disk space", name)
		}
		if err != nil {
			return nil, fmt.Errorf("mysqldump %s failed: %v", name, err)
		}
	}

	stamp := time.Now().UTC().Format("20060102T150405Z")
	name := "backup-" + stamp + ".tar.gz"
	// A random part name: the user cannot put a FIFO or link there in advance.
	suffix, err := randomSecret()
	if err != nil {
		return nil, err
	}
	part := filepath.Join(home, "backups", "."+name+"."+suffix[:12]+".part")
	final := filepath.Join(home, "backups", name)

	// Writer: a process of the user stores the bytes. Reader: tar as the user reads the home.
	outR, outW := io.Pipe()
	writeDone := make(chan error, 1)
	go func() {
		stderr := &cappedBuffer{limit: 4096}
		err := userCopy(clock, copyQuiet, username, home, outR, io.Discard, stderr, "sh", "-c", `umask 077 && set -C && exec cat > "$1"`, "sh", part)
		if err != nil {
			err = fmt.Errorf("%v: %s", err, lastLines(stderr.String(), 2))
		}
		outR.CloseWithError(errors.New("writer ended"))
		writeDone <- err
	}()
	storeOut := "--exclude=./backups" // twice is harmless
	if containerStoreOut() {
		storeOut = "--exclude=./" + containerStore
	}
	inR, inW := io.Pipe()
	readDone := make(chan error, 1)
	go func() {
		stderr := &cappedBuffer{limit: 4096}
		err := userCopy(clock, copyQuiet, username, home, strings.NewReader(""), inW, stderr,
			"tar", "-cf", "-", "--exclude=./backups", storeOut, "--warning=no-file-changed", "--ignore-failed-read", "-C", home, ".")
		if err != nil {
			err = fmt.Errorf("read home: %v: %s", err, lastLines(stderr.String(), 2))
		}
		inW.CloseWithError(err)
		readDone <- err
	}()

	sum := sha256.New()
	capped := &cappedWriter{w: io.MultiWriter(sum, outW), max: max}
	gz := gzip.NewWriter(capped)
	tw := tar.NewWriter(gz)
	buildErr := func() error {
		var src io.Reader = inR
		if rawMax > 0 {
			src = io.LimitReader(inR, rawMax+1)
		}
		raw := &countingReader{r: src}
		tr := tar.NewReader(raw)
		for {
			if rawMax > 0 && raw.n > rawMax-dumped {
				capped.exceeded = true
				return errors.New("the home does not fit in the account's disk space")
			}
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return fmt.Errorf("read home: %w", err)
			}
			entry := homeEntryName(hdr.Name)
			if entry == "" {
				continue
			}
			hdr.Name = entry
			if hdr.Typeflag == tar.TypeLink {
				if hdr.Linkname = homeEntryName(hdr.Linkname); hdr.Linkname == "" {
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
		for _, db := range databases {
			file, err := os.Open(filepath.Join(staging, db+".sql"))
			if err != nil {
				return err
			}
			info, _ := file.Stat()
			err = tw.WriteHeader(&tar.Header{Name: "mysql/" + db + ".sql", Mode: 0600, Size: info.Size(), ModTime: info.ModTime(), Typeflag: tar.TypeReg})
			if err == nil {
				_, err = io.Copy(tw, file)
			}
			file.Close()
			if err != nil {
				return err
			}
		}
		manifest, _ := json.MarshalIndent(map[string]any{
			"format": "otono-home-backup", "version": 1, "account": username, "domain": domainOrEmpty(str(payload, "domain")),
			"createdAt": time.Now().UTC(), "databases": databases, "home": home,
		}, "", "  ")
		if err := tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0644, Size: int64(len(manifest)), ModTime: time.Now(), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		if _, err := tw.Write(manifest); err != nil {
			return err
		}
		if err := tw.Close(); err != nil {
			return err
		}
		return gz.Close()
	}()
	if buildErr == nil {
		// tar pads its archive past the end marker the reader stops at: let it finish.
		_, _ = io.Copy(io.Discard, io.LimitReader(inR, 1<<20))
	}
	inR.CloseWithError(errors.New("stopped")) // ends the reader if the build stopped early
	outW.CloseWithError(buildErr)
	writeErr := <-writeDone
	readErr := <-readDone
	fail := func(err error) (map[string]any, error) {
		_, _ = userRun(username, home, time.Minute, "", nil, "rm", "-f", "--", part)
		return nil, err
	}
	if capped.exceeded {
		return fail(fmt.Errorf("the backup does not fit in the account's disk space (%d MB); delete older backups or files first", limitMB))
	}
	if buildErr != nil {
		return fail(buildErr)
	}
	if readErr != nil {
		return fail(readErr)
	}
	if writeErr != nil {
		return fail(fmt.Errorf("write backup: %v", writeErr))
	}
	if !realFolder() {
		return fail(errors.New("~/backups was replaced during the backup"))
	}
	if out, err := userRun(username, home, time.Minute, "", nil, "mv", "-f", "--", part, final); err != nil {
		return fail(fmt.Errorf("mv: %s", lastLines(out, 2)))
	}
	return map[string]any{
		"path": final, "sizeMb": float64(capped.n) / 1024 / 1024,
		"checksum": "sha256:" + hex.EncodeToString(sum.Sum(nil)), "kind": "full", "databases": databases,
	}, nil
}

// backupHomeRestore is the backup.home.restore operation: it puts back the files of the
// home (files not in the backup stay; ~/backups is not touched) and the account's databases.
func backupHomeRestore(payload map[string]any) (map[string]any, error) {
	username, home, unlock, err := homeBackupAccount(payload)
	if err != nil {
		return nil, err
	}
	defer unlock()
	file := str(payload, "path")
	if filepath.Dir(file) != filepath.Join(home, "backups") || !homeBackupFileName.MatchString(filepath.Base(file)) {
		return nil, errors.New("invalid backup path")
	}
	// No checksum: a file the user put in ~/backups (an upload). Its dumps are the user's
	// text, so they go through importSQLFile (a MariaDB user limited to that database)
	// instead of the root client.
	want := strings.TrimPrefix(str(payload, "checksum"), "sha256:")
	verified := want != ""
	if verified && len(want) != 64 {
		return nil, errors.New("invalid backup checksum")
	}
	allowed := map[string]bool{}
	for _, db := range homeBackupDatabases(payload) {
		allowed[db] = true
	}

	// One pass, no copy of the whole archive on the root filesystem: the user streams the
	// file out, its sha256 runs over every byte, the files go to tar run as the user (an
	// edited archive can only give the user files they could write anyway) and the dumps to
	// a root-only folder. The dumps are imported only when the sum matches at the end: SQL
	// that root runs is SQL the agent itself wrote.
	defer pauseContainers(username)()
	staging, err := os.MkdirTemp("/var/lib/otono-agent", "homerestore-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(staging)
	sum := sha256.New()
	srcR, srcW := io.Pipe()
	clock := clockOf(payload)
	srcDone := make(chan error, 1)
	go func() {
		stderr := &cappedBuffer{limit: 4096}
		err := userCopy(clock, copyQuiet, username, home, strings.NewReader(""), srcW, stderr, "cat", "--", file)
		if err != nil {
			err = fmt.Errorf("read backup: %s", lastLines(stderr.String(), 2))
		}
		srcW.CloseWithError(err)
		srcDone <- err
	}()
	hashed := io.TeeReader(srcR, sum)
	gz, err := gzip.NewReader(hashed)
	if err != nil {
		srcR.CloseWithError(err)
		<-srcDone
		return nil, fmt.Errorf("read backup: %v", err)
	}
	dumps, readErr := restoreHomeTar(clock, username, home, tar.NewReader(gz), allowed, staging, nil)
	if readErr == nil {
		_, readErr = io.Copy(io.Discard, hashed) // the gzip trailer and anything after it
	}
	srcR.CloseWithError(errors.New("stopped"))
	srcErr := <-srcDone
	if readErr != nil {
		return nil, readErr
	}
	if srcErr != nil {
		return nil, srcErr
	}
	if !verified {
		var failed []string
		for _, db := range dumps {
			if err := importSQLFile(clock, db, filepath.Join(staging, db+".sql")); err != nil {
				failed = append(failed, db+" ("+lastLines(err.Error(), 1)+")")
			}
		}
		if len(failed) > 0 {
			return nil, fmt.Errorf("files restored; databases not restored: %s", strings.Join(failed, ", "))
		}
		return map[string]any{"restored": true, "databases": dumps}, nil
	}
	if hex.EncodeToString(sum.Sum(nil)) != want {
		return nil, errors.New("the backup file was changed after it was made: its files were restored, its databases were not")
	}
	// The dumps are the agent's own (checksum above), from the account's own databases.
	if err := importHomeDumps(clock, staging, dumps); err != nil {
		return nil, err
	}
	return map[string]any{"restored": true, "databases": dumps}, nil
}

// restoreHomeTar writes the homedir/ entries of tr to tar run as the user in home (it cannot
// write outside what the user may) and the mysql/<db>.sql dumps of allowed databases to the
// root-only staging folder. It returns the databases whose dump was saved.
// want, when set, picks the home entries restored by their path below the home
// ("public_html/index.php"); nil restores all of them.
func restoreHomeTar(clock *copyClock, username, home string, tr *tar.Reader, allowed map[string]bool, staging string, want func(rel string) bool) ([]string, error) {
	homeR, homeW := io.Pipe()
	homeDone := make(chan error, 1)
	go func() {
		stderr := &cappedBuffer{limit: 4096}
		err := userCopy(clock, copyQuiet, username, home, homeR, io.Discard, stderr, "tar", "-xf", "-", "-C", home, "--no-same-owner")
		if err != nil {
			err = fmt.Errorf("restore files: %s", lastLines(stderr.String(), 2))
		}
		homeR.CloseWithError(errors.New("tar ended"))
		homeDone <- err
	}()
	tw := tar.NewWriter(homeW)
	var dumps []string
	// The dumps land on the root filesystem before anything checks them: all together they
	// may use what is free there less 1 GB, so a compressed bomb cannot fill it.
	budget := int64(0)
	var fs syscall.Statfs_t
	if syscall.Statfs(staging, &fs) == nil {
		budget = int64(fs.Bavail)*int64(fs.Bsize) - 1<<30
	}
	readErr := func() error {
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			name := strings.TrimPrefix(hdr.Name, "./")
			switch {
			case name == "homedir" || strings.HasPrefix(name, "homedir/"):
				rel := "." + strings.TrimPrefix(name, "homedir")
				if rel == "." || rel == "./" {
					continue // the home folder itself keeps its mode
				}
				if want != nil && !want(strings.TrimSuffix(strings.TrimPrefix(rel, "./"), "/")) {
					continue
				}
				// A hard link to an entry that is not restored would fail the extraction.
				if want != nil && hdr.Typeflag == tar.TypeLink && !want(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(hdr.Linkname, "./"), "homedir"), "/"), "/")) {
					continue
				}
				hdr.Name = rel
				if hdr.Typeflag == tar.TypeLink {
					hdr.Linkname = "." + strings.TrimPrefix(strings.TrimPrefix(hdr.Linkname, "./"), "homedir")
				}
				if err := tw.WriteHeader(hdr); err != nil {
					return err
				}
				if _, err := io.Copy(tw, tr); err != nil {
					return err
				}
			case strings.HasPrefix(name, "mysql/") && strings.HasSuffix(name, ".sql"):
				db := strings.TrimSuffix(strings.TrimPrefix(name, "mysql/"), ".sql")
				if !allowed[db] || hdr.Typeflag != tar.TypeReg {
					continue // a database the account no longer has stays out
				}
				out, err := os.OpenFile(filepath.Join(staging, db+".sql"), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
				if err != nil {
					return err
				}
				n, err := io.CopyN(out, tr, budget+1)
				out.Close()
				if err == io.EOF {
					err = nil
				}
				if err != nil {
					return err
				}
				if budget -= n; budget < 0 {
					return errors.New("the database dumps do not fit on the server's disk")
				}
				dumps = append(dumps, db)
			}
		}
	}()
	if err := tw.Close(); readErr == nil {
		readErr = err
	}
	homeW.CloseWithError(readErr)
	if err := <-homeDone; err != nil {
		return nil, err
	}
	return dumps, readErr
}

// importHomeDumps imports the staged dumps into their databases.
func importHomeDumps(clock *copyClock, staging string, dumps []string) error {
	var failed []string
	for _, db := range dumps {
		dump, err := os.Open(filepath.Join(staging, db+".sql"))
		if err != nil {
			failed = append(failed, db)
			continue
		}
		s, err := serverOf(db)
		if err != nil {
			dump.Close()
			failed = append(failed, db+" ("+err.Error()+")")
			continue
		}
		// The dump holds text the user wrote (routine and view bodies, names): the client
		// runs sandboxed (no \! shell, no source, no files) and without LOCAL INFILE.
		cmd := s.command(context.Background(), "mariadb", "--sandbox", "--binary-mode", "--local-infile=0", db)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/root", "LANG=C.UTF-8"}
		cmd.Stdin = dump
		if out, err := copyCmdOutput(clock, workQuiet, cmd); err != nil {
			failed = append(failed, db+" ("+lastLines(clientError(string(out)), 1)+")")
		}
		dump.Close()
	}
	if len(failed) > 0 {
		return fmt.Errorf("files restored; databases not restored: %s", strings.Join(failed, ", "))
	}
	return nil
}

// backupRestore restores a .tar.gz the panel made in its own storage (/var/backups/otono,
// root only; snapshot folders go to backupSnapshotRestore). See backupAccountRestore.
func backupRestore(payload map[string]any) (map[string]any, error) {
	return backupAccountRestore(payload)
}

// backupAccountRestore puts back the files and databases of a backup the panel made of
// this account in its own storage: a snapshot folder or a .tar.gz. It is the restore an
// account user starts (the administrator's snapshot restore also puts back mail outside
// the home, certificates, zones, grants and cron, which an account must not rewrite from
// an old copy). Root reads the backup; the files go through restoreHomeTar as the user,
// so a link the user plants in the home is never followed as root, and the dumps of the
// account's current databases go through importSQLFile, under a user limited to that
// database.
func backupAccountRestore(payload map[string]any) (map[string]any, error) {
	username, home, unlock, err := homeBackupAccount(payload)
	if err != nil {
		return nil, err
	}
	defer unlock()
	backupPath := filepath.Clean(str(payload, "path"))
	if !strings.HasPrefix(backupPath, "/var/backups/otono/") || !strings.Contains(backupPath+"/", "/"+username+"/") {
		return nil, errors.New("backup path is not this account's")
	}
	info, err := os.Lstat(backupPath)
	if err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	for _, db := range homeBackupDatabases(payload) {
		allowed[db] = true
	}
	// Restore by date (account area): only the chosen paths below the home and the chosen
	// databases (the worker passes the chosen ones that the account still has).
	var want func(string) bool
	var chosen, skippedPaths []string
	if selective, _ := payload["selective"].(bool); selective {
		list, _ := payload["paths"].([]any)
		if len(list) > 500 {
			return nil, errors.New("too many paths")
		}
		for _, raw := range list {
			p, _ := raw.(string)
			rel, ok := backupRel(p)
			if !ok || rel == "" {
				return nil, fmt.Errorf("invalid path %q", p)
			}
			chosen = append(chosen, rel)
		}
		want = func(rel string) bool {
			for _, c := range chosen {
				if rel == c || strings.HasPrefix(rel, c+"/") {
					return true
				}
			}
			return false
		}
		if len(chosen) == 0 && len(allowed) == 0 {
			return nil, errors.New("choose files, folders or databases to restore")
		}
	}
	if want == nil || slices.ContainsFunc(chosen, func(c string) bool { return c == "containers" || strings.HasPrefix(c, "containers/") }) {
		defer pauseContainers(username)()
	}
	staging, err := os.MkdirTemp("/var/lib/otono-agent", "restore-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(staging)
	var src io.Reader
	clock := clockOf(payload)
	wait := func() error { return nil }
	ref, isRestic := readResticRef(backupPath)
	skippedNote := ""
	switch {
	case info.IsDir() && isRestic:
		// The home comes from the account's restic repository, its own files only.
		if filepath.Dir(backupPath) != filepath.Join("/var/backups/otono/snapshots", username) {
			return nil, errors.New("backup path is not this account's")
		}
		var resticWait func() (int, error)
		// shortcut: a restore by date reads the whole home out of restic and keeps the chosen
		// paths (restoreHomeTar's want), slow for a large home; dump only the chosen paths
		// when that matters.
		src, resticWait = resticTarReader(clock, backupPath, username, ref, []string{"homedir", "mysql"}, nil)
		wait = func() error {
			skipped, err := resticWait()
			if skipped > 0 {
				skippedNote = resticSkippedNote(skipped)
			}
			return err
		}
	case info.IsDir() && fileExists(filepath.Join(backupPath, resticMarker)):
		return nil, errors.New("the backup's homedir.restic cannot be read: nothing was restored")
	case info.IsDir() && !fileExists(filepath.Join(backupPath, "homedir")):
		// tar --ignore-failed-read would "restore" nothing and report success.
		return nil, errors.New("the backup has no home folder: nothing was restored")
	case info.IsDir():
		// tar -c does not follow links (no -h): a link in the snapshot stays a link. A restore by
		// date reads only the chosen paths (checked by backupRel: no .. or leading /).
		parts := []string{"homedir", "mysql"}
		if want != nil {
			parts = []string{"mysql"}
			for _, c := range chosen {
				// tar -c follows a link in the middle of a name it is given: every folder above
				// the chosen entry must be a real folder in the snapshot, or a link the user
				// left in the home would make root read /etc into it.
				if !snapshotPathPlain(filepath.Join(backupPath, "homedir"), c) {
					skippedPaths = append(skippedPaths, c)
					continue
				}
				parts = append(parts, "homedir/"+c)
			}
		}
		if len(chosen) > 0 && len(parts) == 1 && len(allowed) == 0 {
			return nil, fmt.Errorf("nothing restored: these paths are behind a link in the backup: %s", strings.Join(skippedPaths, ", "))
		}
		cmd := exec.Command("tar", append([]string{"-C", backupPath, "-cf", "-", "--ignore-failed-read", "--"}, parts...)...)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		stderr := &cappedBuffer{limit: 4096}
		cmd.Stderr = stderr
		ended, err := startCopy(clock, copyQuiet, cmd)
		if err != nil {
			return nil, err
		}
		src = stdout
		wait = func() error {
			if err := ended(); err != nil {
				return fmt.Errorf("read backup: %s", lastLines(stderr.String()+"\n"+err.Error(), 2))
			}
			return nil
		}
	case info.Mode().IsRegular():
		file, err := os.Open(backupPath)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		gz, err := gzip.NewReader(clockReader{file, clock})
		if err != nil {
			return nil, fmt.Errorf("read backup: %v", err)
		}
		src = gz
	default:
		return nil, errors.New("backup is not a folder or a file")
	}
	dumps, readErr := restoreHomeTar(clock, username, home, tar.NewReader(src), allowed, staging, want)
	_, _ = io.Copy(io.Discard, src) // let tar -c finish
	if err := wait(); readErr == nil {
		readErr = err
	}
	if readErr != nil {
		return nil, readErr
	}
	var failed []string
	for _, db := range dumps {
		if err := importSQLFile(clock, db, filepath.Join(staging, db+".sql")); err != nil {
			failed = append(failed, db+" ("+lastLines(err.Error(), 1)+")")
		}
	}
	if len(failed) > 0 {
		return nil, fmt.Errorf("files restored; databases not restored: %s", strings.Join(failed, ", "))
	}
	result := map[string]any{"username": username, "restored": true, "databases": dumps}
	if len(skippedPaths) > 0 {
		skippedNote = strings.TrimSpace(skippedNote + " not restored (behind a link in the backup): " + strings.Join(skippedPaths, ", "))
	}
	if skippedNote != "" {
		result["warning"] = skippedNote
	}
	return result, nil
}

// snapshotPathPlain reports whether every folder above rel below root is a real folder,
// never a link. The entry itself may be a link: tar stores a link as a link.
func snapshotPathPlain(root, rel string) bool {
	parts := strings.Split(rel, "/")
	dir := root
	for _, part := range parts[:len(parts)-1] {
		dir = filepath.Join(dir, part)
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}

// domainOrEmpty returns a valid domain name in lower case, or "".
func domainOrEmpty(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if !domainRE.MatchString(domain) {
		return ""
	}
	return domain
}
