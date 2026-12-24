package main

// Archives for a restore (migration.archives, and the path check of migration.inspect and
// migration.restore). The administrator copies an account archive into /home/backups (or a
// transfer downloads it into /var/backups/otono/migrations); the restore dialog lists the
// ones it recognizes. Root reads and unpacks them, so only regular files owned by root,
// directly inside a root-owned folder no one else can write, are accepted: a hosting user
// cannot plant one or swap it for a link.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"
)

var migrationDirs = []string{"/home/backups", "/var/backups/otono/migrations"}

// Root folder names of a full account backup: cpmove-<user> (transfer format) or
// backup-<M.D.YYYY>_<H-M-S>_<user> (a full backup made in the account's home).
var (
	cpmoveRootRE     = regexp.MustCompile(`^cpmove-([a-z][a-z0-9_]{0,31})$`)
	homeBackupRootRE = regexp.MustCompile(`^backup-\d{1,2}\.\d{1,2}\.\d{4}_\d{1,2}-\d{1,2}-\d{1,2}_([a-z][a-z0-9_]{0,31})$`)
)

var plainRootRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// scheduledRootUser recognizes a cPanel scheduled backup (accounts/<user>.tar.gz), whose top
// folder is the plain user name. A plain name alone could be any folder ("homedir"), so it
// counts only with cPanel's own files in it: cp/<user> or userdata/main. has reports whether
// a path relative to the archive root exists.
func scheduledRootUser(name string, has func(rel string) bool) (string, bool) {
	if !plainRootRE.MatchString(name) {
		return "", false
	}
	if has(name+"/cp/"+name) || has(name+"/userdata/main") {
		return name, true
	}
	return "", false
}

// archiveRootUser returns the account name of an archive's root folder.
func archiveRootUser(name string) (string, bool) {
	if m := cpmoveRootRE.FindStringSubmatch(name); m != nil {
		return m[1], true
	}
	if m := homeBackupRootRE.FindStringSubmatch(name); m != nil {
		return m[1], true
	}
	return "", false
}

func rootOwned(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

// migrationArchivePath checks an archive path and returns it cleaned.
func migrationArchivePath(path string) (string, error) {
	path = filepath.Clean(path)
	dir := filepath.Dir(path)
	if strings.HasPrefix(path, backupShareRoot+"/") {
		return backupShareArchive(path)
	}
	if !slices.Contains(migrationDirs, dir) {
		return "", errors.New("archive must be directly inside /home/backups or /var/backups/otono/migrations, or below /backup")
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil || !dirInfo.IsDir() || !rootOwned(dirInfo) || dirInfo.Mode().Perm()&0022 != 0 {
		return "", errors.New(dir + " must be a folder owned by root and writable only by root")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", errors.New("archive not found")
	}
	if !info.Mode().IsRegular() || !rootOwned(info) {
		return "", errors.New("archive must be a regular file owned by root")
	}
	return path, nil
}

// backupShareRoot is where a backup disk or an NFS share is mounted: an archive there is read in place,
// so a large one needs no copy on this server.
const backupShareRoot = "/backup"

// backupShareArchive checks an archive below /backup. Its owner says nothing, as an NFS server may give
// every file to one number that is a hosting user here. What counts is that nobody but root gets into /backup.
func backupShareArchive(path string) (string, error) {
	top, err := os.Lstat(backupShareRoot)
	if err != nil || !top.IsDir() || !rootOwned(top) || top.Mode().Perm()&0077 != 0 {
		return "", errors.New(backupShareRoot + " must be a folder of root that nobody else can enter (chmod 700); mount the share in a folder below it")
	}
	if real, err := filepath.EvalSymlinks(path); err != nil || real != path {
		return "", errors.New("archive not found")
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return "", errors.New("archive must be a regular file")
	}
	return path, nil
}

// backupShareFolders lists /backup and the folders in it. A share whose server is gone would hold the
// question for ever: then there are none.
func backupShareFolders() []string {
	found := make(chan []string, 1)
	go func() {
		dirs := []string{}
		entries, _ := os.ReadDir(backupShareRoot)
		for _, entry := range entries {
			if entry.IsDir() {
				dir := filepath.Join(backupShareRoot, entry.Name())
				if _, err := os.ReadDir(dir); err == nil {
					dirs = append(dirs, dir)
				}
			}
		}
		if len(entries) > 0 {
			dirs = append(dirs, backupShareRoot)
		}
		found <- dirs
	}()
	select {
	case dirs := <-found:
		return dirs
	case <-time.After(5 * time.Second):
		return nil
	}
}

// archiveFirstEntry reads the name of the first entry of a tar or tar.gz archive.
func archiveFirstEntry(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var r io.Reader = f
	magic := make([]byte, 2)
	if _, err := io.ReadFull(f, magic); err != nil {
		return "", err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	if magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return "", err
		}
		defer gz.Close()
		r = gz
	}
	hdr, err := tar.NewReader(r).Next()
	if err != nil {
		return "", err
	}
	return strings.Split(strings.TrimPrefix(hdr.Name, "./"), "/")[0], nil
}

// migrationArchives lists the archives in the restore folders and on a mounted backup share. /home/backups is created
// (root, 0700) when missing.
func migrationArchives(map[string]any) (map[string]any, error) {
	if _, err := os.Lstat(migrationDirs[0]); os.IsNotExist(err) {
		_ = os.Mkdir(migrationDirs[0], 0700)
	}
	items := []map[string]any{}
	problems := []string{}
	folders := append(slices.Clone(migrationDirs), backupShareFolders()...)
	for _, dir := range folders {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			name := entry.Name()
			// An upload that stopped and was never started again.
			if slices.Contains(migrationDirs, dir) && strings.HasPrefix(name, ".upload-") && strings.HasSuffix(name, ".part") {
				if info, err := entry.Info(); err == nil && time.Since(info.ModTime()) > 24*time.Hour {
					_ = os.Remove(filepath.Join(dir, name))
				}
				continue
			}
			if strings.HasSuffix(name, settingsArchiveSuffix) || !strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tgz") && !strings.HasSuffix(name, ".tar") {
				continue
			}
			path, err := migrationArchivePath(filepath.Join(dir, name))
			if err != nil {
				problems = append(problems, name+": "+err.Error())
				continue
			}
			info, _ := os.Stat(path)
			item := map[string]any{"path": path, "name": name, "sizeMb": float64(info.Size()) / 1024 / 1024, "modified": info.ModTime().UTC()}
			if root, err := archiveFirstEntry(path); err == nil {
				if user, ok := archiveRootUser(root); ok {
					item["username"], item["recognized"] = user, true
				} else if flatSnapshotFirst[root] {
					// Maybe this panel's own without a top folder. The manifest that says so can be at the
					// end of a large file: the restore reads all of it, the list only the start.
					if raw, found := archiveMember(path, "manifest.json", 64<<10, 64<<20); found {
						if user, _, ok := snapshotManifest(raw); ok {
							item["username"], item["recognized"] = user, true
						}
					}
				} else if plainRootRE.MatchString(root) {
					// Probably a scheduled backup (<user>/): inspect and restore check its cPanel files.
					item["username"], item["recognized"] = root, true
				}
			}
			items = append(items, item)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i]["modified"].(time.Time).After(items[j]["modified"].(time.Time))
	})
	return map[string]any{"items": items, "problems": problems, "folders": folders}, nil
}

// openTarStream opens a tar or tar.gz archive as the plain tar stream; done closes it.
func openTarStream(path string) (r io.Reader, done func(), err error) {
	r, f, err := openArchive(path, io.Discard)
	if err != nil {
		return nil, nil, err
	}
	return r, func() { _ = f.Close() }, nil
}

// archiveMember reads the top-level member name of a tar or tar.gz archive, up to max bytes.
// Only a regular file counts; ok is false when there is none. scan > 0 stops the search
// after that many bytes of the unpacked archive (a lookup must not unpack 50 GB as root).
func archiveMember(path, name string, max, scan int64) (string, bool) {
	r, done, err := openTarStream(path)
	if err != nil {
		return "", false
	}
	defer done()
	if scan > 0 {
		r = io.LimitReader(r, scan)
	}
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return "", false
		}
		if strings.TrimPrefix(hdr.Name, "./") != name || hdr.Typeflag != tar.TypeReg || hdr.Size > max {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, max))
		if err != nil {
			return "", false
		}
		return string(data), true
	}
}

// otonoBackupAccount recognizes the panel's own account backup (backup_home.go: homedir/,
// mysql/<db>.sql and manifest.json at the top) and returns the account it was made of and,
// in backups made since the manifest carries it, the account's domain.
func otonoBackupAccount(path string) (account, domain string, ok bool) {
	// The panel's own backup starts with homedir/; anything else is not read to the end.
	if first, err := archiveFirstEntry(path); err != nil || first != "homedir" {
		return "", "", false
	}
	raw, found := archiveMember(path, "manifest.json", 64<<10, 0)
	if !found {
		return "", "", false
	}
	var m struct{ Format, Account, Domain string }
	if json.Unmarshal([]byte(raw), &m) != nil || m.Format != "otono-home-backup" || !usernameRE.MatchString(m.Account) {
		return "", "", false
	}
	if !domainRE.MatchString(strings.ToLower(m.Domain)) {
		m.Domain = ""
	}
	return m.Account, strings.ToLower(m.Domain), true
}

// uploadArchiveName is the name an uploaded archive keeps: no folder, no leading dot (the
// partial file is the hidden .upload-<name>.part), an archive extension.
var uploadArchiveName = regexp.MustCompile(`^[A-Za-z0-9_(][A-Za-z0-9._() -]{0,119}\.(tar\.gz|tgz|tar)$`)

// migrationUploadChunk writes an archive the administrator uploads into
// /var/backups/otono/migrations, as root (migrationArchivePath accepts only root's files).
// Chunks arrive in order: offset 0 starts a new partial file, each later chunk must start
// where the file ends, and "done" gives it its name (never over an existing archive).
func migrationUploadChunk(payload map[string]any) (map[string]any, error) {
	name := str(payload, "name")
	if !uploadArchiveName.MatchString(name) || strings.Contains(name, "..") {
		return nil, errors.New("the file name must end with .tar.gz, .tgz or .tar and hold only letters, digits, spaces and . _ - ( )")
	}
	dir := migrationDirs[1]
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || !rootOwned(info) || info.Mode().Perm()&0022 != 0 {
		return nil, errors.New(dir + " must be a folder owned by root and writable only by root")
	}
	part := filepath.Join(dir, ".upload-"+name+".part")
	final := filepath.Join(dir, name)
	if boolValue(payload, "abort") {
		_ = os.Remove(part)
		return map[string]any{"aborted": true}, nil
	}
	if boolValue(payload, "done") {
		if _, err := os.Lstat(final); err == nil {
			_ = os.Remove(part)
			return nil, errors.New("an archive named " + name + " is already on the server")
		}
		// A hard link fails when the name exists, so an archive that appeared meanwhile stays.
		if err := os.Link(part, final); err != nil {
			_ = os.Remove(part)
			return nil, errors.New("the upload could not be stored under " + name)
		}
		_ = os.Remove(part)
		return map[string]any{"archivePath": final}, nil
	}
	raw, err := base64.StdEncoding.DecodeString(str(payload, "data"))
	if err != nil || len(raw) > fileChunkSize {
		return nil, errors.New("invalid chunk")
	}
	offset := int64(intValue(payload, "offset", -1))
	var file *os.File
	if offset == 0 {
		if _, err := os.Lstat(final); err == nil {
			return nil, errors.New("an archive named " + name + " is already on the server")
		}
		_ = os.Remove(part) // an earlier upload of this name that stopped half way
		file, err = os.OpenFile(part, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	} else if offset > 0 {
		file, err = os.OpenFile(part, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0)
	} else {
		return nil, errors.New("invalid chunk")
	}
	if err != nil {
		return nil, errors.New("the upload could not be written (start it again)")
	}
	defer file.Close()
	info, err := file.Stat()
	if err == nil && info.Mode().IsRegular() && offset > 0 && info.Size() == offset+int64(len(raw)) {
		// The chunk came once already and its answer was lost on the way: the sender tries again.
		have := make([]byte, len(raw))
		if again, err := os.OpenFile(part, os.O_RDONLY|syscall.O_NOFOLLOW, 0); err == nil {
			_, err = again.ReadAt(have, offset)
			again.Close()
			if err == nil && bytes.Equal(have, raw) {
				return map[string]any{"size": info.Size()}, nil
			}
		}
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() != offset {
		_ = os.Remove(part)
		return nil, errors.New("the upload lost a chunk (start it again)")
	}
	// Keep 1 GB free on the backup disk: a full disk stops mail and databases too.
	var fs syscall.Statfs_t
	if syscall.Statfs(dir, &fs) == nil && int64(fs.Bavail)*int64(fs.Bsize) < int64(len(raw))+1<<30 {
		_ = os.Remove(part)
		return nil, errors.New("not enough free disk space for the upload")
	}
	if _, err := file.Write(raw); err != nil {
		_ = os.Remove(part)
		return nil, err
	}
	return map[string]any{"size": offset + int64(len(raw))}, nil
}

type diskNeed struct {
	dir  string
	size int64
}

// diskFits fails when the parts do not fit on their file systems with 1 GB left on each.
func diskFits(parts []diskNeed) error {
	need := map[uint64]int64{}
	for _, part := range parts {
		var st syscall.Stat_t
		var fs syscall.Statfs_t
		if syscall.Stat(part.dir, &st) != nil || syscall.Statfs(part.dir, &fs) != nil {
			continue
		}
		dev := uint64(st.Dev)
		need[dev] += part.size
		if free := int64(fs.Bavail) * int64(fs.Bsize); need[dev]+1<<30 > free {
			return fmt.Errorf("not enough disk space: the account needs %d MB in %s, and 1 GB must stay free; %d MB is free", need[dev]>>20, part.dir, free>>20)
		}
	}
	return nil
}
