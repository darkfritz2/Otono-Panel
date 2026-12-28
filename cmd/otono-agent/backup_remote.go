package main

// Reading a backup destination: which backups of this panel it holds, and fetching one of them for a
// restore (backup.destination, actions list, fetch and drop). A destination may be on someone else's
// server, so its file names are hostile: only names this panel gives its own files are used.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	remoteAccountRE = regexp.MustCompile(`^cpmove-([a-z][a-z0-9_]{0,31})-(\d{8}T\d{6}Z)\.tar(?:\.gz)?(\.enc)?$`)
	remotePanelRE   = regexp.MustCompile(`^otono-panel-(\d{8}T\d{6}Z)\.tar(\.enc)?$`)
	// A line of rsync --list-only: mode, size, date, time, name. Only regular files.
	rsyncListRE = regexp.MustCompile(`^-\S+\s+([\d,.]+)\s+\d{4}/\d\d/\d\d\s+\d\d:\d\d:\d\d\s+(.+)$`)
)

// remoteFetchedPrefix marks an archive this panel fetched: it goes after its restore, while one the
// administrator uploaded stays.
const remoteFetchedPrefix = "fetched-"

const remoteListMax = 5000

type remoteFile struct {
	Name string
	Size int64
}

// remoteDir is an open destination: how to list its folder and copy one file out of it.
type remoteDir struct {
	list func() ([]remoteFile, error)
	copy func(clock *copyClock, f remoteFile, to string) error
}

// fetchFits says whether a file of that size fits with 1 GB to spare; an encrypted one is there twice
// while it is opened. The size is the destination's word: doubling it could overflow.
func fetchFits(size, free int64, sealed bool) bool {
	free -= 1 << 30
	if sealed {
		free /= 2
	}
	return size >= 0 && size <= free
}

// copyFor runs a copy that can write no file larger than the listed one: a destination that keeps
// sending would fill the disk. 1 MB at least, for the program's own small files.
func copyFor(clock *copyClock, size int64, name string, args ...string) (string, error) {
	out, err := copyOutput(clock, copyQuiet, "prlimit", append([]string{fmt.Sprintf("--fsize=%d", max(size, 1<<20)), name}, args...)...)
	return strings.TrimSpace(string(out)), err
}

// parseRsyncList reads the output of rsync --list-only.
func parseRsyncList(out string) []remoteFile {
	files := []remoteFile{}
	for _, line := range strings.Split(out, "\n") {
		m := rsyncListRE.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		size, err := strconv.ParseInt(strings.NewReplacer(",", "", ".", "").Replace(m[1]), 10, 64)
		if err == nil {
			files = append(files, remoteFile{m[2], size})
		}
	}
	return files
}

// rsyncRemote reads a folder on an SSH host. target is [user@]host:path. Never --delete here, which
// the upload uses.
func rsyncRemote(target string, sshOpts []string) remoteDir {
	shell := "ssh " + strings.Join(append(slices.Clone(sshOpts), "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15"), " ")
	folder := strings.TrimSuffix(target, "/") + "/"
	return remoteDir{
		list: func() ([]remoteFile, error) {
			out, err := runFor(time.Minute, "rsync", "--list-only", "--no-h", "-e", shell, folder)
			if err != nil {
				return nil, fmt.Errorf("read the backup server over SSH: %s", lastLines(out, 3))
			}
			return parseRsyncList(out), nil
		},
		copy: func(clock *copyClock, f remoteFile, to string) error {
			if out, err := copyFor(clock, f.Size, "rsync", "-t", "--timeout=300", "-e", shell, folder+f.Name, to); err != nil {
				return fmt.Errorf("copy from the backup server: %s", lastLines(out, 3))
			}
			return nil
		},
	}
}

// rcloneRemote reads a folder through rclone (S3, FTP, WebDAV, Google Drive, a local or NFS folder).
func rcloneRemote(configPath, remote string) remoteDir {
	args := func(more ...string) []string {
		return append([]string{"--config", configPath, "--contimeout", "15s", "--low-level-retries", "3", "--retries", "2", "--log-level", "ERROR"}, more...)
	}
	return remoteDir{
		list: func() ([]remoteFile, error) {
			out, err := runFor(2*time.Minute, "rclone", args("lsjson", "--files-only", "--no-modtime", "--no-mimetype", remote)...)
			if err != nil {
				return nil, fmt.Errorf("read the destination: %s", lastLines(out, 3))
			}
			files := []remoteFile{}
			if i := strings.Index(out, "["); i > 0 { // a notice before the list
				out = out[i:]
			}
			if err := json.Unmarshal([]byte(out), &files); err != nil {
				return nil, errors.New("the destination's list cannot be read")
			}
			return files, nil
		},
		copy: func(clock *copyClock, f remoteFile, to string) error {
			if out, err := copyFor(clock, f.Size, "rclone", args("copyto", strings.TrimSuffix(remote, "/")+"/"+f.Name, to)...); err != nil {
				return fmt.Errorf("copy from the destination: %s", lastLines(out, 3))
			}
			return nil
		},
	}
}

// remoteAction runs list or fetch on an open destination.
func remoteAction(action string, dir remoteDir, payload map[string]any) (map[string]any, error) {
	name := str(payload, "name")
	if action == "fetch" && !remoteAccountRE.MatchString(name) && !remotePanelRE.MatchString(name) {
		return nil, errors.New("not the name of a backup of this panel")
	}
	files, err := dir.list()
	if err != nil {
		return nil, err
	}
	if action == "list" {
		return remoteBackups(files), nil
	}
	for _, f := range files {
		if f.Name == name {
			key := str(payload, "recoveryKey")
			if remoteAccountRE.MatchString(name) {
				key = str(payload, "backupKey")
			}
			path, err := remoteFetch(clockOf(payload), dir, files, f, key, str(payload, "fingerprint"))
			if err != nil {
				return nil, err
			}
			return map[string]any{"path": path}, nil
		}
	}
	return nil, errors.New(name + " is no longer at the destination")
}

// remoteBackups sorts a listing into panel copies and account archives, newest first. other counts
// what this page cannot restore: encrypted archives from before 2026-12-22 carry no account name.
func remoteBackups(files []remoteFile) map[string]any {
	panel, accounts := []map[string]any{}, []map[string]any{}
	exists := map[string]bool{}
	encrypted, other := 0, 0
	for _, f := range files {
		if m := remotePanelRE.FindStringSubmatch(f.Name); m != nil {
			panel = append(panel, map[string]any{"name": f.Name, "stamp": m[1], "sizeBytes": f.Size, "encrypted": m[2] != ""})
		} else if m := remoteAccountRE.FindStringSubmatch(f.Name); m != nil {
			if _, known := exists[m[1]]; !known {
				exists[m[1]] = linuxUserExists(m[1])
			}
			accounts = append(accounts, map[string]any{"name": f.Name, "username": m[1], "stamp": m[2], "sizeBytes": f.Size, "userExists": exists[m[1]], "encrypted": m[3] != ""})
		} else if strings.HasSuffix(f.Name, ".enc") {
			encrypted++
		} else if !strings.HasSuffix(f.Name, ".hmac") {
			other++
		}
	}
	for _, list := range [][]map[string]any{panel, accounts} {
		sort.SliceStable(list, func(i, j int) bool { return list[i]["stamp"].(string) > list[j]["stamp"].(string) })
	}
	cut := max(0, len(accounts)-remoteListMax)
	return map[string]any{"panel": panel, "accounts": accounts[:len(accounts)-cut], "cut": cut, "encrypted": encrypted, "other": other}
}

// dropCutFetches removes what a fetch left when the agent was stopped during it: decrypted files and a
// typed recovery key. Only at the agent's start, when no fetch runs.
func dropCutFetches() {
	// The links of an archive that was being packed.
	stagings, _ := filepath.Glob("/var/backups/otono/" + archiveStaging + "*")
	for _, dir := range stagings {
		_ = os.RemoveAll(dir)
	}
	for _, pattern := range []string{migrationDirs[1] + "/." + remoteFetchedPrefix + "*.part*", panelRestoreDir + "/.otono-panel-*.part*", panelRestoreDir + "/.recovery-key", panelRestoreDir + "/.recovery-key.otono-tmp", migrationDirs[1] + "/.backup-key-*"} {
		left, _ := filepath.Glob(pattern)
		for _, path := range left {
			_ = os.Remove(path)
		}
	}
}

// dropOldFetches removes files that were fetched for one restore or move and that a restart of the panel
// left: each is a whole account. A week, because a restore of one may be waiting or running.
func dropOldFetches() {
	for _, pattern := range []string{remoteFetchedPrefix + "*", ".upload-" + remoteFetchedPrefix + "*"} {
		left, _ := filepath.Glob(filepath.Join(migrationDirs[1], pattern))
		for _, path := range left {
			if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && time.Since(info.ModTime()) > 7*24*time.Hour {
				_ = os.Remove(path)
			}
		}
	}
}

// checkAccountStamp refuses an account's sealed archive under a later copy's name. The stamp is the
// start of the backup, and the manifest is written during it.
func checkAccountStamp(path, account, stamp string) error {
	raw, _ := archiveMember(path, "cpmove-"+account+"/manifest.json", 64<<10, 0)
	var m struct{ CreatedAt time.Time }
	named, err := time.Parse("20060102T150405Z", stamp)
	if err != nil || json.Unmarshal([]byte(raw), &m) != nil {
		return errors.New("not a backup of this panel, or it is damaged")
	}
	if d := m.CreatedAt.Sub(named); d < -time.Minute || d > 48*time.Hour {
		return fmt.Errorf("this copy was made at %s, not when its name says", m.CreatedAt.Format(time.RFC3339))
	}
	return nil
}

// remoteFetch copies one file to this server: a panel copy into panelRestoreDir, an account archive
// where a restore reads archives. The name appears only when the file is whole, and an encrypted copy is
// there decrypted: an account's with this server's backup.key, the panel's with the recovery key. An
// unencrypted panel copy is checked against the fingerprint, when one was typed.
func remoteFetch(clock *copyClock, dir remoteDir, files []remoteFile, f remoteFile, typedKey, fingerprint string) (string, error) {
	plain, sealed := strings.CutSuffix(f.Name, sealedSuffix)
	folder, name := migrationDirs[1], remoteFetchedPrefix+plain
	panel := remotePanelRE.FindStringSubmatch(f.Name)
	if panel != nil {
		folder, name = panelRestoreDir, plain
	}
	if err := os.MkdirAll(folder, 0700); err != nil {
		return "", err
	}
	if info, err := os.Lstat(folder); err != nil || !info.IsDir() || !rootOwned(info) || info.Mode().Perm()&0022 != 0 {
		return "", errors.New(folder + " must be a folder owned by root and writable only by root")
	}
	var disk syscall.Statfs_t
	if err := syscall.Statfs(folder, &disk); err != nil {
		return "", err
	}
	if !fetchFits(f.Size, int64(disk.Bavail)*int64(disk.Bsize), sealed) {
		return "", errors.New("not enough free disk space for " + f.Name)
	}
	part, final := filepath.Join(folder, "."+name+".part"), filepath.Join(folder, name)
	defer os.Remove(part)
	if err := dir.copy(clock, f, part); err != nil {
		return "", err
	}
	info, err := os.Lstat(part)
	if err != nil || !info.Mode().IsRegular() || info.Size() != f.Size {
		return "", errors.New(f.Name + " did not arrive whole; try again")
	}
	// The copy has the time of the original; dropOldFetches goes by the time it came here.
	if now := time.Now(); os.Chtimes(part, now, now) != nil {
		return "", errors.New("the time of " + f.Name + " cannot be set")
	}
	if sealed {
		if part, err = remoteOpen(clock, dir, files, f, part, panel != nil, typedKey); err != nil {
			return "", err
		}
		defer os.Remove(part)
		if panel != nil {
			if err := checkPanelStamp(part, panel[1]); err != nil {
				return "", err
			}
		}
	}
	if panel != nil && !sealed && strings.TrimSpace(fingerprint) != "" {
		signature, err := remoteBeside(clock, dir, files, f, part)
		if err != nil {
			return "", err
		}
		defer os.Remove(signature)
		if err := checkPanelSignature(part, f.Name, signature, fingerprint); err != nil {
			return "", err
		}
	}
	// The name is the destination's word: the archive itself must be this panel's, of that account.
	if m := remoteAccountRE.FindStringSubmatch(f.Name); m != nil {
		if _, own := otonoSnapshotArchive(part, m[1]); !own {
			return "", fmt.Errorf("%s is not a backup of %s made by this panel", f.Name, m[1])
		}
		if sealed { // the MAC does not cover the name
			if err := checkAccountStamp(part, m[1], m[2]); err != nil {
				return "", err
			}
		}
	}
	if err := os.Chmod(part, 0600); err != nil {
		return "", err
	}
	return final, renameSynced(part, final)
}

// remoteBeside fetches the .hmac file of f, the MAC or the signature, to its place beside part.
func remoteBeside(clock *copyClock, dir remoteDir, files []remoteFile, f remoteFile, part string) (string, error) {
	i := slices.IndexFunc(files, func(m remoteFile) bool { return m.Name == backupMACPath(f.Name) })
	if i < 0 || files[i].Size > 1024 {
		return "", errors.New(f.Name + " has no .hmac file beside it: whether it was changed cannot be checked")
	}
	path := backupMACPath(part)
	if err := dir.copy(clock, files[i], path); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

// remoteOpen fetches the MAC of the encrypted copy at part and returns the decrypted file.
func remoteOpen(clock *copyClock, dir remoteDir, files []remoteFile, f remoteFile, part string, panel bool, typedKey string) (string, error) {
	key := backupKeyPath
	if panel {
		path, err := writeRecoveryKey(filepath.Dir(part), typedKey)
		if err != nil {
			return "", err
		}
		defer os.Remove(path)
		key = path
	} else if typedKey != "" { // made by another server, or by this one before it was installed again
		path, err := givenBackupKey(filepath.Dir(part), typedKey)
		if err != nil {
			return "", err
		}
		defer os.Remove(path)
		key = path
	} else if !fileExists(key) {
		return "", errors.New("this server has no backup key: restore the panel first, its backup brings the key back")
	}
	mac, err := remoteBeside(clock, dir, files, f, part)
	if err != nil {
		return "", err
	}
	defer os.Remove(mac)
	out := part + ".open"
	if err := openSealed(clock, part, out, key); err != nil {
		if panel {
			return "", fmt.Errorf("%s does not open with this recovery key, or it was changed (%w)", f.Name, err)
		}
		return "", fmt.Errorf("%s: %w. Another server's archive opens after its panel is restored here", f.Name, err)
	}
	return out, nil
}

var backupKeyRE = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)

// givenBackupKey writes the key of the server that made an archive to a file for this fetch. A server
// without a key of its own takes it over: one that was installed again then opens its older archives.
func givenBackupKey(folder, text string) (string, error) {
	text = strings.TrimSpace(text)
	if !backupKeyRE.MatchString(text) {
		return "", errors.New("the panel's copy of the backup key is damaged")
	}
	raw := []byte(text + "\n") // as backupKey writes it: the MAC covers the whole file
	if err := firstBackupKey(raw); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(folder, ".backup-key-")
	if err != nil {
		return "", err
	}
	_, err = f.Write(raw)
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// ownBackupKey gives the panel a copy of the key that this server's archives are encrypted with, and
// since when the server has it: an archive from before that was made with another key.
func ownBackupKey() (map[string]any, error) {
	raw, err := os.ReadFile(backupKeyPath)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"key": strings.TrimSpace(string(raw))}
	if info, err := os.Stat(backupKeyPath); err == nil {
		out["since"] = info.ModTime().Unix() // the file is written once (firstBackupKey)
	}
	return out, nil
}

// remoteDrop removes an archive that remoteFetch brought here, after its restore.
func remoteDrop(payload map[string]any) (map[string]any, error) {
	name := str(payload, "name")
	if bare, ok := strings.CutPrefix(name, remoteFetchedPrefix); !ok || !remoteAccountRE.MatchString(bare) {
		return nil, errors.New("not a fetched archive")
	}
	if err := os.Remove(filepath.Join(migrationDirs[1], name)); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return map[string]any{"removed": true}, nil
}

// backupSSHKey returns root's public SSH key, made when the server has none (a new server): an rsync
// destination without a private key of its own is reached with it.
func backupSSHKey(map[string]any) (map[string]any, error) {
	const key = "/root/.ssh/id_ed25519"
	if !fileExists(key) {
		if err := os.MkdirAll(filepath.Dir(key), 0700); err != nil {
			return nil, err
		}
		if out, err := runFor(time.Minute, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "otono-backup", "-f", key); err != nil {
			return nil, fmt.Errorf("make an SSH key: %s", lastLines(out, 2))
		}
		_, _ = runFor(time.Minute, "restorecon", "-R", filepath.Dir(key))
	}
	raw, err := os.ReadFile(key + ".pub")
	if err != nil {
		return nil, err
	}
	return map[string]any{"publicKey": strings.TrimSpace(string(raw))}, nil
}
