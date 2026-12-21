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
	remoteAccountRE = regexp.MustCompile(`^cpmove-([a-z][a-z0-9_]{0,31})-(\d{8}T\d{6}Z)\.tar(?:\.gz)?$`)
	remotePanelRE   = regexp.MustCompile(`^otono-panel-(\d{8}T\d{6}Z)\.tar$`)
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
	copy func(f remoteFile, to string) error
}

// copyFor runs a copy that can write no file larger than the listed one: a destination that keeps
// sending would fill the disk. 1 MB at least, for the program's own small files.
func copyFor(size int64, name string, args ...string) (string, error) {
	return runFor(5*time.Hour, "prlimit", append([]string{fmt.Sprintf("--fsize=%d", max(size, 1<<20)), name}, args...)...)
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
		copy: func(f remoteFile, to string) error {
			if out, err := copyFor(f.Size, "rsync", "-t", "--timeout=300", "-e", shell, folder+f.Name, to); err != nil {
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
		copy: func(f remoteFile, to string) error {
			if out, err := copyFor(f.Size, "rclone", args("copyto", strings.TrimSuffix(remote, "/")+"/"+f.Name, to)...); err != nil {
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
			path, err := remoteFetch(dir, f)
			if err != nil {
				return nil, err
			}
			return map[string]any{"path": path}, nil
		}
	}
	return nil, errors.New(name + " is no longer at the destination")
}

// remoteBackups sorts a listing into panel copies and account archives, newest first. other counts
// what this page cannot restore: encrypted archives carry no account name.
func remoteBackups(files []remoteFile) map[string]any {
	panel, accounts := []map[string]any{}, []map[string]any{}
	exists := map[string]bool{}
	encrypted, other := 0, 0
	for _, f := range files {
		if m := remotePanelRE.FindStringSubmatch(f.Name); m != nil {
			panel = append(panel, map[string]any{"name": f.Name, "stamp": m[1], "sizeBytes": f.Size})
		} else if m := remoteAccountRE.FindStringSubmatch(f.Name); m != nil {
			if _, known := exists[m[1]]; !known {
				exists[m[1]] = linuxUserExists(m[1])
			}
			accounts = append(accounts, map[string]any{"name": f.Name, "username": m[1], "stamp": m[2], "sizeBytes": f.Size, "userExists": exists[m[1]]})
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

// remoteFetch copies one file to this server: a panel copy into panelRestoreDir, an account archive
// where a restore reads archives. The name appears only when the file is whole.
func remoteFetch(dir remoteDir, f remoteFile) (string, error) {
	folder, name := migrationDirs[1], remoteFetchedPrefix+f.Name
	if remotePanelRE.MatchString(f.Name) {
		folder, name = panelRestoreDir, f.Name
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
	if int64(disk.Bavail)*int64(disk.Bsize)-1<<30 < f.Size {
		return "", errors.New("not enough free disk space for " + f.Name)
	}
	part, final := filepath.Join(folder, "."+name+".part"), filepath.Join(folder, name)
	defer os.Remove(part)
	if err := dir.copy(f, part); err != nil {
		return "", err
	}
	info, err := os.Lstat(part)
	if err != nil || !info.Mode().IsRegular() || info.Size() != f.Size {
		return "", errors.New(f.Name + " did not arrive whole; try again")
	}
	// The name is the destination's word: the archive itself must be this panel's, of that account.
	if m := remoteAccountRE.FindStringSubmatch(f.Name); m != nil {
		if _, own := otonoSnapshotArchive(part, m[1]); !own {
			return "", fmt.Errorf("%s is not a backup of %s made by this panel", f.Name, m[1])
		}
	}
	if err := os.Chmod(part, 0600); err != nil {
		return "", err
	}
	return final, os.Rename(part, final)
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
