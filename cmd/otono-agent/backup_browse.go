package main

// Restore by date in the account area: browse one folder of a stored account backup and
// list its database dumps (op backup.browse); backupAccountRestore then restores only the
// chosen paths and databases. Root reads the backup; nothing is written here.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// backupRel cleans a path below the home as the account sends it ("" is the home itself).
// Absolute paths, . and .. parts are refused.
func backupRel(p string) (string, bool) {
	p = strings.Trim(strings.TrimSpace(p), "/")
	if p == "" {
		return "", true
	}
	if len(p) > 1024 || strings.ContainsAny(p, "\x00\n") {
		return "", false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
	}
	return p, true
}

// accountBackupPath checks that path is one of username's snapshot folders.
func accountBackupPath(username, path string) (string, error) {
	path = filepath.Clean(path)
	if !usernameRE.MatchString(username) || filepath.Dir(path) != filepath.Join("/var/backups/otono/snapshots", username) {
		return "", errors.New("backup path is not this account's")
	}
	if info, err := os.Lstat(path); err != nil || !info.IsDir() {
		return "", errors.New("backup not found")
	}
	return path, nil
}

// backupBrowse lists the folder dir of the home in a stored backup: names, types, sizes,
// modes and times, folders first. Only what the account could read itself is shown (its
// own entries or ones readable by everyone), as a restore would give it. With dir "" it
// also lists the database dumps in the backup.
func backupBrowse(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	path, err := accountBackupPath(username, str(payload, "path"))
	if err != nil {
		return nil, err
	}
	rel, ok := backupRel(str(payload, "dir"))
	if !ok {
		return nil, errors.New("invalid folder")
	}
	_, uid, err := panelUser(username)
	if err != nil {
		return nil, err
	}
	var items []map[string]any
	if ref, isRestic := readResticRef(path); isRestic {
		items, err = resticBrowse(username, ref.Snapshot, filepath.Join(ref.Home, rel), uid)
	} else {
		if fileExists(filepath.Join(path, resticMarker)) {
			return nil, errors.New("the backup's homedir.restic cannot be read")
		}
		items, err = folderBrowse(filepath.Join(path, "homedir"), rel, uid)
	}
	if err != nil {
		return nil, err
	}
	databases := []string{}
	if rel == "" {
		databases = backupDumpNames(username, path)
	}
	sort.Slice(items, func(i, j int) bool {
		if di, dj := items[i]["type"] == "dir", items[j]["type"] == "dir"; di != dj {
			return di
		}
		return items[i]["name"].(string) < items[j]["name"].(string)
	})
	if items == nil {
		items = []map[string]any{}
	}
	return map[string]any{"dir": rel, "items": items, "databases": databases, "truncated": len(items) >= browseLimit}, nil
}

var browseBusy sync.Map

// browseLimit caps one listing; past it the result says truncated.
const browseLimit = 5000

// browseKeep: the entries a restore gives the account (resticKeep's rule).
func browseKeep(owner uint32, mode fs.FileMode, uid int) bool {
	return uid < 0 || int(owner) == uid || mode.Perm()&0o004 != 0
}

// folderBrowse lists rel below root (an rsync snapshot's homedir). Every part of rel is
// opened without following links (openDirNoFollow), so a link in the backup leads nowhere.
func folderBrowse(root, rel string, uid int) ([]map[string]any, error) {
	var dir *os.File
	var err error
	if rel == "" {
		if info, lerr := os.Lstat(root); lerr != nil || !info.IsDir() {
			return nil, errors.New("the backup has no home folder")
		}
		dir, err = os.Open(root)
	} else {
		dir, err = openDirNoFollow(root, filepath.Join(root, rel))
	}
	if err != nil {
		return nil, errors.New("folder not found in the backup")
	}
	defer dir.Close()
	infos, err := dir.Readdir(browseLimit) // lstat: links are listed, not followed
	if err != nil && len(infos) == 0 && err != io.EOF {
		return nil, err
	}
	var items []map[string]any
	for _, info := range infos {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !browseKeep(st.Uid, info.Mode(), uid) {
			continue
		}
		items = append(items, browseItem(info.Name(), info.Mode(), info.Size(), info.ModTime()))
	}
	return items, nil
}

func browseItem(name string, mode fs.FileMode, size int64, modified time.Time) map[string]any {
	kind := "file"
	switch {
	case mode.IsDir():
		kind = "dir"
	case mode&fs.ModeSymlink != 0:
		kind = "link"
	case !mode.IsRegular():
		kind = "other"
	}
	return map[string]any{"name": name, "type": kind, "size": size, "mode": fmt.Sprintf("%04o", mode.Perm()), "modified": modified.UTC()}
}

// resticBrowse lists the direct children of dir in restic snapshot id (restic ls is not
// recursive without --recursive). uid -1 keeps every entry (root's own stage).
func resticBrowse(username, id, dir string, uid int) ([]map[string]any, error) {
	if !resticIDRE.MatchString(id) {
		return nil, errors.New("invalid snapshot")
	}
	// One listing at a time per account: each holds restic's shared lock, and a tenant
	// looping the browser must not starve the retention's prune.
	if _, busy := browseBusy.LoadOrStore(username, true); busy {
		return nil, errors.New("another listing of this backup is running; try again")
	}
	defer browseBusy.Delete(username)
	// No resticLock: ls only reads (restic takes its own shared lock), and a backup of
	// the account holding resticLock for hours must not hang the browser.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "restic", resticNoPassword, "ls", "--json", id, dir)
	cmd.Env = resticEnv(username)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr := &cappedBuffer{limit: 4096}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var items []map[string]any
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() && len(items) < browseLimit {
		var node struct {
			Type, Name, Path string
			UID              uint32      `json:"uid"`
			Mode             fs.FileMode `json:"mode"`
			Size             int64       `json:"size"`
			Mtime            time.Time   `json:"mtime"`
			StructType       string      `json:"struct_type"`
		}
		if json.Unmarshal(scanner.Bytes(), &node) != nil || node.StructType != "node" || filepath.Dir(node.Path) != filepath.Clean(dir) {
			continue
		}
		if node.Name == "" || strings.Contains(node.Name, "/") || !browseKeep(node.UID, node.Mode, uid) {
			continue
		}
		mode := node.Mode.Perm()
		switch node.Type {
		case "dir":
			mode |= fs.ModeDir
		case "symlink":
			mode |= fs.ModeSymlink
		case "file":
		default:
			mode |= fs.ModeIrregular
		}
		items = append(items, browseItem(node.Name, mode, node.Size, node.Mtime))
	}
	_, _ = io.Copy(io.Discard, stdout) // let restic finish past the 5000 kept
	if err := cmd.Wait(); err != nil && len(items) == 0 {
		return nil, fmt.Errorf("folder not found in the backup: %s", lastLines(strings.TrimSpace(stderr.String()), 1))
	}
	return items, nil
}
