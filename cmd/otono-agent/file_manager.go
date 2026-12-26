package main

// File manager operations for one account (file.* ops). fileSafe checks the path first.
// Reads and uploads run as root through openSafe (safe_paths.go); everything that walks,
// moves, copies, deletes or unpacks runs as the account user (fileUserCmd).

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// fileOwner returns the uid and gid of username, or -1, -1 if the user does not exist.
func fileOwner(username string) (int, int) {
	u, err := user.Lookup(username)
	if err != nil {
		return -1, -1
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return uid, gid
}

// fileSafe validates the account and resolves payload["path"] inside its home. It returns
// the home, the absolute path, and the user's uid and gid. The symlink check here is a
// first filter only: the user can swap a folder afterwards, so callers must still use
// openSafe or run as the user.
func fileSafe(payload map[string]any) (string, string, int, int, error) {
	username := str(payload, "username")
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if !usernameRE.MatchString(username) || err != nil || panelUserHome(username, home) != nil { // the home is this user's
		return "", "", -1, -1, errors.New("invalid account")
	}
	rel := strings.TrimSpace(str(payload, "path"))
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" {
		rel = "."
	}
	abs := filepath.Join(home, filepath.Clean(rel))
	if abs != home && !strings.HasPrefix(abs, home+string(os.PathSeparator)) {
		return "", "", -1, -1, errors.New("path escapes account home")
	}
	check := abs
	for {
		if _, err := os.Lstat(check); err == nil {
			break
		}
		parent := filepath.Dir(check)
		if parent == check {
			return "", "", -1, -1, errors.New("invalid path")
		}
		check = parent
	}
	real, err := filepath.EvalSymlinks(check)
	if err != nil {
		return "", "", -1, -1, err
	}
	real = filepath.Clean(real)
	if real != home && !strings.HasPrefix(real, home+string(os.PathSeparator)) {
		return "", "", -1, -1, errors.New("path escapes account home via symlink")
	}
	uid, gid := fileOwner(username)
	if uid < 0 {
		return "", "", -1, -1, errors.New("account user not found")
	}
	return home, abs, uid, gid, nil
}

// fileList lists one folder (at most 20000 entries), folders first.
func fileList(payload map[string]any) (map[string]any, error) {
	home, abs, _, _, err := fileSafe(payload)
	if err != nil {
		return nil, err
	}
	dir, err := openSafe(abs, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(20000)
	if err != nil && err != io.EOF {
		return nil, err
	}
	items := []map[string]any{}
	for _, name := range names {
		// Stat relative to the open folder: a path lstat could be redirected by a swap.
		var st unix.Stat_t
		if unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			continue
		}
		kind := "file"
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			kind = "dir"
		case unix.S_IFLNK:
			kind = "symlink"
		}
		rel, _ := filepath.Rel(home, filepath.Join(abs, name))
		items = append(items, map[string]any{"name": name, "path": rel, "type": kind, "size": st.Size, "mode": fmt.Sprintf("%04o", st.Mode&0777), "modified": time.Unix(st.Mtim.Unix())})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i]["type"] != items[j]["type"] {
			return items[i]["type"] == "dir"
		}
		return fmt.Sprint(items[i]["name"]) < fmt.Sprint(items[j]["name"])
	})
	rel, _ := filepath.Rel(home, abs)
	return map[string]any{"path": rel, "items": items}, nil
}

// fileRead returns a file of up to 2 MB, base64 encoded, for the editor.
func fileRead(payload map[string]any) (map[string]any, error) {
	_, abs, _, _, err := fileSafe(payload)
	if err != nil {
		return nil, err
	}
	file, info, err := openRegular(abs)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if info.Size() > 2*1024*1024 {
		return nil, errors.New("file exceeds 2 MB editor limit")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 2*1024*1024+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > 2*1024*1024 {
		return nil, errors.New("file exceeds 2 MB editor limit")
	}
	return map[string]any{"content": base64.StdEncoding.EncodeToString(raw), "size": len(raw)}, nil
}

// fileWrite replaces a file with base64 content of up to 10 MB and gives it to the account user.
func fileWrite(payload map[string]any) (map[string]any, error) {
	home, abs, uid, gid, err := fileSafe(payload)
	if err != nil {
		return nil, err
	}
	if abs == str(payload, "homeDir") {
		return nil, errors.New("cannot overwrite account home")
	}
	raw, err := base64.StdEncoding.DecodeString(str(payload, "content"))
	if err != nil {
		return nil, errors.New("invalid content")
	}
	if len(raw) > 10*1024*1024 {
		return nil, errors.New("file exceeds 10 MB upload limit")
	}
	if info, err := os.Lstat(abs); err == nil && info.IsDir() {
		return nil, errors.New("is a directory")
	} else if err == nil && boolValue(payload, "create") {
		return nil, errors.New("a file of that name already exists") // New file must not replace one
	}
	if err := mkdirOwned(str(payload, "username"), home, filepath.Dir(abs)); err != nil {
		return nil, err
	}
	if err := writeNoFollow(abs, raw, uid, gid); err != nil {
		return nil, err
	}
	return map[string]any{"written": len(raw)}, nil
}

// fileMkdir creates a folder and its missing parents as the account user.
func fileMkdir(payload map[string]any) (map[string]any, error) {
	home, abs, _, _, err := fileSafe(payload)
	if err != nil {
		return nil, err
	}
	if err := mkdirOwned(str(payload, "username"), home, abs); err != nil {
		return nil, err
	}
	return map[string]any{"created": true}, nil
}

// mkdirOwned creates the missing folders of dir as the user (0755): root never creates
// or chmods anything in a tree the user can change under it.
func mkdirOwned(username, home, dir string) error {
	if info, err := os.Lstat(dir); err == nil {
		if !info.IsDir() {
			return errors.New("not a folder: " + filepath.Base(dir))
		}
		return nil
	}
	if out, err := userRun(username, home, 30*time.Second, "", nil, "/usr/bin/mkdir", "-p", "--", dir); err != nil {
		return fmt.Errorf("folder: %s", lastLines(out, 2))
	}
	return nil
}

// fileDelete removes a file or folder as the account user, or moves it to ~/.trash when the trash is on.
func fileDelete(payload map[string]any) (map[string]any, error) {
	home, abs, _, _, err := fileSafe(payload)
	if err != nil {
		return nil, err
	}
	if abs == home {
		return nil, errors.New("cannot delete account home")
	}
	// Tweak setting: deleted files wait in ~/.trash for this many days (0: delete at once).
	days := intValue(payload, "trashDays", 0)
	if !boolValue(payload, "temp") { // a panel temp file says nothing about the setting
		rememberTrashDays(days)
	}
	trash := filepath.Join(home, ".trash")
	// A name that the time prefix would make too long is deleted at once.
	if days > 0 && abs != trash && !strings.HasPrefix(abs, trash+"/") && len(filepath.Base(abs)) <= 200 {
		if err := mkdirOwned(str(payload, "username"), home, trash); err != nil {
			return nil, err
		}
		// The time prefix is the deletion time the purge goes by (mv keeps the file's own mtime).
		dest := filepath.Join(trash, time.Now().UTC().Format(trashStamp)+"-"+filepath.Base(abs))
		if err := fileUserCmd(payload, home, 5*time.Minute, "delete", "/usr/bin/mv", "-T", "--", abs, dest); err != nil {
			return nil, err
		}
		return map[string]any{"deleted": true, "trash": strings.TrimPrefix(dest, home+"/")}, nil
	}
	if err := fileUserCmd(payload, home, 5*time.Minute, "delete", "/usr/bin/rm", "-rf", "--", abs); err != nil {
		return nil, err
	}
	return map[string]any{"deleted": true}, nil
}

const (
	trashStamp    = "20060102-150405.000000"
	trashDaysFile = "/var/lib/otono/trash-days"
)

// rememberTrashDays keeps the last value the panel sent, for the hourly purge.
// shortcut: a changed setting reaches the agent with the next File Manager delete; push it on save if that lag matters.
func rememberTrashDays(days int) {
	if days < 0 || days > 365 {
		return
	}
	if raw, err := os.ReadFile(trashDaysFile); err == nil && strings.TrimSpace(string(raw)) == strconv.Itoa(days) {
		return
	}
	_ = writeFileAtomic(trashDaysFile, []byte(strconv.Itoa(days)+"\n"), 0600)
}

// trashPurge removes trash entries older than the configured days from every account home,
// as the account user (a home's .trash is the user's to change under us).
func trashPurge() {
	fmDownloadSweep()
	raw, err := os.ReadFile(trashDaysFile)
	if err != nil {
		return
	}
	days, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	if days <= 0 {
		return
	} // off: what is in a trash folder stays until the user empties it
	cutoff := time.Now().UTC().AddDate(0, 0, -days)
	dirs, _ := filepath.Glob("/home/*/.trash")
	more, _ := filepath.Glob("/home2/*/.trash")
	for _, trash := range append(dirs, more...) {
		info, err := os.Lstat(trash)
		if err != nil || !info.IsDir() {
			continue
		}
		home := filepath.Dir(trash)
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		// Only an account user's own trash, run as that user: the home's owner can rename
		// another user's directory to .trash, so the directory's owner alone proves nothing.
		owner, err := user.LookupId(strconv.Itoa(int(st.Uid)))
		if err != nil || st.Uid < 1000 || !usernameRE.MatchString(owner.Username) || filepath.Clean(owner.HomeDir) != home {
			continue
		}
		entries, _ := os.ReadDir(trash)
		due := []string{}
		for _, e := range entries {
			name := e.Name()
			if len(name) <= len(trashStamp) {
				continue
			}
			at, err := time.Parse(trashStamp, name[:len(trashStamp)])
			if err != nil || at.After(cutoff) {
				continue
			} // not put there by delete, or not due
			due = append(due, filepath.Join(trash, name))
		}
		for len(due) > 0 { // one rm per 500 entries, not one per entry
			n := min(len(due), 500)
			if out, err := userRun(owner.Username, home, 10*time.Minute, "", nil, append([]string{"/usr/bin/rm", "-rf", "--"}, due[:n]...)...); err != nil {
				log.Printf("trash purge %s: %s", trash, lastLines(out, 1))
			}
			due = due[n:]
		}
	}
}

// fileUserCmd runs a file manager command as the account user: root never walks,
// moves, copies or unpacks inside a tree the user can change under it.
func fileUserCmd(payload map[string]any, home string, timeout time.Duration, label string, args ...string) error {
	if out, err := userRun(str(payload, "username"), home, timeout, "", nil, args...); err != nil {
		return fmt.Errorf("%s: %s", label, lastLines(out, 3))
	}
	return nil
}

// fileRename moves path to destination (relative to the home) as the account user.
// mv -T never moves into an existing folder.
func fileRename(payload map[string]any) (map[string]any, error) {
	home, abs, _, _, err := fileSafe(payload)
	if err != nil {
		return nil, err
	}
	destination := str(payload, "destination")
	if destination == "" {
		return nil, errors.New("destination required")
	}
	if strings.HasPrefix(destination, "/") || strings.Contains(destination, "..") {
		return nil, errors.New("invalid destination")
	}
	target := filepath.Join(home, filepath.Clean(destination))
	if target != home && !strings.HasPrefix(target, home+string(os.PathSeparator)) {
		return nil, errors.New("destination escapes home")
	}
	if abs == home || target == home {
		return nil, errors.New("cannot move the account home")
	}
	// mv -T would replace an existing file of that name without asking.
	if _, err := os.Lstat(target); err == nil {
		return nil, errors.New("a file or folder of that name already exists")
	}
	if err := mkdirOwned(str(payload, "username"), home, filepath.Dir(target)); err != nil {
		return nil, err
	}
	if err := fileUserCmd(payload, home, 5*time.Minute, "rename", "/usr/bin/mv", "-T", "--", abs, target); err != nil {
		return nil, err
	}
	webLabelMoved(str(payload, "username"), home, target)
	return map[string]any{"renamed": true, "path": strings.TrimPrefix(target, home+"/")}, nil
}

// fileCopy copies path to destination (relative to the home) as the account user.
func fileCopy(payload map[string]any) (map[string]any, error) {
	home, abs, _, _, err := fileSafe(payload)
	if err != nil {
		return nil, err
	}
	destination := str(payload, "destination")
	if destination == "" || strings.HasPrefix(destination, "/") || strings.Contains(destination, "..") {
		return nil, errors.New("invalid destination")
	}
	target := filepath.Join(home, filepath.Clean(destination))
	if target != home && !strings.HasPrefix(target, home+string(os.PathSeparator)) {
		return nil, errors.New("destination escapes home")
	}
	if abs == home {
		return nil, errors.New("cannot copy the account home")
	}
	// cp would overwrite a file, or nest into a folder, of that name: refuse instead.
	if _, err := os.Lstat(target); err == nil {
		return nil, errors.New("a file or folder of that name already exists")
	}
	if target == abs || strings.HasPrefix(target, abs+string(os.PathSeparator)) {
		return nil, errors.New("cannot copy a folder into itself")
	}
	if err := fileUserCmd(payload, home, 10*time.Minute, "copy", "/usr/bin/cp", "-a", "-T", "--", abs, target); err != nil {
		return nil, err
	}
	webLabelMoved(str(payload, "username"), home, target)
	return map[string]any{"copied": true}, nil
}

// fileChmod sets the permission bits (octal, at most 0777) as the account user.
func fileChmod(payload map[string]any) (map[string]any, error) {
	home, abs, _, _, err := fileSafe(payload)
	if err != nil {
		return nil, err
	}
	if abs == home {
		// The home's 0710 and its ACLs are what keep other accounts out (isolation).
		return nil, errors.New("the home folder's mode is managed by the panel")
	}
	modeText := str(payload, "mode")
	parsed, err := strconv.ParseUint(modeText, 8, 32)
	if err != nil || parsed > 0777 {
		return nil, errors.New("invalid mode")
	}
	if err := fileUserCmd(payload, home, time.Minute, "chmod", "/usr/bin/chmod", fmt.Sprintf("%04o", parsed), "--", abs); err != nil {
		return nil, err
	}
	return map[string]any{"mode": fmt.Sprintf("%04o", parsed)}, nil
}

// fileArchive packs path, or every entry of paths (all in one folder), into a new .zip or
// .tar.gz in the folder destination (default: the home root), as the account user through
// the fm-archive helper (file_archive.go). An existing file of that name is refused.
func fileArchive(payload map[string]any) (map[string]any, error) {
	home, _, _, _, err := fileSafe(payload)
	if err != nil {
		return nil, err
	}
	rels := []string{}
	if list, ok := payload["paths"].([]any); ok {
		for _, item := range list {
			if text, ok := item.(string); ok {
				rels = append(rels, text)
			}
		}
	}
	if len(rels) == 0 {
		rels = []string{str(payload, "path")}
	}
	if len(rels) > 1000 {
		return nil, errors.New("too many items")
	}
	format := str(payload, "format")
	if format == "" {
		format = "tar.gz"
	}
	if format != "zip" && format != "tar.gz" {
		return nil, errors.New("format must be zip or tar.gz")
	}
	parent, sources, names := "", []string{}, []string{}
	for _, rel := range rels {
		_, abs, _, _, err := fileSafe(map[string]any{"username": payload["username"], "homeDir": payload["homeDir"], "path": rel})
		if err != nil {
			return nil, err
		}
		if abs == home {
			return nil, errors.New("cannot archive account home")
		}
		if parent == "" {
			parent = filepath.Dir(abs)
		} else if filepath.Dir(abs) != parent {
			return nil, errors.New("items to archive must be in one folder")
		}
		sources, names = append(sources, abs), append(names, filepath.Base(abs))
	}
	dest := home
	if d := str(payload, "destination"); d != "" {
		_, dest, _, _, err = fileSafe(map[string]any{"username": payload["username"], "homeDir": payload["homeDir"], "path": d})
		if err != nil {
			return nil, err
		}
	}
	name := strings.TrimSpace(str(payload, "name"))
	if name == "" {
		name = names[0]
		if len(names) > 1 {
			name = "archive"
		}
		name += "." + format
	}
	if name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00\n") || len(name) > 255 {
		return nil, errors.New("invalid archive name")
	}
	target := filepath.Join(dest, name)
	for _, src := range sources {
		if target == src || strings.HasPrefix(target, src+string(os.PathSeparator)) {
			return nil, errors.New("archive cannot be inside its source")
		}
	}
	if err := mkdirOwned(str(payload, "username"), home, dest); err != nil {
		return nil, err
	}
	// shortcut: 10 minutes, the API's agent call deadline; queue a job for very large folders.
	args := append([]string{fmAgentBinary, "fm-archive", "create", format, target, parent}, names...)
	out, err := userRun(str(payload, "username"), home, 10*time.Minute, "", nil, args...)
	if err != nil {
		return nil, fmt.Errorf("archive: %s", lastLines(out, 3))
	}
	size := int64(0)
	if info, err := os.Lstat(target); err == nil {
		size = info.Size()
	}
	skipped, _ := strconv.Atoi(strings.TrimSpace(out))
	return map[string]any{"path": strings.TrimPrefix(target, home+"/"), "size": size, "skipped": skipped}, nil
}

// fileExtract unpacks a .zip, .tar, .tar.gz/.tgz, .tar.bz2, .gz or .bz2 into the folder
// destination (default: the archive's own folder), as the account user through the
// fm-archive helper, which refuses entries that leave the folder and links.
func fileExtract(payload map[string]any) (map[string]any, error) {
	home, abs, _, _, err := fileSafe(payload)
	if err != nil {
		return nil, err
	}
	if info, err := os.Lstat(abs); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("archive file not found")
	}
	if fmArchiveKind(filepath.Base(abs)) == "" {
		return nil, errors.New("unsupported archive type: use .zip, .tar, .tar.gz, .tgz, .tar.bz2, .gz or .bz2")
	}
	destination := filepath.Dir(abs)
	if target := str(payload, "destination"); target != "" {
		_, destination, _, _, err = fileSafe(map[string]any{"username": payload["username"], "homeDir": payload["homeDir"], "path": target})
		if err != nil {
			return nil, err
		}
	}
	if err := mkdirOwned(str(payload, "username"), home, destination); err != nil {
		return nil, err
	}
	if err := fileUserCmd(payload, home, 10*time.Minute, "extract", fmAgentBinary, "fm-archive", "extract", abs, destination); err != nil {
		return nil, err
	}
	return map[string]any{"extracted": true, "path": strings.TrimPrefix(strings.TrimPrefix(destination, home), "/")}, nil
}
