package main

// Safe file access for paths an account user controls. Everything root reads or
// writes inside /home/<user> goes through openSafe, which walks the path one folder
// handle at a time, so a symlink or a swapped folder cannot redirect it.

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// cleanManagedHome accepts only /home/<name> or /home2/<name> and returns the cleaned path.
func cleanManagedHome(home string) (string, error) {
	raw := strings.TrimSpace(home)
	if strings.Contains(raw, "..") {
		return "", errors.New("invalid account home")
	}
	home = strings.ReplaceAll(filepath.Clean(raw), "\\", "/")
	if home == "/home" || home == "/home2" {
		return "", errors.New("invalid account home")
	}
	if !strings.HasPrefix(home, "/home/") && !strings.HasPrefix(home, "/home2/") {
		return "", errors.New("invalid account home")
	}
	if strings.Contains(home, "..") {
		return "", errors.New("invalid account home")
	}
	// Exactly /home/<user> or /home2/<user>: openSafe anchors RESOLVE_BENEATH there.
	if strings.Count(home, "/") != 2 {
		return "", errors.New("invalid account home")
	}
	return home, nil
}

// homeSplit returns the account home (/home/<x> or /home2/<x>) holding path and the
// path relative to it, or ok false for a path outside account homes.
func homeSplit(path string) (home, rel string, ok bool) {
	parts := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 3)
	if len(parts) < 2 || (parts[0] != "home" && parts[0] != "home2") || parts[1] == "" {
		return "", "", false
	}
	rel = "."
	if len(parts) == 3 && parts[2] != "" {
		rel = parts[2]
	}
	return "/" + parts[0] + "/" + parts[1], rel, true
}

// openSafe opens an absolute path without letting an account user redirect it.
//
// Inside an account home, the home is opened first (its parents belong to root), then
// the path is walked one component at a time with openat(O_NOFOLLOW) on the folder
// handle already held. Symlinks met on the way are resolved here: relative ones and
// absolute ones into the same home are followed, anything that leads outside the home
// is refused. Every step uses a handle, so swapping a folder for a symlink mid-request
// cannot redirect the open. (openat2 RESOLVE_BENEATH would do this in the kernel, but
// systemd's RestrictSUIDSGID seccomp filter answers openat2 with ENOSYS.)
//
// Files are never opened through a final symlink; folders may be. Elsewhere
// (root-owned trees) only a final symlink is refused.
func openSafe(path string, flags int, mode uint32) (*os.File, error) {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		return nil, errors.New("path must be absolute: " + path)
	}
	isDir := flags&unix.O_DIRECTORY != 0
	if !isDir {
		flags |= unix.O_NOFOLLOW
	}
	flags |= unix.O_CLOEXEC
	fail := func(err error) (*os.File, error) { return nil, &os.PathError{Op: "open", Path: path, Err: err} }
	home, rel, inHome := homeSplit(path)
	if !inHome {
		fd, err := openatRetry(unix.AT_FDCWD, path, flags, mode)
		if err != nil {
			return fail(err)
		}
		return os.NewFile(uintptr(fd), path), nil
	}
	homefd, err := unix.Open(home, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: home, Err: err}
	}
	stack := []int{homefd} // stack[0] is the home; each entry is a folder below the previous
	defer func() {
		for _, fd := range stack {
			unix.Close(fd)
		}
	}()
	parts := strings.Split(rel, "/")
	links := 0
	for len(parts) > 0 {
		name := parts[0]
		parts = parts[1:]
		if name == "" || name == "." {
			if len(parts) > 0 {
				continue
			}
			name = "." // the path is a folder already on the stack
		}
		if name == ".." {
			if len(stack) == 1 {
				return fail(errors.New("path leads outside the account home"))
			}
			unix.Close(stack[len(stack)-1])
			stack = stack[:len(stack)-1]
			if len(parts) == 0 {
				parts = []string{"."}
			}
			continue
		}
		cur := stack[len(stack)-1]
		last := len(parts) == 0
		var fd int
		if last {
			fd, err = openatRetry(cur, name, flags|unix.O_NOFOLLOW, mode)
		} else {
			fd, err = unix.Openat(cur, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		if err == unix.ELOOP || err == unix.ENOTDIR {
			// A symlink: follow it here for folders, keeping the walk inside the home.
			target, linkErr := readlinkat(cur, name)
			if linkErr != nil || (last && !isDir) {
				if linkErr == nil {
					return fail(errors.New("refusing to follow a symlink"))
				}
				return fail(err)
			}
			if links++; links > 40 {
				return fail(unix.ELOOP)
			}
			if strings.HasPrefix(target, "/") {
				clean := filepath.Clean(target)
				if clean != home && !strings.HasPrefix(clean, home+"/") {
					return fail(errors.New("path leads outside the account home"))
				}
				for _, fd := range stack[1:] {
					unix.Close(fd)
				}
				stack = stack[:1]
				target = strings.TrimPrefix(strings.TrimPrefix(clean, home), "/")
			}
			parts = append(strings.Split(target, "/"), parts...)
			continue
		}
		if err != nil {
			return fail(err)
		}
		if last {
			return os.NewFile(uintptr(fd), path), nil
		}
		stack = append(stack, fd)
	}
	return fail(errors.New("empty path"))
}

// openatRetry is openat with EINTR retried, and EAGAIN (a lease another process holds)
// retried briefly only.
func openatRetry(dirfd int, name string, flags int, mode uint32) (int, error) {
	for attempt := 0; ; attempt++ {
		fd, err := unix.Openat(dirfd, name, flags, mode)
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN && attempt < 3 {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		return fd, err
	}
}

// readlinkat reads the target of the symlink name inside the folder dirfd.
func readlinkat(dirfd int, name string) (string, error) {
	buf := make([]byte, 4096)
	n, err := unix.Readlinkat(dirfd, name, buf)
	if err != nil {
		return "", err
	}
	if n >= len(buf) {
		return "", unix.ENAMETOOLONG
	}
	return string(buf[:n]), nil
}

// openRegular opens a regular file for reading through openSafe; O_NONBLOCK keeps a
// FIFO from blocking the agent.
func openRegular(path string) (*os.File, os.FileInfo, error) {
	file, err := openSafe(path, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		file.Close()
		return nil, nil, errors.New("not a regular file: " + path)
	}
	return file, info, nil
}

// readNoFollow reads a regular file through openSafe. A missing file gives nil, nil.
// Files inside an account home are capped at maxUserFileRead.
func readNoFollow(path string) ([]byte, error) {
	file, _, err := openRegular(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	// A user could make .htaccess or .htpasswd a huge sparse file: cap what root loads.
	if _, _, inHome := homeSplit(filepath.Clean(path)); inHome {
		raw, err := io.ReadAll(io.LimitReader(file, maxUserFileRead+1))
		if err == nil && len(raw) > maxUserFileRead {
			return nil, errors.New("file too large: " + path)
		}
		return raw, err
	}
	return io.ReadAll(file)
}

// maxUserFileRead caps what root loads from a file the user owns.
const maxUserFileRead = 8 << 20

// writeNoFollow replaces path with content (the old file's mode, else 0644; owned by
// uid:gid when uid >= 0). The folder is opened once through openSafe; the temp file and
// the rename are relative to that handle, so swapping a parent folder for a symlink
// cannot redirect them.
func writeNoFollow(path string, content []byte, uid, gid int) error {
	path = filepath.Clean(path)
	dir, err := openSafe(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	dirfd, base := int(dir.Fd()), filepath.Base(path)
	var st unix.Stat_t
	perm := uint32(0644)
	if err := unix.Fstatat(dirfd, base, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return errors.New("refusing to replace symlink: " + path)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			return errors.New("not a regular file: " + path)
		}
		perm = st.Mode & 0777 // an edited script keeps its exec bit, a private file stays private
	} else if err != unix.ENOENT {
		return err
	}
	suffix, err := randomSecret()
	if err != nil {
		return err
	}
	name := ".otono-tmp-" + suffix[:16]
	fd, err := unix.Openat(dirfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	temp := os.NewFile(uintptr(fd), name)
	ok := false
	defer func() {
		if !ok {
			_ = unix.Unlinkat(dirfd, name, 0)
		}
	}()
	if _, err := temp.Write(content); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Chmod(os.FileMode(perm)); err != nil {
		temp.Close()
		return err
	}
	if uid >= 0 {
		if err := temp.Chown(uid, gid); err != nil {
			temp.Close()
			return err
		}
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := unix.Renameat(dirfd, name, dirfd, base); err != nil {
		return err
	}
	ok = true
	return nil
}

// removeNoFollow deletes path if it is a regular file, relative to its folder opened
// through openSafe (a swapped parent folder cannot point the unlink elsewhere).
func removeNoFollow(path string) error {
	path = filepath.Clean(path)
	dir, err := openSafe(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	var st unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), filepath.Base(path), &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if err == unix.ENOENT {
			return nil
		}
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil
	}
	return unix.Unlinkat(int(dir.Fd()), filepath.Base(path), 0)
}
