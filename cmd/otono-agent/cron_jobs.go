package main

// Cron jobs of an account: the panel edits /var/spool/cron/<user> line by line.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

var cronSpecials = map[string]bool{"@reboot": true, "@yearly": true, "@annually": true, "@monthly": true, "@weekly": true, "@daily": true, "@midnight": true, "@hourly": true}

// cronPath returns the crontab file of username.
func cronPath(username string) (string, error) {
	if !usernameRE.MatchString(username) {
		return "", errors.New("invalid username")
	}
	// Never root's or a service's crontab: a line there is a command of that user.
	if account, err := user.Lookup(username); err == nil {
		if uid, err := strconv.Atoi(account.Uid); err != nil || uid < 1000 || uid > 60000 { // 65534: nobody
			return "", errors.New("not a panel account")
		}
	}
	return filepath.Join("/var/spool/cron", username), nil
}

// validCronLine accepts five schedule fields or an @special, followed by a command.
func validCronLine(line string) bool {
	line = strings.TrimSpace(line)
	if line == "" || strings.ContainsAny(line, "\r\n") {
		return false
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return false
	}
	if strings.HasPrefix(fields[0], "@") {
		if !cronSpecials[fields[0]] {
			return false
		}
		command := strings.TrimSpace(strings.TrimPrefix(line, fields[0]))
		return command != ""
	}
	if len(fields) < 6 {
		return false
	}
	for _, field := range fields[:5] {
		if strings.Trim(field, "0123456789*/,-") != "" {
			return false
		}
	}
	return strings.TrimSpace(strings.Join(fields[5:], " ")) != ""
}

// cronList returns the crontab lines with their 1-based line numbers.
func cronList(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	path, err := cronPath(username)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	lines := []map[string]any{}
	if err == nil {
		for i, line := range strings.Split(string(raw), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			lines = append(lines, map[string]any{"index": i + 1, "line": line})
		}
	}
	return map[string]any{"path": path, "lines": lines}, nil
}

// cronAdd appends one line to the crontab.
func cronAdd(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	line := strings.TrimSpace(str(payload, "line"))
	if !validCronLine(line) {
		return nil, errors.New("invalid cron line")
	}
	path, err := cronPath(username)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err // not written back as one line: the file holds the other jobs
	}
	content := strings.TrimRight(string(raw), "\n")
	if content != "" {
		content += "\n"
	}
	content += line + "\n"
	if err := writeCronFile(path, content, username); err != nil {
		return nil, err
	}
	return map[string]any{"added": true, "line": line}, nil
}

// cronDelete removes the line with the given number (as cronList numbers them). With line set, the
// line must still be that one: the crontab may have changed since the caller read it.
func cronDelete(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	index := intValue(payload, "index", 0)
	path, err := cronPath(username)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if index < 1 || index > len(lines) {
		return nil, errors.New("cron line not found")
	}
	if want := str(payload, "line"); want != "" && lines[index-1] != want {
		return nil, errors.New("the cron jobs changed since the page was loaded: reload it and try again")
	}
	kept := append([]string{}, lines[:index-1]...)
	kept = append(kept, lines[index:]...)
	content := strings.Join(kept, "\n")
	if content != "" {
		content += "\n"
	}
	if err := writeCronFile(path, content, username); err != nil {
		return nil, err
	}
	return map[string]any{"deleted": true}, nil
}

// writeCronFile replaces the crontab through a temp file, sets owner, mode and SELinux
// type, and reloads crond.
func writeCronFile(path, content, username string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".otono-cron-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	if _, err := temp.WriteString(content); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := renameSynced(name, path); err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil {
		return err
	}
	u, err := lookupUser(username)
	if err != nil {
		return err
	}
	if err := os.Chown(path, u.uid, u.gid); err != nil {
		return err
	}
	if out, err := exec.Command("chcon", "-t", "cron_spool_t", path).CombinedOutput(); err != nil {
		return fmt.Errorf("cron context: %s", strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("systemctl", "reload", "crond").CombinedOutput(); err != nil {
		return fmt.Errorf("cron reload: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// localUser is the uid and gid of a Unix user.
type localUser struct{ uid, gid int }

// lookupUser returns the uid and gid of username, asked from id(1).
func lookupUser(username string) (localUser, error) {
	out, err := exec.Command("id", "-u", username).Output()
	if err != nil {
		return localUser{}, err
	}
	uid, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	out, err = exec.Command("id", "-g", username).Output()
	if err != nil {
		return localUser{}, err
	}
	gid, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return localUser{uid: uid, gid: gid}, nil
}
