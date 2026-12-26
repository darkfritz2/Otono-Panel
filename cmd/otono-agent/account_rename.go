package main

// Changing an account's user name (account.rename). The account must be suspended, so its home is
// locked and its mail waits. The uid stays: files, quota and limits need no change. The home is
// renamed on its own disk, and everything that names the user or the home follows. What the panel
// rebuilds anyway is only removed here: PHP pools, site configs (site.apply after the unsuspend)
// and Web Disk (webdisk.sync).
//
// A note is written before the first change. Every step can run twice, so after a crash the same
// call finishes the rename.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"otonopanel/v3/internal/layout"
)

// renameNote is the state of a rename, in moveStateDir/<old name>.rename.
type renameNote struct {
	To    string   `json:"to"`
	Units []string `json:"units"` // app units that were running
	// Done stays with its warnings: when the panel could not save the new name, it asks again.
	Done     bool     `json:"done"`
	Warnings []string `json:"warnings"`
}

func accountRename(payload map[string]any) (map[string]any, error) {
	oldName, newName := str(payload, "username"), str(payload, "newUsername")
	if !usernameRE.MatchString(oldName) || !usernameRE.MatchString(newName) || reservedAccountNames[newName] || oldName == newName {
		return nil, errors.New("invalid username")
	}
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil || filepath.Base(home) != oldName {
		return nil, errors.New("invalid account home")
	}
	newHome := filepath.Join(filepath.Dir(home), newName)
	notePath := filepath.Join(moveStateDir, oldName+".rename")
	var note renameNote
	raw, readErr := os.ReadFile(notePath)
	known := readErr == nil && json.Unmarshal(raw, &note) == nil && note.To == newName
	_, oldUser := user.Lookup(oldName)
	if known && note.Done && oldUser != nil && panelUserHome(newName, newHome) == nil {
		return map[string]any{"username": newName, "homeDir": newHome, "warnings": note.Warnings}, nil
	}
	// A finished note while the old user exists is from an earlier rename of that name.
	if !known || note.Done {
		if note, err = renameStart(oldName, newName, home, newHome, notePath); err != nil {
			return nil, fmt.Errorf("not renamed: %w", err) // the worker looks for these words
		}
	}
	if oldUser == nil {
		if err := renameUser(oldName, newName, home, newHome); err != nil {
			renameUndo(oldName, note, notePath)
			if panelUserHome(oldName, home) == nil && fileExists(home) {
				err = fmt.Errorf("not renamed: %w", err)
			}
			return nil, err
		}
	}
	if err := panelUserHome(newName, newHome); err != nil {
		return nil, err
	}
	warnings := renameFollow(payload, oldName, newName, home, newHome, note)
	note.Done, note.Warnings = true, warnings
	raw, _ = json.Marshal(note)
	if err := writeFileAtomic(notePath, raw, 0600); err != nil {
		return nil, err
	}
	return map[string]any{"username": newName, "homeDir": newHome, "warnings": warnings}, nil
}

// renameStart checks everything that can refuse the rename, stops what runs as the user and
// writes the note.
func renameStart(oldName, newName, home, newHome, notePath string) (renameNote, error) {
	note := renameNote{To: newName, Units: []string{}}
	if moveInProgress(oldName) {
		return note, errors.New("the account is being moved; wait for the move to finish")
	}
	if quotaIsLifted(oldName) {
		return note, errors.New("a restore of the account is running; wait for it to finish")
	}
	if err := panelUserHome(oldName, home); err != nil {
		return note, err
	}
	if !panelAccount(oldName) {
		return note, errors.New("not a panel account")
	}
	info, err := os.Lstat(home)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0 {
		return note, errors.New("suspend the account first (its home must be locked)")
	}
	if _, err := os.Lstat(newHome); err == nil {
		return note, fmt.Errorf("%s already exists", newHome)
	}
	if _, err := user.Lookup(newName); err == nil {
		return note, fmt.Errorf("the Linux user %s exists", newName)
	}
	if _, err := user.LookupGroup(newName); err == nil {
		return note, fmt.Errorf("the Linux group %s exists", newName)
	}
	var cfg isolationConfig
	if raw, err := os.ReadFile(filepath.Join(isolationDir(), oldName+".json")); err == nil && json.Unmarshal(raw, &cfg) == nil && cfg.SSHJail {
		return note, errors.New("disable the SSH jail before renaming the account")
	}
	if shellMode(oldName) == "jailed" {
		return note, errors.New("set shell access to normal or disabled before renaming the account (the jail holds a mount of the home)")
	}
	if _, held := outholdLoad()[oldName]; held || fileExists(outholdSpoolDir(oldName)) {
		return note, errors.New("release or delete the account's held outgoing mail first")
	}
	// Two names can give one unit name (appUnitName).
	for _, unit := range accountAppUnits(oldName) {
		if fileExists("/etc/systemd/system/" + renamedUnit(unit, oldName, newName) + ".service") {
			return note, errors.New("an app of another account has the unit name this account's app would get")
		}
	}
	// The settings folder a terminated account left behind goes; a live one means the name is taken.
	dir, err := layout.Default().AccountDir(newName)
	if err != nil {
		return note, err
	}
	if fileExists(dir) {
		if values, err := layout.ReadKV(filepath.Join(dir, "account.conf")); err != nil || values["status"] != "terminated" {
			return note, fmt.Errorf("%s exists", dir)
		}
		if err := os.RemoveAll(dir); err != nil {
			return note, err
		}
	}
	for _, unit := range accountAppUnits(oldName) {
		if _, err := runFor(10*time.Second, "systemctl", "is-active", "--quiet", unit); err == nil {
			note.Units = append(note.Units, unit)
		}
	}
	if err := os.MkdirAll(moveStateDir, 0700); err != nil {
		return note, err
	}
	raw, _ := json.Marshal(note)
	if err := writeFileAtomic(notePath, raw, 0600); err != nil {
		return note, err
	}
	for _, unit := range accountAppUnits(oldName) {
		_, _ = runFor(60*time.Second, "systemctl", "stop", unit)
	}
	return note, nil
}

// renameUndo starts the apps again after a rename that changed nothing.
func renameUndo(oldName string, note renameNote, notePath string) {
	for _, unit := range note.Units {
		_, _ = startAppUnit(unit)
	}
	_ = os.Remove(notePath)
}

func renamedUnit(unit, oldName, newName string) string {
	return appUnitName(newName, strings.TrimPrefix(unit, appUnitName(oldName, "")))
}

// renameUser renames the home, the user and its group. On an error all three are as before.
func renameUser(oldName, newName, home, newHome string) error {
	account, uid, err := panelUser(oldName)
	if err != nil {
		return err
	}
	if err := removeWebdisk(oldName); err != nil {
		return err
	}
	// Its Redis would come back after the kill below and make usermod refuse: stopped here,
	// started again when the rename fails, removed when it worked (its unit and socket
	// folder carry the old name; the account turns Redis on again).
	hadRedis := exec.Command("systemctl", "is-active", "--quiet", redisUnit(oldName)).Run() == nil
	_, _ = runFor(60*time.Second, "systemctl", "stop", redisUnit(oldName))
	removeAccountPools(oldName) // a pool of a user that is gone stops a shared PHP-FPM from starting
	if !fileExists(newHome) {   // there already: a crash after this step
		if err := os.Rename(home, newHome); err != nil {
			return err
		}
	}
	// A late process can appear between the kill and usermod, which then refuses.
	var out string
	for attempt := 0; attempt < 10; attempt++ {
		_ = exec.Command("pkill", "-KILL", "-u", strconv.Itoa(uid)).Run()
		time.Sleep(500 * time.Millisecond)
		if out, err = runFor(60*time.Second, "usermod", "-l", newName, "-d", newHome, oldName); err == nil {
			break
		}
	}
	if err != nil {
		if hadRedis {
			_, _ = runFor(60*time.Second, "systemctl", "start", redisUnit(oldName))
		}
		if back := os.Rename(newHome, home); back != nil {
			return fmt.Errorf("usermod: %s; and the home is now %s: %v", lastLines(out, 2), newHome, back)
		}
		return fmt.Errorf("usermod: %s", lastLines(out, 2))
	}
	removeAccountRedis(oldName)
	if group, err := user.LookupGroupId(account.Gid); err == nil && group.Name == oldName {
		if out, err := runFor(60*time.Second, "groupmod", "-n", newName, oldName); err != nil {
			_, _ = runFor(60*time.Second, "usermod", "-l", oldName, "-d", home, newName)
			_ = os.Rename(newHome, home)
			return fmt.Errorf("groupmod: %s", lastLines(out, 2))
		}
	}
	return nil
}

// renameFollow points everything else at the new name and home. The user has its new name now, so
// a step that fails is reported and the rest goes on.
func renameFollow(payload map[string]any, oldName, newName, home, newHome string, note renameNote) []string {
	warnings := []string{}
	check := func(what string, err error) {
		if err != nil && !os.IsNotExist(err) {
			warnings = append(warnings, what+": "+err.Error())
		}
	}
	renameLiftedQuota(oldName, newName, newHome)
	// The group, when a crash came between usermod and groupmod.
	if account, err := user.Lookup(newName); err == nil {
		if group, err := user.LookupGroupId(account.Gid); err == nil && group.Name == oldName {
			_, err := runFor(60*time.Second, "groupmod", "-n", newName, oldName)
			check("group", err)
		}
	}
	moved := func(text string) string { return moveHomeText(text, home, newHome) }
	check("account file", layout.Default().Rename(oldName, newName, home, newHome))
	check("shell setting", os.Rename(shellStatePath(oldName), shellStatePath(newName)))
	check("isolation setting", os.Rename(filepath.Join(isolationDir(), oldName+".json"), filepath.Join(isolationDir(), newName+".json")))
	check("mail limit", os.Rename(filepath.Join(sendLimitDir, oldName), filepath.Join(sendLimitDir, newName)))
	check("system mailbox", os.Rename("/var/spool/mail/"+oldName, "/var/spool/mail/"+newName))
	suspendMu.Lock()
	check("kept mail", os.Rename(suspendSpoolDir(oldName), suspendSpoolDir(newName)))
	check("mail suspension", os.Rename(suspendStatePath(oldName), suspendStatePath(newName)))
	suspendMu.Unlock()

	// /var/spool/cron is root's alone: no account can put a link there.
	cron := "/var/spool/cron/"
	if raw, err := os.ReadFile(cron + oldName); err == nil {
		err = writeFileAtomic(cron+newName, []byte(moved(string(raw))), 0600)
		if err == nil {
			err = os.Remove(cron + oldName)
		}
		check("crontab", err)
	}
	for _, raw := range anySlice(payload["ftp"]) {
		item, _ := raw.(map[string]any)
		login, dir := str(item, "login"), filepath.Clean(str(item, "home"))
		if (!usernameRE.MatchString(login) && !ftpVirtualRE.MatchString(login)) || (dir != home && !strings.HasPrefix(dir, home+"/")) {
			warnings = append(warnings, "FTP: invalid login "+strconv.Quote(login))
			continue
		}
		if out, err := runFor(60*time.Second, "pure-pw", "usermod", login, "-d", newHome+strings.TrimPrefix(dir, home), "-m"); err != nil {
			warnings = append(warnings, "FTP "+login+": "+lastLines(out, 2))
		}
	}
	mailUsersMu.Lock()
	if raw, err := os.ReadFile(dovecotUsersFile); err == nil {
		lines := strings.Split(string(raw), "\n")
		for i, line := range lines {
			if f := strings.SplitN(line, ":", 8); len(f) == 8 && strings.HasPrefix(f[5], home+"/") {
				f[5] = newHome + strings.TrimPrefix(f[5], home)
				lines[i] = strings.Join(f, ":")
			}
		}
		if text := strings.Join(lines, "\n"); text != string(raw) {
			check("mailboxes", writeMailFile(dovecotUsersFile, text))
		}
	}
	mailUsersMu.Unlock()
	// certbot's notes: the account, then the folder of the site.
	notes, _ := filepath.Glob(filepath.Join(acmeHTTPDir, "*"))
	for _, path := range notes {
		if raw, err := os.ReadFile(path); err == nil {
			if rest, ok := strings.CutPrefix(string(raw), oldName+"\n"+home+"/"); ok {
				check("certificate note", writeFileAtomic(path, []byte(newName+"\n"+newHome+"/"+rest), 0600))
			}
		}
	}
	for _, unit := range accountAppUnits(oldName) {
		check("app "+unit, renameAppUnit(unit, oldName, newName, home, newHome))
	}
	_, err := runFor(60*time.Second, "systemctl", "daemon-reload")
	check("systemd", err)
	// Password-protected folders. As root, like the home move: the home is still locked (0000) and
	// nothing of the account runs.
	if account, uid, err := panelUser(newName); err == nil {
		gid, _ := strconv.Atoi(account.Gid)
		_, err = rewriteHtaccess(newHome, home, uid, gid)
		check("protected folders", err)
		removeContainerRun(uid)
	}
	check("user numbers for containers", renameSubIDs(oldName, newName))
	for _, unit := range note.Units {
		name := renamedUnit(unit, oldName, newName)
		if out, err := startAppUnit(name); err != nil {
			warnings = append(warnings, "app "+name+" did not start: "+lastLines(out, 2))
		}
	}
	return warnings
}

// moveHomeText replaces the home folder in a text, alone or with a path behind it, but not in the
// path of a longer name (/home/shop2 for /home/shop).
func moveHomeText(text, home, newHome string) string {
	return regexp.MustCompile(regexp.QuoteMeta(home)+`([^A-Za-z0-9_.-]|$)`).ReplaceAllString(text, newHome+"${1}")
}

// renameAppUnit writes an app's unit under its new name, with the new user and folder.
func renameAppUnit(unit, oldName, newName, home, newHome string) error {
	path := "/etc/systemd/system/" + unit + ".service"
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	name := renamedUnit(unit, oldName, newName)
	lines := strings.Split(appUnitHome(string(raw), home, newHome), "\n")
	for i, line := range lines {
		switch line {
		case "User=" + oldName:
			lines[i] = "User=" + newName
		case "Group=" + oldName:
			lines[i] = "Group=" + newName
		}
	}
	if err := writeFileSynced("/etc/systemd/system/"+name+".service", []byte(strings.Join(lines, "\n")), 0644); err != nil {
		return err
	}
	_, enabled := runFor(10*time.Second, "systemctl", "is-enabled", "--quiet", unit)
	_, _ = runFor(30*time.Second, "systemctl", "disable", unit)
	if err := os.Remove(path); err != nil {
		return err
	}
	if enabled == nil {
		if out, err := runFor(30*time.Second, "systemctl", "enable", name); err != nil {
			return errors.New(lastLines(out, 2))
		}
	}
	return nil
}

// accountDomain is the op account.domain: the main domain in the account's own files.
func accountDomain(payload map[string]any) (map[string]any, error) {
	username, domain := str(payload, "username"), strings.ToLower(str(payload, "domain"))
	if !panelAccount(username) || !domainRE.MatchString(domain) {
		return nil, errors.New("invalid account or domain")
	}
	return map[string]any{"domain": domain}, layout.Default().UpdateDomain(username, domain)
}
