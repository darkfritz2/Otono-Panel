package main

// Moving an account's home to another disk (/home <-> /home2). The account must be
// suspended. The copy runs in the background; otonod polls account.move.status and,
// once its database follows the new path, calls account.move.cleanup to delete the old
// home. A state file per account survives an agent restart.
//
// During the copy the account is frozen: its top directory belongs to root (0700), its
// crontab is set aside and its processes are killed, so nothing of the customer can
// change the tree root is reading and rewriting.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/layout"
)

// homeBases are the roots an account home may live under; cleanManagedHome accepts the same.
var homeBases = []string{"/home", "/home2"}

const moveStateDir = "/etc/otono/moves"

// ftpHome is one FTP login whose home lies inside the account home.
type ftpHome struct{ Login, Home string }

// moveState is the state file of one move.
type moveState struct {
	Username string    `json:"username"`
	From     string    `json:"from"`
	To       string    `json:"to"`
	Phase    string    `json:"phase"` // copying, switching, switched, failed
	Error    string    `json:"error,omitempty"`
	Warnings []string  `json:"warnings,omitempty"`
	UID      int       `json:"uid"`
	GID      int       `json:"gid"`
	Crontab  *string   `json:"crontab,omitempty"` // set aside while frozen
	Units    []string  `json:"units,omitempty"`   // app units that were running
	FTP      []ftpHome `json:"ftp,omitempty"`
	Started  time.Time `json:"started"`
	Htaccess int       `json:"htaccessUpdated"`
}

var (
	movesMu      sync.Mutex
	movesRunning = map[string]bool{}
)

// moveStatePath is the state file of the account's move.
func moveStatePath(username string) string { return filepath.Join(moveStateDir, username+".json") }

// readMoveState loads the state file of the account's move.
func readMoveState(username string) (*moveState, error) {
	raw, err := os.ReadFile(moveStatePath(username))
	if err != nil {
		return nil, err
	}
	var state moveState
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, err
	}
	return &state, nil
}

// moveInProgress is true while a move holds the account frozen; suspend, unsuspend and
// terminate must wait, or they would undo the freeze mid-copy.
func moveInProgress(username string) bool {
	if !usernameRE.MatchString(username) {
		return false
	} // callers reject it themselves
	movesMu.Lock()
	running := movesRunning[username]
	movesMu.Unlock()
	if running {
		return true
	}
	state, err := readMoveState(username)
	return err == nil && (state.Phase == "copying" || state.Phase == "switching")
}

// save writes the state file through a temp file and a rename.
func (state *moveState) save() error {
	if err := os.MkdirAll(moveStateDir, 0700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(state, "", "  ")
	temp := moveStatePath(state.Username) + ".new"
	if err := os.WriteFile(temp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(temp, moveStatePath(state.Username))
}

// accountMove validates and starts a move; it returns at once.
func accountMove(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid username")
	}
	from, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil {
		return nil, err
	}
	base := str(payload, "base")
	if base != homeBases[0] && base != homeBases[1] {
		return nil, errors.New("target must be /home or /home2")
	}
	to := base + "/" + username
	movesMu.Lock()
	defer movesMu.Unlock()
	if movesRunning[username] {
		return map[string]any{"phase": "copying", "to": to}, nil
	}
	previous, _ := readMoveState(username)
	if previous != nil && previous.Phase == "switched" && previous.To == to {
		return map[string]any{"phase": "switched", "to": to}, nil
	}
	if err := panelUserHome(username, from); err != nil {
		return nil, err
	}
	account, uid, _ := panelUser(username)
	gid, _ := strconv.Atoi(account.Gid)
	if info, err := os.Lstat(base); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("%s does not exist on this server", base)
	}
	if to == from {
		return nil, errors.New("the account already lives there")
	}
	// A copy left by an interrupted move of the same account to the same place is resumed.
	resume := previous != nil && previous.Phase == "failed" && previous.To == to && previous.From == from
	if _, err := os.Lstat(to); err == nil && !resume {
		return nil, fmt.Errorf("%s already exists", to)
	}
	info, err := os.Stat(from)
	if err != nil || info.Mode().Perm() != 0 {
		return nil, errors.New("suspend the account first (its home must be locked)")
	}
	if raw, err := os.ReadFile(filepath.Join(isolationDir(), username+".json")); err == nil {
		var cfg isolationConfig
		if json.Unmarshal(raw, &cfg) == nil && cfg.SSHJail {
			return nil, errors.New("disable the SSH jail before moving the account")
		}
	}
	if shellMode(username) == "jailed" {
		return nil, errors.New("set shell access to normal or disabled before moving the account (the jail holds a mount of the home)")
	}
	ftp := []ftpHome{}
	for _, raw := range anySlice(payload["ftp"]) {
		item, _ := raw.(map[string]any)
		login, home := str(item, "login"), filepath.Clean(str(item, "home"))
		if (!usernameRE.MatchString(login) && !ftpVirtualRE.MatchString(login)) || (home != from && !strings.HasPrefix(home, from+"/")) {
			return nil, fmt.Errorf("invalid FTP login %q", login)
		}
		ftp = append(ftp, ftpHome{login, home})
	}
	state := &moveState{Username: username, From: from, To: to, Phase: "copying", UID: uid, GID: gid, FTP: ftp, Started: time.Now().UTC()}
	if resume {
		state.Crontab, state.Units = previous.Crontab, previous.Units
	}
	if err := state.save(); err != nil {
		return nil, err
	}
	movesRunning[username] = true
	go func() {
		runMove(state)
		movesMu.Lock()
		delete(movesRunning, username)
		movesMu.Unlock()
	}()
	return map[string]any{"phase": "copying", "to": to}, nil
}

// freezeAccount takes the tree away from the account: root-owned top directory, no
// crontab, no app units, no processes.
func freezeAccount(state *moveState) error {
	if err := os.Lchown(state.From, 0, 0); err != nil {
		return err
	}
	if err := os.Chmod(state.From, 0700); err != nil {
		return err
	}
	if state.Crontab == nil {
		if out, err := exec.Command("crontab", "-u", state.Username, "-l").Output(); err == nil {
			text := string(out)
			state.Crontab = &text
			// Saved before removal, so a crash in between cannot lose it.
			if err := state.save(); err != nil {
				return err
			}
			_ = exec.Command("crontab", "-u", state.Username, "-r").Run()
		}
	}
	if state.Units == nil {
		state.Units = []string{}
		for _, unit := range accountAppUnits(state.Username) {
			if _, err := runFor(10*time.Second, "systemctl", "is-active", "--quiet", unit); err == nil {
				state.Units = append(state.Units, unit)
			}
		}
	}
	for _, unit := range accountAppUnits(state.Username) {
		_, _ = runFor(60*time.Second, "systemctl", "stop", unit)
	}
	// Its socket would respawn the service after pkill. On failure it stays bound; the
	// service refuses while the home is root-owned.
	if err := stopWebdisk(state.Username); err != nil {
		state.Warnings = append(state.Warnings, err.Error())
	}
	_ = exec.Command("pkill", "-KILL", "-u", strconv.Itoa(state.UID)).Run()
	return state.save()
}

// thawAccount gives the account its tree back at home (still locked: mode 0000, suspended)
// and restores its crontab and apps.
func thawAccount(state *moveState, home string) {
	_ = os.Lchown(home, state.UID, state.GID)
	_ = os.Chmod(home, 0)
	if state.Crontab != nil {
		text := *state.Crontab
		if home == state.To {
			text = strings.ReplaceAll(text, state.From+"/", state.To+"/")
		}
		cmd := exec.Command("crontab", "-u", state.Username, "-")
		cmd.Stdin = strings.NewReader(text)
		if out, err := cmd.CombinedOutput(); err != nil {
			// Kept in the state file so it can be restored by hand.
			state.Warnings = append(state.Warnings, "crontab not restored (kept in "+moveStateDir+"/"+state.Username+".json, or .crontab once the move is done): "+strings.TrimSpace(string(out)))
		} else {
			state.Crontab = nil
		}
	}
	for _, unit := range state.Units {
		if out, err := runFor(60*time.Second, "systemctl", "start", unit); err != nil {
			state.Warnings = append(state.Warnings, "app "+unit+" did not start: "+lastLines(out, 2))
		}
	}
	state.Units = nil
}

// runMove does the move: freeze, copy, verify, point passwd at the new home, then
// finishSwitch. Before the passwd change any failure goes back to the old home.
func runMove(state *moveState) {
	fail := func(err error) {
		_ = os.RemoveAll(state.To)
		thawAccount(state, state.From)
		state.Phase, state.Error = "failed", err.Error()
		_ = state.save()
	}
	if err := freezeAccount(state); err != nil {
		fail(fmt.Errorf("freeze: %v", err))
		return
	}
	if out, err := runFor(6*time.Hour, "rsync", "-aHAX", "--numeric-ids", "--one-file-system", "--delete", state.From+"/", state.To+"/"); err != nil {
		fail(fmt.Errorf("copy: %s", lastLines(out, 3)))
		return
	}
	// A dry run must find nothing left to copy before the switch.
	if out, err := runFor(2*time.Hour, "rsync", "-aHAXn", "--numeric-ids", "--one-file-system", "--delete", "--itemize-changes", state.From+"/", state.To+"/"); err != nil || strings.TrimSpace(out) != "" {
		fail(fmt.Errorf("copy check found differences: %s", lastLines(out, 5)))
		return
	}
	// An on-demand PHP worker can respawn between pkill and usermod: retry a few times.
	var usermodErr error
	for attempt := 0; attempt < 10; attempt++ {
		_ = exec.Command("pkill", "-KILL", "-u", strconv.Itoa(state.UID)).Run()
		time.Sleep(500 * time.Millisecond)
		out, err := runFor(60*time.Second, "usermod", "-d", state.To, state.Username)
		if usermodErr = err; err == nil {
			break
		}
		usermodErr = fmt.Errorf("%s", lastLines(out, 3))
	}
	if usermodErr != nil {
		fail(fmt.Errorf("usermod: %v", usermodErr))
		return
	}
	// From here on passwd points at the new home: a restart rolls forward, never back.
	state.Phase = "switching"
	_ = state.save()
	finishSwitch(state)
}

// finishSwitch points everything else at the new home and thaws it there. Every step is
// idempotent, so recoverMoves can run it again after a restart.
func finishSwitch(state *moveState) {
	// The new tree is still root-owned, so these root writes cannot be redirected.
	warn := func(format string, args ...any) {
		state.Warnings = append(state.Warnings, fmt.Sprintf(format, args...))
	}
	moved := func(path string) string { return state.To + strings.TrimPrefix(path, state.From) }
	for _, item := range state.FTP {
		if out, err := runFor(60*time.Second, "pure-pw", "usermod", item.Login, "-d", moved(item.Home), "-m"); err != nil {
			warn("FTP %s: %s", item.Login, lastLines(out, 2))
		}
	}
	// Mailboxes in the account home (mail_home.go) follow it: their otono-users home moves.
	mailUsersMu.Lock()
	if raw, err := os.ReadFile(dovecotUsersFile); err == nil {
		var lines []string
		changed := false
		for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
			f := strings.SplitN(line, ":", 8)
			if len(f) == 8 && strings.HasPrefix(f[5], state.From+"/mail/") {
				f[5] = moved(f[5])
				line, changed = strings.Join(f, ":"), true
			}
			lines = append(lines, line)
		}
		if changed {
			if err := writeMailFile(dovecotUsersFile, strings.Join(lines, "\n")+"\n"); err != nil {
				warn("mailboxes: %v", err)
			}
		}
	}
	mailUsersMu.Unlock()
	moveACMENotes(acmeHTTPDir, state.Username, state.From, state.To)
	count, err := rewriteHtaccess(state.To, state.From, state.UID, state.GID)
	if err != nil {
		warn("protected directories: %v", err)
	}
	state.Htaccess = count
	for _, unit := range accountAppUnits(state.Username) {
		path := "/etc/systemd/system/" + unit + ".service"
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		text := strings.ReplaceAll(string(raw), state.From+"/", state.To+"/")
		text = strings.ReplaceAll(text, "WorkingDirectory="+state.From+"\n", "WorkingDirectory="+state.To+"\n")
		if err := os.WriteFile(path, []byte(text), 0644); err != nil {
			warn("app unit %s: %v", unit, err)
		}
	}
	_, _ = runFor(60*time.Second, "systemctl", "daemon-reload")
	if err := layout.Default().UpdateHome(state.Username, state.To); err != nil {
		warn("account file: %v", err)
	}
	// No restorecon: rsync -X kept the labels, and without a /home equivalence for the
	// new base restorecon would relabel everything default_t.
	thawAccount(state, state.To)
	state.Phase = "switched"
	_ = state.save()
}

// accountMoveStatus reports a move; "interrupted" means the agent restarted mid-copy.
func accountMoveStatus(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid username")
	}
	movesMu.Lock()
	running := movesRunning[username]
	movesMu.Unlock()
	state, err := readMoveState(username)
	if err != nil {
		return map[string]any{"phase": "none"}, nil
	}
	phase := state.Phase
	if phase == "switching" {
		phase = "copying"
	} // still in progress for the panel
	if phase == "copying" && !running {
		phase = "interrupted"
	}
	return map[string]any{"phase": phase, "from": state.From, "to": state.To, "error": state.Error, "warnings": state.Warnings, "htaccessUpdated": state.Htaccess, "started": state.Started}, nil
}

// accountMoveCleanup deletes the old home once otonod has recorded the new one, and
// clears the quota the account had on the old filesystem.
func accountMoveCleanup(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid username")
	}
	state, err := readMoveState(username)
	if err != nil {
		return nil, errors.New("no move recorded for this account")
	}
	if state.Phase != "switched" {
		return nil, errors.New("the move has not switched yet")
	}
	if err := panelUserHome(username, state.To); err != nil {
		return nil, err
	}
	old, err := cleanManagedHome(state.From)
	if err != nil || old == state.To {
		return nil, errors.New("invalid old home")
	}
	if oldMount := quotaMount(filepath.Dir(old)); oldMount != quotaMount(state.To) {
		_, _ = runFor(30*time.Second, "setquota", "-u", username, "0", "0", "0", "0", oldMount)
	}
	if err := os.RemoveAll(old); err != nil {
		return nil, fmt.Errorf("old home %s not removed: %v", old, err)
	}
	if state.Crontab != nil {
		// The crontab could not be reinstalled: keep it beside the state file for a manual restore.
		_ = os.WriteFile(filepath.Join(moveStateDir, username+".crontab"), []byte(*state.Crontab), 0600)
	}
	_ = os.Remove(moveStatePath(username))
	return map[string]any{"removed": old}, nil
}

// recoverMoves runs at agent start: a copy cut off by a restart gives the account its
// old tree back (the move can be started again and resumes the partial copy); a move cut
// off after the passwd switch is finished at the new home.
func recoverMoves() {
	paths, _ := filepath.Glob(filepath.Join(moveStateDir, "*.json"))
	for _, path := range paths {
		state, err := readMoveState(strings.TrimSuffix(filepath.Base(path), ".json"))
		if err != nil {
			continue
		}
		if state.Phase == "switching" {
			username := state.Username
			movesMu.Lock()
			movesRunning[username] = true
			movesMu.Unlock()
			go func(state *moveState) {
				finishSwitch(state)
				movesMu.Lock()
				delete(movesRunning, username)
				movesMu.Unlock()
			}(state)
			continue
		}
		if state.Phase != "copying" {
			continue
		}
		// A crash between usermod -d and the "switching" save: passwd already points at To.
		if account, err := user.Lookup(state.Username); err == nil && filepath.Clean(account.HomeDir) == state.To {
			state.Phase = "switching"
			_ = state.save()
			username := state.Username
			movesMu.Lock()
			movesRunning[username] = true
			movesMu.Unlock()
			go func(state *moveState) {
				finishSwitch(state)
				movesMu.Lock()
				delete(movesRunning, username)
				movesMu.Unlock()
			}(state)
			continue
		}
		thawAccount(state, state.From)
		state.Phase, state.Error = "failed", "interrupted by an agent restart; start the move again to resume"
		_ = state.save()
	}
}

// anySlice returns value as a JSON list, or nil.
func anySlice(value any) []any { items, _ := value.([]any); return items }

// accountAppUnits lists the app units that run as username (User= decides, as in removeAccountApps).
func accountAppUnits(username string) []string {
	units := []string{}
	paths, _ := filepath.Glob("/etc/systemd/system/otono-app-" + strings.ReplaceAll(username, "_", "-") + "-*.service")
	for _, path := range paths {
		if raw, err := os.ReadFile(path); err == nil && strings.Contains(string(raw), "\nUser="+username+"\n") {
			units = append(units, strings.TrimSuffix(filepath.Base(path), ".service"))
		}
	}
	return units
}

// rewriteHtaccess fixes the absolute AuthUserFile paths of password-protected directories.
func rewriteHtaccess(root, from string, uid, gid int) (int, error) {
	count := 0
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.Name() != ".htaccess" || !entry.Type().IsRegular() {
			return nil
		}
		raw, err := readNoFollow(path)
		if err != nil {
			return nil
		}
		// Older panel versions wrote the path without quotes.
		text := strings.NewReplacer("AuthUserFile "+from+"/", "AuthUserFile "+root+"/", `AuthUserFile "`+from+"/", `AuthUserFile "`+root+"/").Replace(string(raw))
		if text == string(raw) {
			return nil
		}
		if err := writeNoFollow(path, []byte(text), uid, gid); err != nil {
			return err
		}
		count++
		return nil
	})
	return count, err
}
