package main

// Pipe forwarders: mail to an address runs a program in the account's ~/bin instead of
// going to a mailbox (docs/EMAIL_SUITE.md, "Pipe forwarders").
//
// Route, chosen for SELinux (enforcing, no new policy): the forwarder line in otono-aliases
// points the address at a random local alias (otono-pipe-<hex>@localhost). Postfix's
// local(8) expands that alias through otono-pipe-aliases to an :include: file owned by the
// account user, so local(8) runs the command as that user, never as root. local(8) runs in
// postfix_local_t, which may execute home_bin_t (the policy's label for ~/bin) and write
// the user's home files; pipe(8) (postfix_pipe_t) and Dovecot may do neither. Hence scripts
// live in ~/bin only. The command is this binary ("otono-agent mail-pipe <path>"), which
// opens the script without following symlinks, checks owner and mode, and runs it with a
// time limit.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// forwarderMu serialises every rewrite of otono-aliases, the pipe alias map and the include
// folder: prunePipes must never see a new pipe alias before its forwarder line is written.
var forwarderMu sync.Mutex

const (
	pipeWrapper = "/usr/local/bin/otono-agent"
	pipeTimeout = 60 * time.Second
)

// Variables for tests only.
var (
	pipeAliasMap   = "/etc/postfix/otono-pipe-aliases"
	pipeIncludeDir = "/etc/postfix/otono-pipes"
)

var (
	// Values written into the include file and the alias maps: no spaces, quotes, newlines,
	// ";" or "|", so local(8) execs the command directly (no shell metacharacters).
	pipePathRE  = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,250}$`)
	pipeAliasRE = regexp.MustCompile(`^otono-pipe-[0-9a-f]{24}@localhost$`)
	pipeNameRE  = regexp.MustCompile(`^otono-pipe-[0-9a-f]{24}$`)
	pipeUserRE  = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// Postfix's local(8) runs this binary as the account user for a pipe forwarder. Dispatched
// in init, not main: init functions run in file name order, so this exits before
// webstack.go's init reads /etc/httpd, which postfix_local_t may not search (an AVC per message).
// Rule: no init in a file that sorts before mail_pipe.go may touch files (file_archive.go's and
// file_images.go's return unless their own argv), and no package-level var initializer may do file I/O: those
// run before every init. TestPipeHelperRunsFirst checks both.
func init() {
	if len(os.Args) == 3 && os.Args[1] == "mail-pipe" {
		os.Exit(mailPipeRun(os.Args[2]))
	}
}

// pipeScriptOK checks a pipe target against the user's home: a clean path in ~/bin.
func pipeScriptOK(home, path string) error {
	if !pipePathRE.MatchString(path) || filepath.Clean(path) != path || strings.Contains(path, "/.") {
		return errors.New("invalid pipe script path")
	}
	if !pipePathRE.MatchString(home) || filepath.Clean(home) != home || home == "/" {
		return errors.New("invalid home folder")
	}
	rest, ok := strings.CutPrefix(path, home+"/bin/")
	if !ok || rest == "" {
		return errors.New("the pipe script must be in " + home + "/bin")
	}
	return nil
}

// pipeAccount returns the account user's uid, gid and home; root and system users are refused.
func pipeAccount(username string) (uid, gid int, home string, err error) {
	if !pipeUserRE.MatchString(username) {
		return 0, 0, "", errors.New("invalid account user")
	}
	account, err := user.Lookup(username)
	if err != nil {
		return 0, 0, "", err
	}
	uid, _ = strconv.Atoi(account.Uid)
	gid, _ = strconv.Atoi(account.Gid)
	// Accounts live in /home/<user>; service users (vmail, nobody, the filter user) do not.
	if uid < 1000 || gid < 1000 || account.HomeDir != "/home/"+username {
		return 0, 0, "", errors.New("pipe forwarders run as an account user only")
	}
	return uid, gid, account.HomeDir, nil
}

// pipeKeys are the main.cf settings the first pipe forwarder changes and the last one
// puts back. pipeStateFile keeps their values from before, so removal restores exactly
// those, an admin's own alias_maps included.
var pipeKeys = []string{"alias_maps", "allow_mail_to_commands"}

func pipeStateFile() string { return filepath.Join(pipeIncludeDir, ".postconf.json") }

// pipeSetting is one main.cf setting: Set false means it was not in main.cf (the default).
// Default is Postfix's built-in value (not saved).
type pipeSetting struct {
	Value   string `json:"value"`
	Set     bool   `json:"set"`
	Default string `json:"-"`
}

// pipeItems is what pipeConfigure adds to each setting.
func pipeItems() map[string]string {
	return map[string]string{"alias_maps": "texthash:" + pipeAliasMap, "allow_mail_to_commands": "include"}
}

// pipePostconfRead returns a setting's effective value and whether main.cf sets it.
// pipePostconfWrite sets and removes settings. Variables for tests.
var pipePostconfRead = func(key string) (pipeSetting, error) {
	explicit, err := exec.Command("postconf", "-n", key).Output()
	if err != nil {
		return pipeSetting{}, fmt.Errorf("postconf -n %s: %w", key, err)
	}
	value, err := exec.Command("postconf", "-h", key).Output()
	if err != nil {
		return pipeSetting{}, fmt.Errorf("postconf %s: %w", key, err)
	}
	builtin, err := exec.Command("postconf", "-d", "-h", key).Output()
	if err != nil {
		return pipeSetting{}, fmt.Errorf("postconf -d %s: %w", key, err)
	}
	return pipeSetting{Value: strings.TrimSpace(string(value)), Set: strings.TrimSpace(string(explicit)) != "", Default: strings.TrimSpace(string(builtin))}, nil
}

var pipePostconfWrite = func(set map[string]string, unset []string) error {
	for key, value := range set {
		if strings.ContainsAny(value, "\r\n\x00") { // one main.cf line, whatever the state file says
			return fmt.Errorf("invalid value for %s", key)
		}
	}
	if len(set) > 0 {
		args := []string{"-e"}
		for _, key := range pipeKeys {
			if value, ok := set[key]; ok {
				args = append(args, key+"="+value)
			}
		}
		if out, err := exec.Command("postconf", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("postconf: %s", strings.TrimSpace(string(out)))
		}
	}
	if len(unset) > 0 {
		if out, err := exec.Command("postconf", append([]string{"-X"}, unset...)...).CombinedOutput(); err != nil {
			return fmt.Errorf("postconf: %s", strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// pipeListAdd and pipeListRemove edit a Postfix list value (comma or space separated).
func pipeListAdd(value, item string) string {
	for _, field := range strings.FieldsFunc(value, pipeListSep) {
		if field == item {
			return value
		}
	}
	if strings.TrimSpace(value) == "" {
		return item
	}
	return strings.TrimSpace(value) + ", " + item
}

func pipeListRemove(value, item string) string {
	kept := []string{}
	for _, field := range strings.FieldsFunc(value, pipeListSep) {
		if field != item {
			kept = append(kept, field)
		}
	}
	return strings.Join(kept, ", ")
}

func pipeListSep(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }

// pipeConfigure adds the pipe alias map to alias_maps and lets :include: files run
// commands (Postfix's default allows that for alias and .forward only). Safe to run again;
// the values from before the first pipe are kept once, for pipeTeardown.
func pipeConfigure() error {
	if err := os.MkdirAll(pipeIncludeDir, 0755); err != nil {
		return err
	}
	_ = os.Chmod(pipeIncludeDir, 0755)
	if _, err := os.Stat(pipeAliasMap); os.IsNotExist(err) {
		if err := writeMailFile(pipeAliasMap, ""); err != nil {
			return err
		}
	}
	current := map[string]pipeSetting{}
	for _, key := range pipeKeys {
		setting, err := pipePostconfRead(key)
		if err != nil { // never compute a new value from a failed read
			return err
		}
		current[key] = setting
	}
	if _, err := os.Stat(pipeStateFile()); os.IsNotExist(err) {
		// "Before" never holds the pipe map: main.cf may name it already (pipes of an older
		// build, a restored main.cf), and teardown must take it out or alias lookups fail.
		// An "include" already there stays: it may be the admin's own.
		before := map[string]pipeSetting{}
		for _, key := range pipeKeys {
			before[key] = current[key]
		}
		item := pipeItems()["alias_maps"]
		if stripped := pipeListRemove(current["alias_maps"].Value, item); stripped != current["alias_maps"].Value {
			before["alias_maps"] = pipeSetting{Value: stripped, Set: stripped != current["alias_maps"].Default}
		}
		raw, _ := json.Marshal(before)
		if err := writeFileAtomic(pipeStateFile(), raw, 0600); err != nil {
			return err
		}
	}
	set := map[string]string{}
	for key, item := range pipeItems() {
		if value := pipeListAdd(current[key].Value, item); value != current[key].Value {
			set[key] = value
		}
	}
	return pipePostconfWrite(set, nil)
}

// pipeTeardown undoes pipeConfigure once no pipe forwarder is left: the settings go back
// to their values from before the first pipe, and the map and include folder go. Without
// a saved state (pipes made by an older build) it removes just the pipe's own entries.
func pipeTeardown() error {
	saved := map[string]pipeSetting{}
	if raw, err := os.ReadFile(pipeStateFile()); err == nil {
		if err := json.Unmarshal(raw, &saved); err != nil {
			return fmt.Errorf("pipe state: %w", err)
		}
	}
	set, unset := map[string]string{}, []string{}
	for key, item := range pipeItems() {
		current, err := pipePostconfRead(key)
		if err != nil {
			return err
		}
		target, ok := saved[key]
		// Changed by hand since the first pipe, or no saved value: take out only the pipe's
		// entry, and drop the line when what is left is Postfix's default.
		if !ok || current.Value != pipeListAdd(target.Value, item) {
			target = pipeSetting{Value: pipeListRemove(current.Value, item)}
			if target.Value == current.Value {
				continue
			}
			target.Set = target.Value != current.Default
		}
		switch {
		case target.Set && (target.Value != current.Value || !current.Set):
			set[key] = target.Value
		case !target.Set && current.Set:
			unset = append(unset, key)
		}
	}
	if err := pipePostconfWrite(set, unset); err != nil {
		return err
	}
	_ = os.Remove(pipeAliasMap)
	_ = os.Remove(pipeStateFile())
	_ = os.Remove(pipeIncludeDir) // empty by now: prunePipes removed the include files
	return nil
}

// pipeResync puts the pipe settings back after main.cf was rewritten (a mail snapshot
// restore, a mail reconfigure) while pipe forwarders exist.
func pipeResync() error {
	forwarderMu.Lock() // not with a teardown halfway (mailForwarder, mailDomainDelete)
	defer forwarderMu.Unlock()
	if raw, err := os.ReadFile(pipeAliasMap); err != nil || strings.TrimSpace(string(raw)) == "" {
		// No pipe forwarder, but main.cf may name the pipe map anyway (restored from a
		// snapshot taken while pipes existed): take the entries out, or alias lookups fail.
		for key, item := range pipeItems() {
			setting, err := pipePostconfRead(key)
			if err != nil {
				return err
			}
			if pipeListRemove(setting.Value, item) != setting.Value {
				if err := pipeTeardown(); err != nil {
					return err
				}
				return reloadPostfix()
			}
		}
		return nil
	}
	if err := pipeConfigure(); err != nil {
		return err
	}
	return reloadPostfix()
}

// pipeSet makes a new pipe alias running path as username and returns the otono-aliases
// destination for it. The forwarder's old alias, if any, goes with prunePipes.
func pipeSet(username, path string) (string, error) {
	uid, gid, home, err := pipeAccount(username)
	if err != nil {
		return "", err
	}
	if err := pipeScriptOK(home, path); err != nil {
		return "", err
	}
	if err := pipeConfigure(); err != nil {
		return "", err
	}
	// ~/bin made by the user (not root, never through a link) and labelled home_bin_t,
	// which a folder made over SFTP or the file manager may not get.
	bin := filepath.Join(home, "bin")
	if _, err := userRun(username, home, time.Minute, "", nil, "mkdir", "-p", "--", bin); err != nil {
		return "", fmt.Errorf("~/bin: %w", err)
	}
	if info, err := os.Lstat(bin); err != nil || !info.IsDir() {
		return "", errors.New("~/bin is not a folder")
	}
	// As the user, never -R as root in a home (see mailHomeMkdir): scripts already there keep
	// getting their label.
	_, _ = userRun(username, home, time.Minute, "", nil, "restorecon", "-R", bin)
	random := make([]byte, 12)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	// Random, so mail sent straight to the alias from outside cannot guess its way past the
	// source address (and the suspend map in front of it).
	name := "otono-pipe-" + hex.EncodeToString(random)
	include := filepath.Join(pipeIncludeDir, name)
	// local(8) runs an :include: file's commands as the file's owner: the account user.
	// Immutable, so the owner cannot change what it runs (chattr needs CAP_LINUX_IMMUTABLE).
	temp := include + ".otono-tmp"
	if err := os.WriteFile(temp, []byte(`"|`+pipeWrapper+` mail-pipe `+path+`"`+"\n"), 0644); err != nil {
		return "", err
	}
	if err := os.Chown(temp, uid, gid); err != nil {
		_ = os.Remove(temp)
		return "", err
	}
	_ = os.Chmod(temp, 0644)
	if err := renameSynced(temp, include); err != nil {
		_ = os.Remove(temp)
		return "", err
	}
	if out, err := exec.Command("chattr", "+i", include).CombinedOutput(); err != nil {
		_ = os.Remove(include)
		return "", fmt.Errorf("chattr: %s", strings.TrimSpace(string(out)))
	}
	if err := appendMailLine(pipeAliasMap, name+" :include:"+include); err != nil {
		return "", err
	}
	return name + "@localhost", nil
}

// prunePipes drops the pipe aliases and include files no otono-aliases line points at
// (a removed or changed forwarder, a deleted domain). The caller holds forwarderMu.
func prunePipes() error {
	raw, err := os.ReadFile("/etc/postfix/otono-aliases")
	if err != nil { // unreadable is not empty: never drop every pipe on a read error
		return err
	}
	used := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && pipeAliasRE.MatchString(fields[1]) {
			used[strings.TrimSuffix(fields[1], "@localhost")] = true
		}
	}
	if current, err := os.ReadFile(pipeAliasMap); err == nil {
		kept := []string{}
		for _, line := range strings.Split(string(current), "\n") {
			if fields := strings.Fields(line); len(fields) > 0 && used[fields[0]] {
				kept = append(kept, line)
			}
		}
		sort.Strings(kept)
		text := strings.Join(kept, "\n")
		if text != "" {
			text += "\n"
		}
		if text != string(current) {
			if err := writeMailFile(pipeAliasMap, text); err != nil {
				return err
			}
		}
	}
	entries, _ := os.ReadDir(pipeIncludeDir)
	for _, entry := range entries {
		name := entry.Name()
		if base, temp := strings.CutSuffix(name, ".otono-tmp"); pipeNameRE.MatchString(base) && (temp || !used[name]) {
			path := filepath.Join(pipeIncludeDir, name)
			_ = exec.Command("chattr", "-i", path).Run()
			_ = os.Remove(path)
		}
	}
	// The last pipe forwarder gone: main.cf back as it was before the first one.
	if len(used) == 0 && (fileExists(pipeAliasMap) || fileExists(pipeStateFile())) {
		if err := pipeTeardown(); err != nil {
			return err
		}
		return reloadPostfix()
	}
	return nil
}

// pipeSource returns the forwarder source address whose otono-aliases line points at alias.
func pipeSource(alias string) string {
	raw, _ := os.ReadFile("/etc/postfix/otono-aliases")
	for _, line := range strings.Split(string(raw), "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && fields[1] == alias {
			return fields[0]
		}
	}
	return ""
}

// Exit codes local(8) understands (sysexits.h): 75 defers, the others bounce.
const (
	exUnavailable = 69
	exTempFail    = 75
	exNoPerm      = 77
)

// mailPipeRun is the command local(8) runs as the account user: "otono-agent mail-pipe
// <path>". It runs path with the message on stdin and returns the exit code for local(8).
// The script's output is dropped: local(8) would put it into the bounce to the sender.
func mailPipeRun(path string) int {
	refuse := func(reason string) int {
		fmt.Fprintln(os.Stderr, "pipe refused: "+reason)
		return exNoPerm
	}
	// What the user can fix (upload the script, chmod it) defers instead of bouncing, so
	// mail waits in the queue (up to Postfix's queue lifetime) rather than being lost.
	retry := func(reason string) int {
		fmt.Fprintln(os.Stderr, "pipe deferred: "+reason)
		return exTempFail
	}
	uid := os.Getuid()
	if uid < 1000 || os.Geteuid() != uid {
		return refuse("not run as an account user")
	}
	account, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return refuse("unknown user")
	}
	home := account.HomeDir
	if home != "/home/"+account.Username {
		return refuse("not an account user")
	}
	if err := pipeScriptOK(home, path); err != nil {
		return refuse(err.Error())
	}
	// Every folder from the home down opened without following a link.
	dir, err := openDirNoFollow(home, filepath.Dir(path))
	if errors.Is(err, syscall.ENOENT) {
		return retry("script folder missing")
	} else if err != nil {
		return refuse("script folder: " + err.Error())
	}
	fd, err := syscall.Openat(int(dir.Fd()), filepath.Base(path), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	dir.Close()
	if err == syscall.ENOENT {
		return retry("script missing")
	} else if err != nil {
		return refuse("script: " + err.Error())
	}
	script := os.NewFile(uintptr(fd), path)
	defer script.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return refuse("script: " + err.Error())
	}
	switch {
	case st.Mode&syscall.S_IFMT != syscall.S_IFREG:
		return refuse("script is not a regular file")
	case int(st.Uid) != uid:
		return refuse("script is not owned by " + account.Username)
	case st.Mode&0100 == 0:
		return retry("script is not executable")
	case st.Mode&0022 != 0:
		return retry("script is writable by group or others")
	}
	// The script runs in Postfix's cgroup, outside the account's slice: at least cap CPU
	// time and memory. local(8) runs at most 2 deliveries per alias at once
	// (local_destination_concurrency_limit).
	// shortcut: no package limits or jail for pipe scripts, run them in user-<uid>.slice
	// when the policy lets postfix_local_t start a systemd scope.
	// Exec through the open descriptor: the file checked above is the file that runs. A
	// binary sees its real path as argv[0]; a #! script sees /proc/self/fd/3 as $0.
	cmd := exec.Command("/proc/self/fd/3")
	cmd.Args[0] = path
	cmd.ExtraFiles = []*os.File{script}
	cmd.Stdin = os.Stdin
	cmd.Dir = home
	// local(8) sets SENDER, RECIPIENT, ORIGINAL_RECIPIENT and the like: kept.
	cmd.Env = append(os.Environ(), "HOME="+home, "PATH=/usr/local/bin:/usr/bin:/bin")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "pipe script did not start")
		return exUnavailable
	}
	// On the child, not this process: a memory cap on the Go runtime itself could crash it.
	_ = unix.Prlimit(cmd.Process.Pid, unix.RLIMIT_CPU, &unix.Rlimit{Cur: 60, Max: 60}, nil)
	_ = unix.Prlimit(cmd.Process.Pid, unix.RLIMIT_AS, &unix.Rlimit{Cur: 1 << 30, Max: 1 << 30}, nil)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
	case <-time.After(pipeTimeout):
		// The whole process group: a hanging script must not hold the delivery agent.
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
		fmt.Fprintf(os.Stderr, "pipe script timed out after %s\n", pipeTimeout)
		return exUnavailable
	}
	code := 0
	if err != nil {
		code = exUnavailable
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		}
	}
	switch code {
	case 0, exTempFail: // a script may ask for a retry
		return code
	}
	fmt.Fprintf(os.Stderr, "pipe script failed (status %d)\n", code)
	return exUnavailable
}
