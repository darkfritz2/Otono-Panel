package main

// Container apps (docs/CONTAINERS.md): rootless Podman. Each container is a system unit of this
// panel that runs podman as the account's own Linux user. The unit has the name, User= and PORT= of
// the other apps (apps.go), so suspend, move, rename, terminate and the domain proxy treat it as one.
//
// A system unit and not the user's own systemd (linger, Quadlet): the account could edit that one,
// and the limits would not be root's.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"otonopanel/v3/internal/containers"
)

const (
	podmanBinary = "/usr/bin/podman"
	// Root's alone: the variables of each container, secrets included. systemd hands a unit its own
	// file (LoadCredential), so no value is in a unit file or on a command line.
	containerEnvDir = "/etc/otono/containers"
	containerRunDir = "/run/otono-containers" // <uid>: podman's runtime state, gone at a reboot
	// containerStore holds the images and layers, below the home. It is left out of backups and
	// scans: the files belong to the container's user numbers, and images are pulled again.
	containerStore = ".local/share/containers"
	// containerAuthDir holds a private registry's login while its image is pulled: <uid>, readable by
	// that account only. Root owns the folder, so nobody can plant a link there.
	containerAuthDir = "/run/otono-registry"
	subIDCount       = 65536
	containerTasks   = 512
)

// containerEnvRE finds the variables file in a unit's text.
var (
	containerEnvRE = regexp.MustCompile(`(?m)^LoadCredential=env:(/etc/otono/containers/[0-9]+\.env)$`)
	containerArgRE = regexp.MustCompile(`^[A-Za-z0-9._/:@=,+-]+$`)
)

// podmanGlobals go before every podman command: run, pull and rm must look at the same storage.
// The database lives in the runtime folder (transient store): it records the home's path, which a
// move or a rename of the account changes.
var podmanGlobals = []string{"--cgroup-manager=cgroupfs", "--transient-store=true"}

// containerEnviron: podman finds its runtime folder here (the account has no login session), and
// reads the distribution's settings, not ones from the home. HOME comes from User=.
func containerEnviron(uid int) []string {
	return []string{"XDG_RUNTIME_DIR=" + containerRunDir + "/" + strconv.Itoa(uid), "CONTAINERS_CONF=/usr/share/containers/containers.conf"}
}

// containerProperties are the unit settings every podman process of the account needs. No
// NoNewPrivileges or PrivateTmp here: newuidmap gets its capability from its file, and the store
// must be seen from one place.
func containerProperties(username string, uid int) []string {
	return []string{"User=" + username, "Group=" + username, fmt.Sprintf("Slice=user-%d.slice", uid), "Delegate=yes", "UMask=0022", "WorkingDirectory=/",
		fmt.Sprintf("RuntimeDirectory=otono-containers/%d", uid), "RuntimeDirectoryMode=0700", "RuntimeDirectoryPreserve=yes"}
}

// containerOrder is the payload of container.deploy.
type containerOrder struct {
	containers.Spec
	ID       int64 `json:"id"`
	HostPort int   `json:"port"`
	LinkPort int   `json:"linkPort"` // another app of the account this container may call
	Pull     bool  `json:"pull"`     // fetch the newest image of the tag
	// Login is for a private registry; PanelAddresses are the servers that must not be one.
	Login          *containers.Login `json:"registryLogin"`
	PanelAddresses []string          `json:"panelAddresses"`
}

// containerUnit renders the unit. Every value was checked (containers.Validate); the last check here
// refuses an argument systemd would read as more than plain text.
func containerUnit(o containerOrder, username, home string, uid int) (string, error) {
	args := append([]string{podmanBinary}, podmanGlobals...)
	args = append(args, "run", "--name="+o.Name, "--replace", "--rm", "--detach",
		// journald and not passthrough: there the output is the journal's socket, and an image that opens
		// /dev/stderr by name (nginx) stops with "No such device or address".
		"--cgroups=split", "--sdnotify=conmon", "--log-driver=journald", "--pull=missing",
		// Its timers need the user's own systemd, and nothing here reads the result.
		"--no-healthcheck",
		// No CHOWN, SETUID or SETGID: everything the container writes belongs to the account, so the
		// quota counts it and a backup, a restore and a delete can read it.
		"--cap-drop=all", "--cap-add=dac_override,fowner,net_bind_service",
		"--security-opt=no-new-privileges", fmt.Sprintf("--pids-limit=%d", containerTasks),
		// Out of memory, the kernel ends a program of the container and not pasta, which runs under the same
		// limit: without pasta the container stays up and cannot be reached.
		"--oom-score-adj=500",
		fmt.Sprintf("--publish=127.0.0.1:%d:%d/tcp", o.HostPort, o.Port))
	// An address of its own: by default pasta gives the container the server's address, and a site on this
	// server is then looked for inside the container.
	// shortcut: IPv4 only (-4: else it copies the server's IPv6 address the same way), add an IPv6
	// address of its own when a container must reach a host that has only IPv6.
	network := "--network=pasta:-4,-a,10.0.2.100,-n,24,-g,10.0.2.2"
	if o.LinkPort > 0 {
		network += fmt.Sprintf(",-T,%d", o.LinkPort) // only this port of the server's 127.0.0.1
	}
	args = append(args, network)
	if o.RunAs > 0 {
		args = append(args, fmt.Sprintf("--userns=keep-id:uid=%d,gid=%d", o.RunAs, o.RunAs))
	} else {
		args = append(args, "--user=0:0") // the container's root is the account, whatever USER the image names
	}
	for _, v := range o.Volumes {
		args = append(args, "--volume="+filepath.Join(home, "containers", o.Name, v.Folder)+":"+v.Path+":Z")
	}
	for _, arg := range append(slices.Clone(args), o.Image) {
		if !containerArgRE.MatchString(arg) {
			return "", fmt.Errorf("invalid value %q", arg)
		}
	}
	args = append(args, "--env-file=%d/env", o.Image) // %d: the unit's credentials folder
	remove := "-" + podmanBinary + " " + strings.Join(podmanGlobals, " ") + " rm --force --ignore --volumes --time=20 " + o.Name

	b := &strings.Builder{}
	line := func(format string, a ...any) { fmt.Fprintf(b, format+"\n", a...) }
	line("[Unit]")
	line("Description=Otono container %s", o.Name)
	line("Wants=network-online.target")
	line("After=network-online.target")
	line("StartLimitIntervalSec=0") // a locked home (a move) or a registry that is down passes
	line("[Service]")
	// Not Type=forking with conmon's PID file: the account can write that file, and PID 1 opens it as it is,
	// a FIFO too, and waits. What is lost with notify is in restartContainer.
	line("Type=notify")
	line("NotifyAccess=all")
	for _, p := range containerProperties(username, uid) {
		line("%s", p)
	}
	line("KillMode=mixed")
	line("Environment=PORT=%d", o.HostPort) // the proxy finds the app by this line (siteAppPort)
	for _, e := range containerEnviron(uid) {
		line("Environment=%s", e)
	}
	line("LoadCredential=env:%s/%d.env", containerEnvDir, o.ID)
	// On the unit, which is root's: the account owns the groups below it.
	line("MemoryMax=%dM", o.MemoryMB)
	line("CPUQuota=%d%%", o.CPUPct)
	line("TasksMax=%d", containerTasks+64) // podman's own
	line("ExecStart=%s", strings.Join(args, " "))
	line("ExecStop=%s", remove)
	line("ExecStopPost=%s", remove)
	line("TimeoutStartSec=1800") // the image is pulled when it is missing
	line("TimeoutStopSec=40")
	line("Restart=always") // a server program that ends without an error has still ended
	line("RestartSec=10")
	line("[Install]")
	line("WantedBy=multi-user.target")
	return b.String(), nil
}

// containerEnvFile is the file podman reads: one NAME=value per line, taken as it is.
func containerEnvFile(env []containers.Env) string {
	b := &strings.Builder{}
	for _, e := range env {
		b.WriteString(e.Name + "=" + e.Value + "\n")
	}
	return b.String()
}

// podmanRun runs one podman command as the account, in a unit systemd itself starts: a child of the
// agent would inherit the agent's own restrictions (no suid files, private /tmp).
func podmanRun(username string, uid int, timeout time.Duration, args ...string) (string, error) {
	full := []string{}
	for _, p := range containerProperties(username, uid) {
		full = append(full, "--property="+p)
	}
	for _, e := range containerEnviron(uid) {
		full = append(full, "--setenv="+e)
	}
	return unitRun(timeout, nil, full, append(append([]string{podmanBinary}, podmanGlobals...), args...)...)
}

// pullImage downloads an image as the account, with its login when the registry is private.
func pullImage(o containerOrder, username string, uid int) error {
	policy := "missing"
	if o.Pull {
		policy = "always"
	}
	args := []string{"pull", "--quiet", "--policy=" + policy}
	if o.Login != nil {
		// Again, right before the pull: the name may lead somewhere else than when the login was stored.
		if err := o.Login.Validate(); err != nil {
			return err
		}
		text, err := o.Login.AuthFile(o.Image)
		if err != nil {
			return err
		}
		if err := containers.CheckRegistryAddresses(o.Login.Registry, o.PanelAddresses, localAddress); err != nil {
			return err
		}
		path, err := writeRegistryAuth(containerAuthDir, uid, text)
		defer os.Remove(filepath.Join(containerAuthDir, strconv.Itoa(uid)))
		if err != nil {
			return err
		}
		args = append(args, "--authfile="+path)
	}
	if out, err := podmanRun(username, uid, 30*time.Minute, append(args, o.Image)...); err != nil {
		return errors.New(lastLines(out, 3))
	}
	return nil
}

// writeRegistryAuth writes the login for one pull. The caller removes it; removeRegistryAuths takes
// what a stopped agent left.
func writeRegistryAuth(dir string, uid int, text []byte) (string, error) {
	// The agent's umask takes the bit the account needs to reach its file.
	if err := errors.Join(os.MkdirAll(dir, 0711), os.Chmod(dir, 0711)); err != nil {
		return "", err
	}
	path := filepath.Join(dir, strconv.Itoa(uid))
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400)
	if err != nil {
		return "", err
	}
	_, err = f.Write(text)
	return path, errors.Join(err, f.Chown(uid, -1), f.Close())
}

// removeRegistryAuths runs when the agent starts: a pull it did not see the end of left its login.
func removeRegistryAuths() { _ = os.RemoveAll(containerAuthDir) }

// subIDs reads /etc/subuid or /etc/subgid: whether name has a full range, and the first number
// after every range.
func subIDs(text, name string) (has bool, next int) {
	next = 524288 // SUB_UID_MIN
	for _, line := range strings.Split(text, "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) != 3 {
			continue
		}
		start, err1 := strconv.Atoi(f[1])
		count, err2 := strconv.Atoi(f[2])
		if err1 != nil || err2 != nil {
			continue
		}
		has = has || f[0] == name && count >= subIDCount
		next = max(next, start+count)
	}
	return has, next
}

// subIDMu guards /etc/subuid and /etc/subgid. Its own lock: account.rename calls renameSubIDs
// while it holds serverToolMu.
var subIDMu sync.Mutex

// ensureSubIDs gives the user the 65536 user and group numbers its containers use. useradd does it
// for a new user; an older or imported one may have none.
func ensureSubIDs(username string) error {
	missing := false
	for _, path := range []string{"/etc/subuid", "/etc/subgid"} {
		raw, _ := os.ReadFile(path)
		has, _ := subIDs(string(raw), username)
		missing = missing || !has
	}
	if !missing {
		return nil // without waiting for the locks
	}
	// useradd (account.provision, under serverToolMu) picks a range too. Same order as a rename.
	serverToolMu.Lock()
	defer serverToolMu.Unlock()
	subIDMu.Lock()
	defer subIDMu.Unlock()
	for _, f := range [][2]string{{"/etc/subuid", "--add-subuids"}, {"/etc/subgid", "--add-subgids"}} {
		raw, err := os.ReadFile(f[0])
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		has, next := subIDs(string(raw), username)
		if has {
			continue
		}
		if out, err := runFor(time.Minute, "usermod", f[1], fmt.Sprintf("%d-%d", next, next+subIDCount-1), username); err != nil {
			return fmt.Errorf("user numbers for containers: %s", lastLines(out, 2))
		}
	}
	return nil
}

// renameSubIDText moves the ranges of one name to another.
func renameSubIDText(text, oldName, newName string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if rest, ok := strings.CutPrefix(line, oldName+":"); ok {
			lines[i] = newName + ":" + rest
		}
	}
	return strings.Join(lines, "\n")
}

// renameSubIDs follows a renamed account: usermod -l leaves both files alone, and a later account
// of the old name would share the numbers.
func renameSubIDs(oldName, newName string) error {
	subIDMu.Lock()
	defer subIDMu.Unlock()
	for _, path := range []string{"/etc/subuid", "/etc/subgid"} {
		raw, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if text := renameSubIDText(string(raw), oldName, newName); text != string(raw) {
			if err := writeKeepingOwner(path, []byte(text)); err != nil {
				return err
			}
		}
	}
	return nil
}

// restartContainer starts a container's unit again. podman may have ended before systemd reads its "ready", which
// systemd then ignores: the start fails with "protocol" although nothing is wrong, so it is tried again.
func restartContainer(unit string) (string, error) {
	for try := 1; ; try++ {
		out, err := runFor(5*time.Minute, "systemctl", "restart", unit)
		if err == nil || try == 3 {
			return out, err
		}
		if result, showErr := outFor(10*time.Second, "systemctl", "show", "--property=Result", "--value", unit); showErr != nil || strings.TrimSpace(string(result)) != "protocol" {
			return out, err
		}
	}
}

// startAppUnit starts an app unit after a suspend, a move or a rename. A container is not waited
// for: it may have to pull its image, and during a move its home is still locked (it tries again).
func startAppUnit(unit string) (string, error) {
	args := []string{"start", unit}
	if raw, err := os.ReadFile("/etc/systemd/system/" + unit + ".service"); err == nil && containerEnvRE.Match(raw) {
		args = []string{"start", "--no-block", unit}
	}
	return runFor(60*time.Second, "systemctl", args...)
}

// appUnitHome gives an app unit its home's new path. In a container's unit only the volumes name the
// home: an image may hold the same path (/home/node), which stays.
func appUnitHome(text, from, to string) string {
	if containerEnvRE.MatchString(text) {
		return strings.ReplaceAll(text, "--volume="+from+"/", "--volume="+to+"/")
	}
	return moveHomeText(text, from, to)
}

// stopContainers stops the account's containers before its home is closed: podman reads its store
// there to stop one cleanly, and a killed database may lose data. It names the units that ran.
func stopContainers(username string) []string {
	ran := []string{}
	for _, unit := range accountAppUnits(username) {
		raw, err := os.ReadFile("/etc/systemd/system/" + unit + ".service")
		if err != nil || !containerEnvRE.Match(raw) {
			continue
		}
		if appUnitUp(unit) {
			ran = append(ran, unit)
		}
		_, _ = runFor(time.Minute, "systemctl", "stop", unit)
		clearFailed(unit)
	}
	return ran
}

// appUnitUp reports whether an app's unit runs or is about to: between two tries it is "activating",
// and who stops it then must start it again too.
func appUnitUp(unit string) bool {
	out, err := runFor(10*time.Second, "systemctl", "show", "--property=ActiveState", "--value", unit)
	return err == nil && slices.Contains([]string{"active", "activating", "reloading"}, strings.TrimSpace(out))
}

// clearFailed forgets the result of a unit that was stopped on purpose: many programs end with an
// error code on SIGTERM, and the unit would stay "failed", also after its file is gone.
func clearFailed(unit string) { _ = exec.Command("systemctl", "reset-failed", unit).Run() }

// pauseContainers stops the account's containers while a restore writes their data folders: a
// database that runs on would mix its open files with the restored ones. The result starts them.
func pauseContainers(username string) (resume func()) {
	ran := stopContainers(username)
	return func() {
		for _, unit := range ran {
			if out, err := startAppUnit(unit); err != nil {
				log.Printf("start %s after a restore: %s", unit, lastLines(out, 2))
			}
		}
	}
}

// containerStoreOut reports whether backups and scans leave the container store out. Without Podman
// on the server the folder is the account's own files, like any other.
func containerStoreOut() bool { return fileExists(podmanBinary) }

// containerEnvTaken reports whether a unit other than this one reads the variables file: the number
// comes with the payload, and a wrong one would replace another account's variables.
func containerEnvTaken(dir, unit, path string) bool {
	units, _ := filepath.Glob(filepath.Join(dir, "otono-app-*.service"))
	for _, file := range units {
		raw, err := os.ReadFile(file)
		if m := containerEnvRE.FindSubmatch(raw); err == nil && m != nil && string(m[1]) == path && filepath.Base(file) != unit+".service" {
			return true
		}
	}
	return false
}

// removeContainerFiles deletes what a container's unit left outside the home. unitText may be the
// unit of another kind of app: then there is nothing.
func removeContainerFiles(unitText string) {
	if m := containerEnvRE.FindStringSubmatch(unitText); m != nil {
		_ = os.Remove(m[1])
	}
}

// removeContainerRun deletes podman's runtime state of an account whose containers are stopped: its
// database holds the path of the home. RemoveAll does not follow links.
func removeContainerRun(uid int) {
	if uid >= 1000 {
		_ = os.RemoveAll(filepath.Join(containerRunDir, strconv.Itoa(uid)))
	}
}

// containerEngine is the container.engine operation: is Podman there, or install it.
func containerEngine(payload map[string]any) (map[string]any, error) {
	if str(payload, "action") == "install" {
		jobStep(payload, "installing podman")
		if err := ensureTool(podmanBinary, "podman"); err != nil {
			return nil, err
		}
	}
	result := map[string]any{"installed": fileExists(podmanBinary), "memoryAvailableMb": memAvailableMB()}
	if fileExists(podmanBinary) {
		if out, err := runFor(20*time.Second, "rpm", "-q", "--qf", "%{VERSION}", "podman"); err == nil {
			result["version"] = out
		}
	}
	return result, nil
}

// containerAccount checks the account of a container operation.
func containerAccount(payload map[string]any) (username, home string, uid int, err error) {
	username = str(payload, "username")
	if home, err = cleanManagedHome(str(payload, "homeDir")); err != nil {
		return "", "", 0, err
	}
	if err = panelUserHome(username, home); err != nil {
		return "", "", 0, err
	}
	_, uid, err = panelUser(username)
	return username, home, uid, err
}

// containerDeploy is the container.deploy operation: it pulls the image, writes the unit and
// (re)starts it. Until the image is there, a running older version is not touched.
func containerDeploy(payload map[string]any) (map[string]any, error) {
	username, home, uid, err := containerAccount(payload)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	var o containerOrder
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, errors.New("invalid container")
	}
	if err := o.Validate(); err != nil {
		return nil, err
	}
	if o.ID <= 0 || o.HostPort < appPortMin || o.HostPort > appPortMax {
		return nil, errors.New("invalid app number or port")
	}
	if o.LinkPort != 0 && (o.LinkPort == o.HostPort || siteAppPort(map[string]any{"appPort": o.LinkPort}, username) == 0) {
		return nil, errors.New("the app to connect to is not a running app of this account: start it first")
	}
	if !accountActive(username) {
		return nil, errors.New("the account is suspended")
	}
	if !fileExists(podmanBinary) {
		return nil, errors.New("containers are not installed on this server: an administrator turns them on")
	}
	unit := appUnitName(username, o.Name)
	if err := appUnitOwnedBy(unit, username); err != nil {
		return nil, err
	}
	envFile := filepath.Join(containerEnvDir, strconv.FormatInt(o.ID, 10)+".env")
	if containerEnvTaken("/etc/systemd/system", unit, envFile) {
		return nil, errors.New("this number belongs to another container")
	}
	text, err := containerUnit(o, username, home, uid)
	if err != nil {
		return nil, err
	}
	unlock, err := lockAccount(username)
	if err != nil {
		return nil, err
	}
	defer unlock()
	var disk syscall.Statfs_t
	if err := syscall.Statfs(home, &disk); err == nil && disk.Bavail*uint64(disk.Bsize) < 2<<30 {
		return nil, errors.New("less than 2 GB of disk space is free on the server")
	}
	if err := ensureSubIDs(username); err != nil {
		return nil, err
	}
	// As the user: a root mkdir would follow a link the user planted.
	folders := []string{filepath.Join(home, "containers", o.Name)}
	for _, v := range o.Volumes {
		folders = append(folders, filepath.Join(folders[0], v.Folder))
	}
	if out, err := userRun(username, home, 30*time.Second, "", nil, append([]string{"/bin/sh", "-c", `umask 077 && mkdir -p -- "$@"`, "sh"}, folders...)...); err != nil {
		return nil, fmt.Errorf("data folder: %s", lastLines(out, 2))
	}
	jobStep(payload, "pulling %s", o.Image)
	if err := pullImage(o, username, uid); err != nil {
		return nil, fmt.Errorf("the image %s could not be pulled: %w", o.Image, err)
	}
	if err := os.MkdirAll(containerEnvDir, 0700); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(envFile, []byte(containerEnvFile(o.Env)), 0600); err != nil {
		return nil, err
	}
	if err := writeFileAtomic("/etc/systemd/system/"+unit+".service", []byte(text), 0644); err != nil {
		return nil, err
	}
	if out, err := runFor(time.Minute, "systemctl", "daemon-reload"); err != nil {
		return nil, fmt.Errorf("daemon-reload: %s", lastLines(out, 2))
	}
	if out, err := runFor(time.Minute, "systemctl", "enable", unit); err != nil {
		return nil, fmt.Errorf("enable: %s", lastLines(out, 2))
	}
	jobStep(payload, "starting the container")
	_, err = restartContainer(unit)
	if err == nil {
		time.Sleep(5 * time.Second) // many images stop at once when a setting is missing
		_, err = runFor(10*time.Second, "systemctl", "is-active", "--quiet", unit)
	}
	if err != nil {
		_, _ = runFor(2*time.Minute, "systemctl", "disable", "--now", unit) // or it starts and ends for ever
		return nil, errors.New("the container does not stay up: its log says why. An image that changes its user by itself needs the number of that user in \"User number in the container\"")
	}
	if o.Pull {
		_, _ = podmanRun(username, uid, 5*time.Minute, "image", "prune", "--force") // the version before it
	}
	return map[string]any{"unit": unit, "active": true}, nil
}

// containerControl is the container.control operation.
func containerControl(payload map[string]any) (map[string]any, error) {
	username, home, uid, err := containerAccount(payload)
	if err != nil {
		return nil, err
	}
	name := str(payload, "name")
	if !containers.ValidName(name) {
		return nil, errors.New("invalid app name")
	}
	unit := appUnitName(username, name)
	if err := appUnitOwnedBy(unit, username); err != nil {
		return nil, err
	}
	path := "/etc/systemd/system/" + unit + ".service"
	raw, err := os.ReadFile(path)
	action := str(payload, "action")
	// A container that never started has no unit: it can still be deleted.
	if action != "delete" && (err != nil || !containerEnvRE.Match(raw)) {
		return nil, errors.New("the container is not on the server yet: start it")
	}
	switch action {
	case "stop": // disabled as well: a reboot does not bring it back
		if out, err := runFor(2*time.Minute, "systemctl", "disable", "--now", unit); err != nil {
			return nil, errors.New(lastLines(out, 2))
		}
		clearFailed(unit)
		return map[string]any{"active": false}, nil
	case "restart":
		if !accountActive(username) {
			return nil, errors.New("the account is suspended")
		}
		if out, err := restartContainer(unit); err != nil {
			return nil, errors.New("the container did not start, see its log: " + lastLines(out, 1))
		}
		return map[string]any{"active": true}, nil
	case "logs":
		// since: an earlier account may have had a unit of this name.
		out, err := runFor(30*time.Second, "journalctl", "--unit="+unit, fmt.Sprintf("--since=@%d", intValue(payload, "since", 0)), "--lines=300", "--no-pager", "--output=short-iso", "--no-hostname")
		if err != nil {
			return nil, errors.New(lastLines(out, 2))
		}
		return map[string]any{"text": strings.ToValidUTF8(out, "?")}, nil
	case "usage":
		out, err := runFor(10*time.Second, "systemctl", "show", unit, "--property=ActiveState,MemoryCurrent,CPUUsageNSec,TasksCurrent,ActiveEnterTimestamp")
		if err != nil {
			return nil, errors.New(lastLines(out, 2))
		}
		return containerUsage(out), nil
	case "delete":
		return containerDelete(payload, username, home, uid, unit, path, string(raw))
	}
	return nil, errors.New("invalid container action")
}

// containerUsage reads the output of systemctl show. A stopped unit has "[not set]" or the largest
// number there is.
func containerUsage(text string) map[string]any {
	values := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			values[k] = v
		}
	}
	number := func(key string) int64 {
		n, err := strconv.ParseInt(values[key], 10, 64)
		if err != nil {
			return 0
		}
		return n
	}
	return map[string]any{"state": values["ActiveState"], "memoryMb": number("MemoryCurrent") >> 20, "cpuSeconds": number("CPUUsageNSec") / 1e9,
		"tasks": number("TasksCurrent"), "since": values["ActiveEnterTimestamp"]}
}

// containerDelete removes the container, its image when no other container of the account uses it,
// and, when asked, its data folder.
func containerDelete(payload map[string]any, username, home string, uid int, unit, path, text string) (map[string]any, error) {
	if text != "" && !containerEnvRE.MatchString(text) {
		return nil, errors.New("this app is not a container")
	}
	if text != "" {
		_ = exec.Command("systemctl", "disable", "--now", unit).Run()
		clearFailed(unit)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		removeContainerFiles(text)
		_ = exec.Command("systemctl", "daemon-reload").Run()
	}
	result := map[string]any{"deleted": true}
	if image := str(payload, "image"); containers.Registry(image) != "" && fileExists(podmanBinary) && accountActive(username) {
		used := false
		for _, other := range accountAppUnits(username) {
			raw, _ := os.ReadFile("/etc/systemd/system/" + other + ".service")
			used = used || strings.Contains(string(raw), " "+image+"\n")
		}
		if !used {
			if out, err := podmanRun(username, uid, 5*time.Minute, "image", "rm", "--ignore", image); err != nil {
				result["warning"] = "the image stays on the disk: " + lastLines(out, 1)
			}
		}
	}
	if boolValue(payload, "deleteData") {
		// As the user, and everything in it is the user's. A folder the app closed is opened first.
		if out, err := userRun(username, home, 10*time.Minute, "", nil, "/bin/sh", "-c", `[ -L "$1" ] || [ ! -e "$1" ] || chmod -R u+rwX -- "$1"; rm -rf -- "$1"`, "sh", filepath.Join(home, "containers", str(payload, "name"))); err != nil {
			return nil, fmt.Errorf("the container is gone, its data folder is not: %s", lastLines(out, 2))
		}
	}
	return result, nil
}
