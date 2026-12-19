package main

// System updates (dnf) and the reboot, for Server configuration > System updates.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

const (
	osUpdateUnit   = "otono-os-update"
	osUpdateLog    = "/var/log/otono-os-update.log"
	osUpdateResult = "/var/lib/otono-agent/os-update.result"
)

// osUpdateCommands are the only commands the unit runs.
var osUpdateCommands = map[string]string{
	"check":    "dnf -q -y makecache --refresh",
	"all":      "dnf -y --refresh upgrade",
	"security": "dnf -y --refresh upgrade --security",
}

// osPackageRE is one line of dnf check-update: name.arch, version, repository.
var osPackageRE = regexp.MustCompile(`^(\S+)\.(\w+)\s+(\S+)\s+(\S+)\s*$`)

// osUpdateList reads dnf check-update. The packages after "Obsoleting Packages" are replaced
// ones, with their replacement: not updates of their own.
func osUpdateList(out string, security map[string]bool) []map[string]any {
	list := []map[string]any{}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.ToLower(line), "obsoleting") {
			break
		}
		if m := osPackageRE.FindStringSubmatch(line); m != nil {
			list = append(list, map[string]any{"name": m[1], "arch": m[2], "version": m[3], "repo": m[4], "security": security[m[1]+"."+m[2]]})
		}
	}
	return list
}

// osPackageNVRA splits name-[epoch:]version-release.arch into name.arch.
var osPackageNVRA = regexp.MustCompile(`^(.+)-[^-]+-[^-]+\.(\w+)$`)

func osSecurityList(out string) map[string]bool {
	names := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 3 {
			if m := osPackageNVRA.FindStringSubmatch(f[2]); m != nil {
				names[m[1]+"."+m[2]] = true
			}
		}
	}
	return names
}

// osUpdates lists the updates dnf knows of since its last check, and the state of the last run.
func osUpdates() (map[string]any, error) {
	result := map[string]any{"running": osUpdateRunning(), "rebootScheduled": fileExists("/run/systemd/shutdown/scheduled")}
	if info, err := os.Stat(osUpdateLog); err == nil {
		raw, _ := os.ReadFile(osUpdateLog)
		state, _ := os.ReadFile(osUpdateResult)
		result["last"] = map[string]any{"time": info.ModTime().UTC(), "log": lastLines(string(raw), 40), "state": strings.TrimSpace(string(state))}
	}
	if osUpdateRunning() { // dnf holds its lock
		return result, nil
	}
	sec, _ := runFor(time.Minute, "dnf", "-q", "--cacheonly", "updateinfo", "list", "--security")
	out, err := runFor(time.Minute, "dnf", "-q", "--cacheonly", "check-update")
	var exit *exec.ExitError
	if err != nil && !(errors.As(err, &exit) && exit.ExitCode() == 100) { // 100: there are updates
		result["error"] = lastLines(out, 3)
	}
	result["packages"] = osUpdateList(out, osSecurityList(sec))
	// Exit code 1: a library, a service or the kernel changed since the server started.
	_, err = runFor(time.Minute, "dnf", "-q", "needs-restarting", "-r")
	result["rebootNeeded"] = errors.As(err, &exit) && exit.ExitCode() == 1
	return result, nil
}

func osUpdateRunning() bool {
	out, _ := exec.Command("systemctl", "is-active", osUpdateUnit).Output()
	state := strings.TrimSpace(string(out))
	return state == "active" || state == "activating"
}

// osUpdate starts a check or an upgrade in a unit of its own: it outlives the agent and is
// outside its sandbox (RestrictSUIDSGID fails a package with a setuid file).
func osUpdate(payload map[string]any) (map[string]any, error) {
	command, ok := osUpdateCommands[str(payload, "action")]
	if !ok {
		return nil, errors.New("invalid action")
	}
	if osUpdateRunning() {
		return nil, errors.New("an update is running already")
	}
	if fileExists("/run/systemd/shutdown/scheduled") {
		return nil, errors.New("a reboot is scheduled: cancel it first")
	}
	script := fmt.Sprintf("umask 077; echo %s > %s; %s > %s 2>&1; code=$?; [ $code = 0 ] && echo completed > %s || echo failed > %s; exit $code",
		"running", osUpdateResult, command, osUpdateLog, osUpdateResult, osUpdateResult)
	if err := os.MkdirAll("/var/lib/otono-agent", 0700); err != nil {
		return nil, err
	}
	if out, err := runFor(30*time.Second, "systemd-run", "--unit="+osUpdateUnit, "--collect", "--quiet", "--setenv=LC_ALL=C", "--", "/bin/sh", "-c", script); err != nil {
		return nil, fmt.Errorf("start the update: %s", lastLines(out, 2))
	}
	return map[string]any{"started": true}, nil
}

// osReboot schedules a reboot one minute from now, or takes it back.
func osReboot(payload map[string]any) (map[string]any, error) {
	args := []string{"-r", "+1", "Reboot from Otono Panel"}
	if cancel, _ := payload["cancel"].(bool); cancel {
		args = []string{"-c"}
	} else if osUpdateRunning() {
		return nil, errors.New("an update is running: a reboot now would break it")
	}
	if out, err := runFor(30*time.Second, "shutdown", args...); err != nil {
		return nil, fmt.Errorf("shutdown: %s", lastLines(out, 2))
	}
	return map[string]any{"ok": true}, nil
}
