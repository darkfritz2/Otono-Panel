package main

// The older per-account isolation options (account.isolation): memory, CPU and process
// limits, and an SFTP-only SSH jail. Server-wide isolation is in
// host_isolation.go, the jailed shell in jailshell.go.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// fstabMu serialises the agent's own edits of /etc/fstab (jail lines added and removed).
var fstabMu sync.Mutex

const jailsRoot = "/var/lib/otono/jails"

// jailFstabLine is the bind-mount line setupSSHJail writes for an account. nofail: a home
// that is missing at boot (its disk did not mount) must not stop the server in emergency mode.
func jailFstabLine(home, mountPoint string) string {
	return home + " " + mountPoint + " none bind,nofail 0 0"
}

// jailFstabLineOld is the line builds before 2026-12-18 wrote.
func jailFstabLineOld(home, mountPoint string) string {
	return home + " " + mountPoint + " none bind 0 0"
}

// isolationConfig is stored per account in /etc/otono/isolation/<user>.json.
type isolationConfig struct {
	Username string `json:"username"`
	Home     string `json:"home"`
	UID      int    `json:"uid"`
	MemoryMB int    `json:"memoryMb"`
	CPUPct   int    `json:"cpuPct"`
	SSHJail  bool   `json:"sshJail"`
	Cgroups  bool   `json:"cgroups"`
}

func isolationDir() string { return "/etc/otono/isolation" }

// boolValue returns payload[key] if it is a bool, else false.
func boolValue(payload map[string]any, key string) bool {
	value, _ := payload[key].(bool)
	return value
}

// isolationLimits sets the account's limits on its user slice, where its PHP, apps, cron
// jobs and logins run. Limits not given stay as the package set them. A later change of the
// package or of the account's limits (account.resources) replaces them.
func isolationLimits(cfg isolationConfig) error {
	args := []string{"set-property", fmt.Sprintf("user-%d.slice", cfg.UID), "TasksMax=512"}
	if cfg.MemoryMB > 0 {
		args = append(args, fmt.Sprintf("MemoryMax=%dM", cfg.MemoryMB))
	}
	if cfg.CPUPct > 0 {
		args = append(args, fmt.Sprintf("CPUQuota=%d%%", cfg.CPUPct))
	}
	if out, err := runFor(30*time.Second, "systemctl", args...); err != nil {
		return fmt.Errorf("set-property: %s", lastLines(out, 3))
	}
	return nil
}

// setupSSHJail limits the account's SSH logins to SFTP inside a chroot that holds only a
// bind mount of its home.
func setupSSHJail(cfg isolationConfig) error {
	jail := filepath.Join(jailsRoot, cfg.Username)
	if err := os.MkdirAll(jail, 0755); err != nil {
		return err
	}
	_ = os.Chown(jail, 0, 0)
	_ = os.Chmod(jail, 0755)
	mountPoint := filepath.Join(jail, strings.TrimPrefix(cfg.Home, "/"))
	if !strings.HasPrefix(mountPoint, jail+"/") {
		return fmt.Errorf("jail path escapes %s", jail)
	}
	// Already bound (a second save, or after a reboot via fstab): the mount point is then the
	// home itself, which must keep its owner and mode, and a second bind would stack.
	if !hostMounts()[mountPoint] {
		if err := os.MkdirAll(mountPoint, 0755); err != nil {
			return err
		}
		for _, path := range []string{filepath.Dir(mountPoint), mountPoint} {
			_ = os.Chown(path, 0, 0)
			_ = os.Chmod(path, 0755)
		}
		// sshd's ChrootDirectory must be root-owned, so the home is bind-mounted inside a root-owned jail.
		// In the host namespace: the agent's own (PrivateTmp) is invisible to sshd.
		if err := hostRun("mount", "--bind", cfg.Home, mountPoint); err != nil {
			return fmt.Errorf("bind home: %w", err)
		}
	}
	// The new line first: a crash in between must not leave the jail without one.
	if err := addFstabLine(jailFstabLine(cfg.Home, mountPoint)); err != nil {
		return fmt.Errorf("fstab: %w", err) // without it the jail is empty after a reboot
	}
	if err := dropFstabLines(jailFstabLineOld(cfg.Home, mountPoint)); err != nil {
		return err
	}
	configPath := "/etc/ssh/sshd_config.d/99-otono-" + cfg.Username + ".conf"
	config := fmt.Sprintf(`Match User %s
    ChrootDirectory %s
    ForceCommand internal-sftp -d /home/%%u
    AllowTcpForwarding no
    X11Forwarding no
    PermitTunnel no
    PermitTTY no
`, cfg.Username, jail)
	if err := os.WriteFile(configPath, []byte(config), 0644); err != nil {
		return err
	}
	if out, err := exec.Command("sshd", "-t").CombinedOutput(); err != nil {
		_ = os.Remove(configPath)
		return fmt.Errorf("sshd test: %s", strings.TrimSpace(string(out)))
	}
	if err := exec.Command("systemctl", "reload", "sshd").Run(); err != nil {
		return fmt.Errorf("sshd reload: %w", err)
	}
	return nil
}

// isolationApply saves the account's isolation settings and applies the limits and SSH jail they ask for.
func isolationApply(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home := str(payload, "homeDir")
	// The home ends up in a host bind mount and in /etc/fstab: exactly /home[2]/<name>, no
	// spaces, and the account's own passwd home.
	home, err := cleanManagedHome(home)
	if !usernameRE.MatchString(username) || err != nil || strings.ContainsAny(home, " \t\r\n\\") {
		return nil, fmt.Errorf("invalid account")
	}
	u, err := user.Lookup(username)
	if err != nil {
		return nil, err
	}
	if filepath.Clean(u.HomeDir) != home {
		return nil, fmt.Errorf("home does not belong to the account")
	}
	uid, _ := strconv.Atoi(u.Uid)
	cfg := isolationConfig{Username: username, Home: home, UID: uid, MemoryMB: intValue(payload, "memoryMb", 0), CPUPct: intValue(payload, "cpuPct", 0), SSHJail: boolValue(payload, "sshJail"), Cgroups: boolValue(payload, "cgroups")}
	if err := os.MkdirAll(isolationDir(), 0700); err != nil {
		return nil, err
	}
	raw, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(filepath.Join(isolationDir(), username+".json"), raw, 0600); err != nil {
		return nil, err
	}
	applied := map[string]any{"username": username, "uid": uid}
	if cfg.Cgroups {
		if err := isolationLimits(cfg); err != nil {
			return nil, err
		}
		applied["cgroup"] = fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%d.slice", uid)
	}
	if cfg.SSHJail {
		if err := setupSSHJail(cfg); err != nil {
			return nil, err
		}
		applied["sshJail"] = true
	}
	return applied, nil
}

// isolationDisable removes the saved settings, the SSH jail config, the jail's bind mount
// and its fstab line. The limits stay until account.resources sets the package's again.
// accountTerminate calls it too, while the passwd entry still exists.
func isolationDisable(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	if !usernameRE.MatchString(username) {
		return nil, fmt.Errorf("invalid account")
	}
	settings := filepath.Join(isolationDir(), username+".json")
	home := ""
	if raw, err := os.ReadFile(settings); err == nil {
		var cfg isolationConfig
		if json.Unmarshal(raw, &cfg) == nil {
			home = cfg.Home
		}
	}
	if home == "" {
		home = str(payload, "homeDir") // terminate passes the home it checked
	}
	if home == "" {
		if u, err := user.Lookup(username); err == nil {
			home = u.HomeDir
		}
	}
	_ = os.Remove(settings)
	// Every step runs even when one fails: a retry finds the conf and json gone, so a
	// skipped unmount or fstab line would stay for good.
	var errs []error
	if os.Remove("/etc/ssh/sshd_config.d/99-otono-"+username+".conf") == nil {
		if out, err := exec.Command("systemctl", "reload", "sshd").CombinedOutput(); err != nil {
			errs = append(errs, fmt.Errorf("sshd reload: %s", strings.TrimSpace(string(out))))
		}
	}
	if home, err := cleanManagedHome(home); err == nil {
		errs = append(errs, sshJailUnmount(username, home))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return map[string]any{"disabled": true}, nil
}

// sshJailUnmount undoes setupSSHJail's bind mount and fstab line: a line left for a deleted
// home makes the next boot fail that mount (local-fs.target, emergency mode).
func sshJailUnmount(username, home string) error {
	jail := filepath.Join(jailsRoot, username)
	mountPoint := filepath.Join(jail, strings.TrimPrefix(home, "/"))
	// -l: an open SFTP session must not block it; the jail config is already gone.
	// The loop also takes off binds an older version stacked on the same point.
	var unmountErr error
	for i := 0; i < 5 && hostMounts()[mountPoint]; i++ {
		if err := hostRun("umount", "-l", mountPoint); err != nil {
			unmountErr = err
			break
		}
	}
	// os.Remove only takes empty folders, and refuses one that is still a mount point.
	for dir := mountPoint; strings.HasPrefix(dir, jail+"/") || dir == jail; dir = filepath.Dir(dir) {
		_ = os.Remove(dir)
	}
	// The fstab line goes even if the unmount failed: the live mount ends at reboot, the line would not.
	return errors.Join(unmountErr, dropFstabLines(jailFstabLine(home, mountPoint), jailFstabLineOld(home, mountPoint)))
}

// addFstabLine appends line to /etc/fstab unless it is there.
func addFstabLine(line string) error {
	fstabMu.Lock()
	defer fstabMu.Unlock()
	fstab, err := os.ReadFile("/etc/fstab")
	if err != nil {
		return err
	}
	if containsLine(string(fstab), line) {
		return nil
	}
	file, err := os.OpenFile("/etc/fstab", os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	prefix := "" // a newline only where the file lacks one: no blank line per jail
	if len(fstab) > 0 && fstab[len(fstab)-1] != '\n' {
		prefix = "\n"
	}
	_, werr := file.WriteString(prefix + line + "\n")
	return errors.Join(werr, file.Close())
}

// dropFstabLines removes an account's jail lines from /etc/fstab, keeping a backup.
func dropFstabLines(lines ...string) error {
	fstabMu.Lock()
	defer fstabMu.Unlock()
	info, err := os.Stat("/etc/fstab")
	if err != nil {
		return err
	}
	raw, err := os.ReadFile("/etc/fstab")
	if err != nil {
		return err
	}
	kept, changed := string(raw), false
	for _, line := range lines {
		next, dropped := dropLine(kept, line)
		kept, changed = next, changed || dropped
	}
	if !changed {
		return nil
	}
	if err := writeFileAtomic("/etc/fstab.otono-bak", raw, info.Mode().Perm()); err != nil {
		return fmt.Errorf("back up /etc/fstab: %w", err)
	}
	if err := writeFileAtomic("/etc/fstab", []byte(kept), info.Mode().Perm()); err != nil {
		return fmt.Errorf("write /etc/fstab: %w", err)
	}
	// A renamed file keeps the temp file's owner (the agent's group) and label.
	_ = os.Chown("/etc/fstab", 0, 0)
	_ = os.Chown("/etc/fstab.otono-bak", 0, 0)
	_ = exec.Command("restorecon", "/etc/fstab", "/etc/fstab.otono-bak").Run()
	return nil
}

// dropLine removes every line equal to value (ignoring surrounding spaces) and says whether
// one was there. Only exact lines go: another account's jail line never matches.
func dropLine(text, value string) (string, bool) {
	lines := strings.Split(text, "\n")
	kept := lines[:0:0]
	for _, line := range lines {
		if strings.TrimSpace(line) != value {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n"), len(kept) != len(lines)
}
