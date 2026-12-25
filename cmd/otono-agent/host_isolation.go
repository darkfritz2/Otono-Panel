package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"otonopanel/v3/internal/layout"
)

// Server-wide account isolation, the first stage of the account cage:
//   - homes closed to other accounts (0710 plus an ACL for the web servers);
//   - /proc showing each user only their own processes (hidepid);
//   - a private /tmp and /var/tmp per account login (pam_namespace, SSH and cron).

const (
	hidepidUnit      = "otono-hidepid.service"
	hidepidUnitFile  = "/etc/systemd/system/" + hidepidUnit
	procGroup        = "otonoproc"
	tmpNamespaceFile = "/etc/security/namespace.d/otono.conf"
	// Instance parents stay out of the world-writable /tmp, where an account could
	// pre-create another account's instance folder.
	tmpInstanceRoot = "/var/lib/otono-tmp-inst"
	cronPAMFile     = "/etc/pam.d/crond"
	logindDropIn    = "/etc/systemd/system/systemd-logind.service.d/otono-hidepid.conf"
)

// cronPAMLines go before crond's system-auth session include. PAM has no trailing
// comments, so the marker is a line of its own and removal matches all three exactly.
var cronPAMLines = []string{
	"# otono: private /tmp for accounts (root and system users skip it)",
	"session    [success=1 default=ignore] pam_succeed_if.so quiet uid < 1000",
	"session    required   pam_namespace.so",
}

// homeWebUsers are the web server users (NGINX, Apache, OpenLiteSpeed) that must still
// reach public_html through a closed home. lswrkr: OpenLiteSpeed's workers since 1.9.6
// (created by its package); nobody before that, and still its main user.
var homeWebUsers = []string{"nginx", "apache", "nobody", "lswrkr"}

// secureHome closes an account home to other accounts: mode 0710 (the group is the
// account's own) plus ACL entries giving the web servers --x. chown keeps the ACL; a
// later chmod only changes its mask.
func secureHome(home string) error {
	const undefined = ^uint32(0)
	acl := []byte{2, 0, 0, 0} // POSIX_ACL_XATTR_VERSION, little endian
	entry := func(tag, perm uint16, id uint32) {
		acl = binary.LittleEndian.AppendUint16(acl, tag)
		acl = binary.LittleEndian.AppendUint16(acl, perm)
		acl = binary.LittleEndian.AppendUint32(acl, id)
	}
	ids := []int{}
	for _, name := range homeWebUsers {
		if u, err := user.Lookup(name); err == nil {
			if id, err := strconv.Atoi(u.Uid); err == nil && id != 0 {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		return errors.New("no web server user found")
	}
	sort.Ints(ids)
	entry(0x01, 7, undefined) // owner rwx
	for _, id := range ids {
		entry(0x02, 1, uint32(id))
	}
	entry(0x04, 1, undefined) // owning group --x
	entry(0x10, 1, undefined) // mask --x
	entry(0x20, 0, undefined) // others ---
	return unix.Lsetxattr(home, "system.posix_acl_access", acl, 0)
}

// openHome sets an active account's home mode: closed (secureHome), or 0711 when the
// ACL cannot be set, so the sites keep working.
func openHome(home string) {
	if err := secureHome(home); err != nil {
		log.Printf("secure home %s: %v (left at 0711)", home, err)
		_ = os.Chmod(home, 0711)
	}
}

// symlinkBase is where NGINX starts checking symlink owners for a document root: the
// account home (root-owned path above it), so a docroot swapped for a symlink to another
// account's folder is refused too.
func symlinkBase(root string) string {
	if home, _, ok := homeSplit(filepath.Clean(root)); ok {
		return home
	}
	return root
}

// accountSuspended reports whether the node layout records the account as suspended.
func accountSuspended(username string) bool {
	dir, err := layout.Default().AccountDir(username)
	if err != nil {
		return false
	}
	kv, err := layout.ReadKV(filepath.Join(dir, "account.conf"))
	return err == nil && kv["status"] == "suspended"
}

// closeSuspendedHome closes a home that was opened for a copy, unless the account was unsuspended
// meanwhile: its sites would go down.
func closeSuspendedHome(username, home string) {
	if accountSuspended(username) {
		_ = os.Chmod(home, 0)
	}
}

// refreshClosedHomes rewrites the ACL of every closed (0710) active home, so a web
// server user created since then gets through.
func refreshClosedHomes() {
	for _, h := range managedHomes() {
		if info, err := os.Lstat(h.Home); err == nil && info.IsDir() && h.Status == "active" && info.Mode().Perm() == 0710 {
			if err := secureHome(h.Home); err != nil {
				log.Printf("secure home %s: %v", h.Home, err)
			}
		}
	}
}

// managedHome is one account from the node layout.
type managedHome struct{ Username, Home, Status string }

// managedHomes lists the accounts recorded in the node layout that have a valid home.
func managedHomes() []managedHome {
	homes := []managedHome{}
	files, _ := filepath.Glob(filepath.Join(layout.Default().Accounts, "*", "account.conf"))
	for _, path := range files {
		kv, err := layout.ReadKV(path)
		if err != nil {
			continue
		}
		home, err := cleanManagedHome(kv["home"])
		if err != nil {
			continue
		}
		homes = append(homes, managedHome{Username: kv["username"], Home: home, Status: kv["status"]})
	}
	return homes
}

// procHidepid returns the hidepid option of /proc as the agent sees it: a value, off or unknown.
func procHidepid() string {
	raw, _ := os.ReadFile("/proc/self/mountinfo")
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[4] != "/proc" {
			continue
		}
		for _, opt := range strings.Split(fields[len(fields)-1], ",") {
			if strings.HasPrefix(opt, "hidepid=") {
				return strings.TrimPrefix(opt, "hidepid=")
			}
		}
		return "off"
	}
	return "unknown"
}

// polyinstantiationAllowed reports whether SELinux lets pam_namespace make per-user folders.
func polyinstantiationAllowed() bool {
	out, err := runFor(10*time.Second, "getsebool", "polyinstantiation_enabled")
	if err != nil {
		return !fileExists("/sys/fs/selinux/enforce")
	} // no SELinux: nothing to allow
	return strings.HasSuffix(strings.TrimSpace(out), "on")
}

// isolationStatus counts open and closed homes and reports the hidepid and private /tmp state.
func isolationStatus() map[string]any {
	open, closed, other := 0, 0, 0
	for _, h := range managedHomes() {
		info, err := os.Stat(h.Home)
		if err != nil {
			continue
		}
		switch perm := info.Mode().Perm(); {
		case perm&0007 != 0:
			open++
		case perm == 0710:
			closed++
		default:
			other++
		}
	}
	return map[string]any{
		"homes":   map[string]any{"open": open, "closed": closed, "other": other},
		"hidepid": map[string]any{"mode": procHidepid(), "unit": fileExists(hidepidUnitFile)},
		"tmp":     map[string]any{"enabled": fileExists(tmpNamespaceFile), "selinuxAllowed": polyinstantiationAllowed()},
	}
}

// securityIsolation reports the isolation state, and applies what the payload asks:
// homes true closes every active account home still open to others; hidepid and tmp
// true/false turn those on or off.
func securityIsolation(payload map[string]any) (map[string]any, error) {
	result := map[string]any{}
	if boolValue(payload, "homes") {
		closed, failed := 0, []string{}
		for _, h := range managedHomes() {
			info, err := os.Lstat(h.Home)
			// Suspended (0000) and moving homes keep their lock; open and closed ones get the
			// current ACL (a web server installed later needs its entry).
			if err != nil || !info.IsDir() || h.Status != "active" || info.Mode().Perm() == 0 {
				continue
			}
			if err := secureHome(h.Home); err != nil {
				failed = append(failed, h.Username+": "+err.Error())
				continue
			}
			closed++
		}
		result["homesClosed"], result["homesFailed"] = closed, failed
	}
	if value, ok := payload["hidepid"].(bool); ok {
		if err := setHidepid(value); err != nil {
			return nil, fmt.Errorf("hidepid: %w", err)
		}
	}
	if value, ok := payload["tmp"].(bool); ok {
		if err := setTmpNamespace(value); err != nil {
			return nil, fmt.Errorf("private /tmp: %w", err)
		}
	}
	for key, value := range isolationStatus() {
		result[key] = value
	}
	return result, nil
}

// setHidepid mounts /proc with hidepid=invisible through a oneshot unit (so it holds
// after a reboot and runs in the host mount namespace, not the agent's). Members of
// otonoproc (polkitd) still see every process.
func setHidepid(on bool) error {
	if !on {
		_, _ = runFor(30*time.Second, "systemctl", "disable", "--now", hidepidUnit)
		if err := os.Remove(hidepidUnitFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if fileExists(logindDropIn) {
			_ = os.Remove(logindDropIn)
			_, _ = runFor(30*time.Second, "systemctl", "daemon-reload")
			_, _ = runFor(60*time.Second, "systemctl", "restart", "systemd-logind")
		}
		_, _ = runFor(30*time.Second, "systemctl", "daemon-reload")
		if procHidepid() != "off" {
			if out, err := runFor(30*time.Second, "nsenter", "-t", "1", "-m", "--", "mount", "-o", "remount,hidepid=off", "/proc"); err != nil {
				return errors.New(lastLines(out, 2))
			}
		}
		return nil
	}
	group, err := user.LookupGroup(procGroup)
	if err != nil {
		if out, err := runFor(30*time.Second, "groupadd", "-r", procGroup); err != nil {
			return fmt.Errorf("groupadd: %s", lastLines(out, 2))
		}
		if group, err = user.LookupGroup(procGroup); err != nil {
			return err
		}
	}
	if member, err := user.Lookup("polkitd"); err == nil {
		groups, _ := member.GroupIds()
		has := false
		for _, gid := range groups {
			if gid == group.Gid {
				has = true
			}
		}
		if !has {
			if out, err := runFor(30*time.Second, "usermod", "-aG", procGroup, "polkitd"); err != nil {
				return fmt.Errorf("usermod: %s", lastLines(out, 2))
			}
			// polkitd reads the processes asking it for authorisation: give it the group now.
			_, _ = runFor(60*time.Second, "systemctl", "try-restart", "polkit")
		}
	}
	// logind tracks sessions by process and has no CAP_SYS_PTRACE: it needs the group too.
	dropIn := "[Service]\nSupplementaryGroups=" + procGroup + "\n"
	if raw, _ := os.ReadFile(logindDropIn); string(raw) != dropIn {
		if err := os.MkdirAll(filepath.Dir(logindDropIn), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(logindDropIn, []byte(dropIn), 0644); err != nil {
			return err
		}
		_, _ = runFor(30*time.Second, "systemctl", "daemon-reload")
		if out, err := runFor(60*time.Second, "systemctl", "restart", "systemd-logind"); err != nil {
			return fmt.Errorf("restart logind: %s", lastLines(out, 2))
		}
	}
	unit := fmt.Sprintf(`[Unit]
Description=Otono Panel: hide other users' processes in /proc
DefaultDependencies=no
After=local-fs.target systemd-remount-fs.service
Before=sysinit.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/mount -o remount,hidepid=invisible,gid=%s /proc
ExecStop=/usr/bin/mount -o remount,hidepid=off /proc

[Install]
WantedBy=sysinit.target
`, group.Gid)
	if err := os.WriteFile(hidepidUnitFile, []byte(unit), 0644); err != nil {
		return err
	}
	_, _ = runFor(30*time.Second, "systemctl", "daemon-reload")
	if out, err := runFor(30*time.Second, "systemctl", "enable", hidepidUnit); err != nil {
		return fmt.Errorf("enable: %s", lastLines(out, 3))
	}
	if out, err := runFor(30*time.Second, "systemctl", "restart", hidepidUnit); err != nil {
		return fmt.Errorf("start: %s", lastLines(out, 3))
	}
	return nil
}

// setTmpNamespace gives each account login (SSH through sshd's pam_namespace, cron
// through lines added to its PAM file) its own /tmp and /var/tmp. root and adm keep the
// shared ones over SSH; cron skips every uid below 1000.
func setTmpNamespace(on bool) error {
	cron, err := os.ReadFile(cronPAMFile)
	if err != nil {
		return err
	}
	lines := []string{}
	for _, line := range strings.Split(strings.TrimRight(string(cron), "\n"), "\n") {
		ours := false
		for _, own := range cronPAMLines {
			if line == own {
				ours = true
			}
		}
		if !ours {
			lines = append(lines, line)
		}
	}
	if !on {
		// namespace.conf first: without it sshd's pam_namespace does nothing.
		if err := os.Remove(tmpNamespaceFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return writeNoFollow(cronPAMFile, []byte(strings.Join(lines, "\n")+"\n"), -1, -1)
	}
	if !polyinstantiationAllowed() {
		return errors.New("SELinux does not allow it yet: run setsebool -P polyinstantiation_enabled on first")
	}
	// Check everything before writing anything.
	out := []string{}
	added := false
	for _, line := range lines {
		if !added && strings.HasPrefix(line, "session") && strings.Contains(line, "system-auth") {
			out = append(out, cronPAMLines...)
			added = true
		}
		out = append(out, line)
	}
	if !added {
		return errors.New("unexpected " + cronPAMFile + ": no session include of system-auth")
	}
	// Instance parents: root-only folders outside /tmp (not on tmpfs, so they survive a
	// reboot like /var/tmp does; pam_namespace makes one folder per user inside).
	for _, dir := range []string{tmpInstanceRoot, tmpInstanceRoot + "/tmp", tmpInstanceRoot + "/var-tmp"} {
		if err := os.Mkdir(dir, 0); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			return errors.New(dir + " is not a folder")
		}
		if err := os.Chmod(dir, 0); err != nil {
			return err
		}
		if err := os.Chown(dir, 0, 0); err != nil {
			return err
		}
	}
	conf := "# Otono Panel: a private /tmp and /var/tmp per account login (SSH, cron).\n" +
		"/tmp      " + tmpInstanceRoot + "/tmp/      user  root,adm\n" +
		"/var/tmp  " + tmpInstanceRoot + "/var-tmp/  user  root,adm\n"
	// cron first: a failure there leaves nothing half on.
	if err := writeNoFollow(cronPAMFile, []byte(strings.Join(out, "\n")+"\n"), -1, -1); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(tmpNamespaceFile), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(tmpNamespaceFile, []byte(conf), 0644); err != nil {
		_ = writeNoFollow(cronPAMFile, []byte(strings.Join(lines, "\n")+"\n"), -1, -1)
		return err
	}
	return nil
}

// secretFiles are settings files of web apps with a database password or a key in them.
var secretFiles = []string{"wp-config.php", "configuration.php", "config.php", "config.inc.php", "settings.php", "settings.inc.php", "env.php",
	"parameters.php", "configure.php", "LocalSettings.php", "conf_global.php", ".env", ".env.*"}

// closeSecretFiles takes the settings files of a site from everybody but the account. Its PHP runs as the account,
// so the web server never has to read them; and it could be made to: Apache checks the owner of a symlink
// before it opens the file, and another account can swap the link in between.
func closeSecretFiles(username, home, root string) {
	args := []string{"find", root, "-xdev", "-maxdepth", "4", "(", "-name", "wp-content", "-o", "-name", "node_modules", "-o", "-name", "vendor", ")", "-prune",
		"-o", "-type", "f", "-perm", "/0077", "("}
	for i, name := range secretFiles {
		if i > 0 {
			args = append(args, "-o")
		}
		args = append(args, "-name", name)
	}
	args = append(args, ")", "-exec", "chmod", "go-rwx", "--", "{}", "+")
	// As the user: a folder swapped meanwhile leads to nothing the account does not own.
	if out, err := userRun(username, home, 2*time.Minute, "", nil, args...); err != nil {
		log.Printf("settings files of %s: %v: %s", root, err, lastLines(out, 1))
	}
	// Laravel and others keep .env one folder above the public one, and WordPress accepts wp-config.php there.
	if above := filepath.Dir(root); above == home || strings.HasPrefix(above, home+"/") {
		_, _ = userRun(username, home, time.Minute, "", nil, "find", above, "-maxdepth", "1", "-type", "f", "-perm", "/0077", "(", "-name", ".env*", "-o", "-name", "wp-config.php", ")", "-exec", "chmod", "go-rwx", "--", "{}", "+")
	}
}
