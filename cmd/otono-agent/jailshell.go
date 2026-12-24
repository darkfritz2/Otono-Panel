package main

// Shell access per account: "normal" (bash), "jailed" (bash in a chroot that shows only the
// account's own home and read-only system files) or "disabled" (/sbin/nologin, no browser terminal).
// The jail is used by SSH (sshd ChrootDirectory) and by the panel terminals (pty.user, terminal.exec).
// Cron jobs, Git deploys, apps and PHP do not run in the jail.
//
// Jail layout, /var/lib/otono/jailshell/<user>/ (directories root-owned 0711: the user can pass
// through to the home but cannot list anything outside it):
//   usr          bind of /usr, read-only, nosuid, nodev; bin, sbin, lib, lib64 are symlinks into it
//   etc          read-only bind of /var/lib/otono/jailshell-etc/<user>/etc: a copy of the
//                allowlisted, world-readable parts of /etc (jailEtcList), refreshed every minute,
//                with a passwd and group that list only root and the account
//   dev/*        binds of null, zero, full, random, urandom, tty; dev/pts bind; dev/ptmx -> pts/ptmx
//   proc         empty: SSH sessions have no /proc (ps, top, /dev/fd do not work). A shared proc
//                showed the account's processes outside the jail (cron, PHP), and their
//                /proc/<pid>/root leads to the host "/". The panel terminals get a proc of
//                their own PID namespace (jailEnter).
//   tmp          bind of the account's ~/tmp
//   var/lib/mysql  bind, read-only, for the MariaDB socket
//   <home path>  bind of the account home, read-write
// The mounts are made in the host mount namespace (nsenter -t 1 -m): the agent runs with
// PrivateTmp, so mounts it made itself would not be visible to sshd.
// shortcut: about 14 mounts per jailed account; fine for tens of accounts, for hundreds use one
// shared read-only base and per-session mount namespaces.
// Nothing here ever deletes recursively: the jail holds a read-write bind of the home.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

const (
	jailShellRoot = "/var/lib/otono/jailshell"
	jailShellEtc  = "/var/lib/otono/jailshell-etc"
	shellStateDir = "/etc/otono/shell"
)

var jailShellMu sync.Mutex

// shellStatePath is the file that records the account's shell mode.
func shellStatePath(username string) string { return filepath.Join(shellStateDir, username+".json") }
func jailSSHConf(username string) string {
	return "/etc/ssh/sshd_config.d/98-otono-jail-" + username + ".conf"
}

// shellMode is the account's shell access: "normal" unless set otherwise.
func shellMode(username string) string {
	raw, err := os.ReadFile(shellStatePath(username))
	if err != nil {
		return "normal"
	}
	var st struct {
		Mode string `json:"mode"`
	}
	if json.Unmarshal(raw, &st) != nil {
		return "normal"
	}
	switch st.Mode {
	case "jailed", "disabled":
		return st.Mode
	}
	return "normal"
}

// hostRun runs a command in the host mount namespace.
func hostRun(args ...string) error {
	out, err := exec.Command("nsenter", append([]string{"-t", "1", "-m", "--"}, args...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return nil
}

// hostMounts lists the mount points of the host namespace.
func hostMounts() map[string]bool {
	mounts := map[string]bool{}
	f, err := os.Open("/proc/1/mountinfo")
	if err != nil {
		return mounts
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) > 4 {
			mounts[strings.ReplaceAll(fields[4], `\040`, " ")] = true
		}
	}
	return mounts
}

// hostMountRoot is the path, inside its filesystem, of what is mounted at target ("" if nothing).
func hostMountRoot(target string) string {
	raw, err := os.ReadFile("/proc/1/mountinfo")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if fields := strings.Fields(line); len(fields) > 4 && strings.ReplaceAll(fields[4], `\040`, " ") == target {
			return strings.ReplaceAll(fields[3], `\040`, " ")
		}
	}
	return ""
}

// jailMount is one bind mount of a jail.
type jailMount struct{ src, dst, kind string } // kind: ro, rw

// jailMounts lists the bind mounts of the account's jail, in mount order.
func jailMounts(username, home string) []jailMount {
	root := filepath.Join(jailShellRoot, username)
	list := []jailMount{
		{"/usr", root + "/usr", "ro"},
		{jailEtcDir(username), root + "/etc", "ro"},
	}
	for _, d := range []string{"null", "zero", "full", "random", "urandom", "tty"} {
		list = append(list, jailMount{"/dev/" + d, root + "/dev/" + d, "rw"})
	}
	list = append(list,
		jailMount{"/dev/pts", root + "/dev/pts", "rw"},
		jailMount{filepath.Join(home, "tmp"), root + "/tmp", "rw"},
		jailMount{"/var/lib/mysql", root + "/var/lib/mysql", "ro"},
		jailMount{home, filepath.Join(root, strings.TrimPrefix(home, "/")), "rw"},
	)
	return list
}

// jailEtcDir is the account's private copy of /etc.
func jailEtcDir(username string) string { return filepath.Join(jailShellEtc, username, "etc") }

// jailEtcList: what a shell, PHP, Git, curl and the MariaDB client need from /etc. Paths are
// relative to /etc; directories are copied whole. Nothing of other accounts (web server, mail,
// DNS, panel configs) is listed.
var jailEtcList = []string{
	"ld.so.cache", "ld.so.conf", "ld.so.conf.d", "nsswitch.conf", "localtime", "locale.conf", "environment",
	"profile", "profile.d", "bashrc", "inputrc", "DIR_COLORS", "DIR_COLORS.lightbgcolor", "DIR_COLORS.256color",
	"bash_completion.d", "skel", "shells", "login.defs", "virc", "vimrc", "nanorc", "wgetrc", "npmrc", "gitconfig",
	"hosts", "host.conf", "resolv.conf", "gai.conf", "services", "protocols", "mime.types", "hostname",
	"os-release", "redhat-release", "system-release", "almalinux-release", "rocky-release", "centos-release",
	"pki/ca-trust", "pki/tls", "pki/java", "ssl", "crypto-policies", "alternatives",
	"environment-modules", "php.ini", "php.d", "my.cnf", "my.cnf.d/client.cnf", "my.cnf.d/mysql-clients.cnf",
}

// jailEtcSkip: login scripts that run ps, which fails without /proc (SSH sessions have none).
var jailEtcSkip = map[string]bool{"profile.d/modules.sh": true, "profile.d/modules.csh": true, "profile.d/scl-init.sh": true, "profile.d/scl-init.csh": true}

// jailEtcSync refreshes dst from the host /etc. Only world-readable files are copied (so no
// private keys), unchanged files are skipped. A symlink into /etc is copied as its target file;
// other symlinks (into /usr, relative ones) stay links.
// shortcut: files removed from /etc stay in the copy until the jail is rebuilt.
func jailEtcSync(dst string) error {
	if err := rootDirMode(dst, 0755); err != nil {
		return err
	}
	for _, name := range jailEtcList {
		for p := filepath.Dir(name); p != "."; p = filepath.Dir(p) {
			if err := rootDirMode(filepath.Join(dst, p), 0755); err != nil {
				return err
			}
		}
		_ = filepath.WalkDir(filepath.Join("/etc", name), func(src string, _ os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			out := filepath.Join(dst, strings.TrimPrefix(src, "/etc/"))
			if jailEtcSkip[strings.TrimPrefix(src, "/etc/")] {
				_ = os.Remove(out)
				return nil
			}
			info, err := os.Lstat(src)
			if err != nil {
				return nil
			}
			switch {
			case info.Mode()&os.ModeSymlink != 0:
				target, err := os.Readlink(src)
				if err != nil {
					return nil
				}
				if strings.HasPrefix(target, "/etc/") {
					if fi, err := os.Stat(src); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0004 != 0 {
						return jailEtcCopy(src, out, fi)
					}
					return nil
				}
				if cur, err := os.Readlink(out); err != nil || cur != target {
					_ = os.Remove(out)
					if os.Symlink(target, out) == nil {
						_ = os.Lchown(out, 0, 0)
					}
				}
			case info.IsDir():
				if info.Mode().Perm()&0005 != 0005 {
					return filepath.SkipDir
				}
				if err := rootDirMode(out, 0755); err != nil {
					return filepath.SkipDir
				}
			case info.Mode().IsRegular():
				if info.Mode().Perm()&0004 != 0 {
					return jailEtcCopy(src, out, info)
				}
			}
			return nil
		})
	}
	return nil
}

// jailEtcCopy copies src to out unless size and modification time already match.
func jailEtcCopy(src, out string, info os.FileInfo) error {
	if cur, err := os.Lstat(out); err == nil && cur.Mode().IsRegular() && cur.Size() == info.Size() && cur.ModTime().Equal(info.ModTime()) {
		return nil
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		return nil
	}
	if err := jailEtcWrite(out, raw); err != nil {
		return err
	}
	return os.Chtimes(out, info.ModTime(), info.ModTime())
}

// jailEtcWrite replaces a file atomically (a jailed shell may be reading it), mode 0644.
func jailEtcWrite(out string, raw []byte) error {
	if cur, err := os.Lstat(out); err == nil && cur.IsDir() {
		return nil
	}
	tmp := out + ".otono-tmp"
	if err := os.WriteFile(tmp, raw, 0644); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, out)
}

// rootDir makes path a root-owned 0755 folder.
func rootDir(path string) error { return rootDirMode(path, 0755) }

// rootDirMode makes path a root-owned folder with the given mode.
func rootDirMode(path string, mode os.FileMode) error {
	if err := os.MkdirAll(path, 0755); err != nil {
		return err
	}
	if err := os.Chown(path, 0, 0); err != nil {
		return err
	}
	return os.Chmod(path, mode) // explicit: the agent's umask is 0077
}

// atoiOr returns s as a number, or 0.
func atoiOr(s string) int { n, _ := strconv.Atoi(s); return n }

// jailShellEnsure builds the jail and mounts whatever is missing. Safe to call repeatedly.
func jailShellEnsure(username, home string) error {
	// The home is bind-mounted into the jail as root: it must be this panel account's own
	// home (not only a path under /home), whoever the caller is.
	if err := panelUserHome(username, home); err != nil {
		return err
	}
	account, err := user.Lookup(username)
	if err != nil {
		return err
	}
	grp, err := user.LookupGroupId(account.Gid)
	if err != nil {
		return err
	}
	jailShellMu.Lock()
	defer jailShellMu.Unlock()
	root := filepath.Join(jailShellRoot, username)
	homeMount := filepath.Join(root, strings.TrimPrefix(home, "/"))
	mounted := hostMounts()
	for _, dir := range []string{jailShellRoot, root, root + "/usr", root + "/etc", root + "/dev", root + "/dev/pts", root + "/proc", root + "/tmp", root + "/var", root + "/var/lib", root + "/var/lib/mysql", homeMount} {
		if mounted[dir] && dir != root {
			continue
		} // on a re-run, never chown through a mount (homeMount is the account's home)
		// The jail's own directories are 0711: the user can pass through to the home but cannot
		// list "/", "/home", "/var" or "/dev". (/usr and /etc are read-only binds of the host.)
		if err := rootDirMode(dir, 0711); err != nil {
			return err
		}
	}
	// Every parent of the home mount point must be root-owned too (sshd ChrootDirectory rule).
	for p := filepath.Dir(homeMount); p != root && p != "/"; p = filepath.Dir(p) {
		_ = os.Chown(p, 0, 0)
		_ = os.Chmod(p, 0711)
	}
	for name, target := range map[string]string{"bin": "usr/bin", "sbin": "usr/sbin", "lib": "usr/lib", "lib64": "usr/lib64", "dev/ptmx": "pts/ptmx", "dev/fd": "/proc/self/fd", "dev/stdin": "/proc/self/fd/0", "dev/stdout": "/proc/self/fd/1", "dev/stderr": "/proc/self/fd/2"} {
		link := filepath.Join(root, name)
		if cur, err := os.Readlink(link); err != nil || cur != target {
			_ = os.Remove(link)
			if err := os.Symlink(target, link); err != nil {
				return err
			}
			_ = os.Lchown(link, 0, 0)
		}
	}
	for _, d := range []string{"null", "zero", "full", "random", "urandom", "tty"} {
		if _, err := os.Lstat(root + "/dev/" + d); err != nil {
			if err := os.WriteFile(root+"/dev/"+d, nil, 0644); err != nil {
				return err
			}
		}
	}
	tmp := filepath.Join(home, "tmp")
	if info, err := os.Lstat(tmp); err != nil {
		if err := os.Mkdir(tmp, 0700); err != nil {
			return err
		}
		// Lchown: the home is the account's, so tmp may already be a symlink again (to /etc/shadow, say).
		_ = os.Lchown(tmp, atoiOr(account.Uid), atoiOr(account.Gid))
	} else if !info.IsDir() {
		return errors.New("~/tmp is not a directory")
	}
	if err := rootDirMode(jailShellEtc, 0711); err != nil {
		return err
	}
	if err := rootDirMode(filepath.Join(jailShellEtc, username), 0711); err != nil {
		return err
	}
	etc := jailEtcDir(username)
	if err := jailEtcSync(etc); err != nil {
		return err
	}
	passwd := "root:x:0:0:root:/root:/bin/bash\n" + fmt.Sprintf("%s:x:%s:%s:%s:%s:/bin/bash\n", username, account.Uid, account.Gid, username, home)
	group := "root:x:0:\n" + fmt.Sprintf("%s:x:%s:\n", grp.Name, grp.Gid)
	for name, body := range map[string]string{"passwd": passwd, "group": group} {
		path := filepath.Join(etc, name)
		if cur, err := os.ReadFile(path); err == nil && string(cur) == body {
			continue
		}
		if err := jailEtcWrite(path, []byte(body)); err != nil {
			return err
		}
	}
	// Older layout: the host /etc bound at <jail>/etc with passwd and group file binds. Replace it.
	if mounted[root+"/etc/passwd"] || mounted[root+"/etc/group"] || (mounted[root+"/etc"] && hostMountRoot(root+"/etc") == "/etc") {
		for _, p := range []string{"/etc/group", "/etc/passwd", "/etc"} {
			if mounted[root+p] {
				if hostRun("umount", root+p) != nil {
					_ = hostRun("umount", "-l", root+p)
				}
			}
		}
		_ = os.Remove(filepath.Join(jailShellEtc, username, "passwd"))
		_ = os.Remove(filepath.Join(jailShellEtc, username, "group"))
		mounted = hostMounts()
	}
	// Older layout: a shared proc at <jail>/proc (see the layout note at the top). Lazy: open sessions keep it.
	if mounted[root+"/proc"] {
		if hostRun("umount", root+"/proc") != nil {
			_ = hostRun("umount", "-l", root+"/proc")
		}
	}
	// "/" is a shared mount. A bind of /etc is a peer of "/", so a file mounted on
	// <jail>/etc/passwd also covered the host /etc/passwd. So the jail root is a private
	// self-bind, and every bind is made private before anything is mounted inside it.
	if !mounted[root] {
		if err := hostRun("mount", "--bind", root, root); err != nil {
			return err
		}
		if err := hostRun("mount", "--make-private", root); err != nil {
			return err
		}
	}
	for _, m := range jailMounts(username, home) {
		if mounted[m.dst] {
			continue
		}
		switch m.kind {
		default:
			if m.dst == root+"/tmp" {
				err = jailBindTmp(username, m.src, m.dst)
			} else {
				err = hostRun("mount", "--bind", m.src, m.dst)
			}
			if err == nil {
				err = hostRun("mount", "--make-private", m.dst)
			}
			if err == nil && m.kind == "ro" {
				err = hostRun("mount", "-o", "remount,bind,ro,nosuid,nodev", m.dst)
			}
			if err == nil && m.kind == "rw" && !strings.HasPrefix(m.src, "/dev/") {
				err = hostRun("mount", "-o", "remount,bind,nosuid,nodev", m.dst)
			}
		}
		if err != nil {
			return err
		}
	}
	// ~/tmp belongs to the account, which can swap it for a symlink (to "/") just before the bind,
	// and mount follows symlinks. The jail's /tmp must be the very directory ~/tmp is now.
	if !sameDir(root+"/tmp", tmp) {
		_ = hostRun("umount", "-l", root+"/tmp")
		return errors.New("~/tmp changed while the jail was built; jail not used")
	}
	// Safety net: the host's own account files must never be covered by a jail mount.
	if after := hostMounts(); after["/etc/passwd"] || after["/etc/group"] {
		return errors.New("jail mounts reached the host /etc; jail not used")
	}
	return nil
}

// jailShellUnmount removes the jail's mounts (lazily if busy). Directories stay.
func jailShellUnmount(username, home string) {
	jailShellMu.Lock()
	defer jailShellMu.Unlock()
	mounted := hostMounts()
	// The last three are the older layout's mounts (file binds on <jail>/etc, a shared proc); the loop runs backwards.
	list := append(jailMounts(username, home), jailMount{dst: filepath.Join(jailShellRoot, username, "etc/passwd")}, jailMount{dst: filepath.Join(jailShellRoot, username, "etc/group")}, jailMount{dst: filepath.Join(jailShellRoot, username, "proc")})
	for i := len(list) - 1; i >= 0; i-- {
		if !mounted[list[i].dst] {
			continue
		}
		if hostRun("umount", list[i].dst) != nil {
			_ = hostRun("umount", "-l", list[i].dst)
		}
	}
	root := filepath.Join(jailShellRoot, username)
	if mounted[root] {
		if hostRun("umount", root) != nil {
			_ = hostRun("umount", "-l", root)
		}
	}
	// The agent has a mount namespace of its own (PrivateTmp), with a copy of the jails that were mounted
	// when it started. That copy kept /usr read-only there, and a jail for the same name could not be built.
	_ = syscall.Unmount(root, syscall.MNT_DETACH)
}

// jailEnter is the command prefix that runs a panel terminal in the jail: in the host mount
// namespace (the jail's mounts live there), in a new PID namespace with its own proc at
// <jail>/proc (only the session's processes), then chroot as the account. --kill-child: the
// whole session ends when the agent stops it.
func jailEnter(username string, account *user.User) []string {
	root := filepath.Join(jailShellRoot, username)
	return []string{"/usr/bin/nsenter", "-t", "1", "-m", "--", "/usr/bin/unshare", "--pid", "--fork", "--kill-child", "--mount-proc=" + root + "/proc", "/usr/sbin/chroot", "--userspec=" + account.Uid + ":" + account.Gid, "--groups=" + account.Gid, root}
}

// setLoginShell changes the account's login shell in passwd.
func setLoginShell(username, shell string) error {
	if out, err := exec.Command("usermod", "-s", shell, username).CombinedOutput(); err != nil {
		return fmt.Errorf("usermod: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// jailedSSHRule is the sshd rule of a jailed shell: chroot, no forwarding of any kind.
func jailedSSHRule(username string) string {
	return fmt.Sprintf("# Otono Panel jailed shell for %s\nMatch User %s\n    ChrootDirectory %s/%%u\n    AllowTcpForwarding no\n    AllowAgentForwarding no\n    X11Forwarding no\n    PermitTunnel no\n", username, username, jailShellRoot)
}

// disabledSSHRule is the sshd rule of an account whose shell access is disabled.
// /sbin/nologin refuses a shell and commands, but sshd still accepts the password or key,
// and "ssh -N -L" needs no shell: without this rule the account could tunnel to services
// that listen on 127.0.0.1 only (MariaDB). sshd takes the first value it reads for a
// keyword, and this file (98-) is read before the SFTP jail's (99-), which sets the chroot
// and ForceCommand: SFTP through that jail keeps working.
func disabledSSHRule(username string) string {
	return fmt.Sprintf("# Otono Panel shell access disabled for %s\nMatch User %s\n    AllowTcpForwarding no\n    AllowStreamLocalForwarding no\n    AllowAgentForwarding no\n    X11Forwarding no\n    PermitTunnel no\n    PermitTTY no\n", username, username)
}

// reloadSSHD tests the sshd config and reloads sshd only if the test passes.
func reloadSSHD() error {
	if out, err := exec.Command("sshd", "-t").CombinedOutput(); err != nil {
		return fmt.Errorf("sshd test: %s", strings.TrimSpace(string(out)))
	}
	if err := exec.Command("systemctl", "reload", "sshd").Run(); err != nil {
		return fmt.Errorf("sshd reload: %w", err)
	}
	return nil
}

// account.shell {username, homeDir, mode}
// shellMu orders accountShell against jailShellRecover (every minute): a tick in the
// middle of a mode change would read the old mode and put its rule back.
var shellMu sync.Mutex

func accountShell(payload map[string]any) (map[string]any, error) {
	shellMu.Lock()
	defer shellMu.Unlock()
	username := str(payload, "username")
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil {
		return nil, err
	}
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	mode := str(payload, "mode")
	if mode != "normal" && mode != "jailed" && mode != "disabled" {
		return nil, errors.New("mode must be normal, jailed or disabled")
	}
	if mode == "jailed" {
		if raw, err := os.ReadFile(filepath.Join(isolationDir(), username+".json")); err == nil {
			var cfg isolationConfig
			if json.Unmarshal(raw, &cfg) == nil && cfg.SSHJail {
				return nil, errors.New("this account has the SFTP-only SSH jail (Isolation); turn that off first")
			}
		}
	}
	conf := jailSSHConf(username)
	oldConf, statErr := os.ReadFile(conf)
	hadConf := statErr == nil
	body := ""
	switch mode {
	case "jailed":
		if err := jailShellEnsure(username, home); err != nil {
			jailShellUnmount(username, home)
			return nil, fmt.Errorf("build jail: %w", err)
		}
		body = jailedSSHRule(username)
	case "disabled":
		body = disabledSSHRule(username)
	}
	if body != "" {
		if err := os.WriteFile(conf, []byte(body), 0644); err != nil {
			if hadConf {
				_ = os.WriteFile(conf, oldConf, 0644)
			}
			return nil, err
		}
		_ = os.Chmod(conf, 0644)
		_ = exec.Command("restorecon", conf).Run()
		// A failed "sshd -t" means nothing was loaded: put the old rule back (or none), never
		// reload a broken config.
		if err := reloadSSHD(); err != nil {
			if hadConf {
				_ = os.WriteFile(conf, oldConf, 0644)
			} else {
				_ = os.Remove(conf)
				if mode == "jailed" {
					jailShellUnmount(username, home)
				}
			}
			return nil, err
		}
	} else if hadConf {
		_ = os.Remove(conf)
		if err := reloadSSHD(); err != nil {
			// sshd still runs the old rule: keep its file, so a retry sees it and reloads.
			_ = os.WriteFile(conf, oldConf, 0644)
			return nil, err
		}
	}
	if mode != "jailed" {
		// After the rule without a chroot is loaded: sshd never points at a gone jail.
		jailShellUnmount(username, home)
	}
	shell := "/bin/bash"
	if mode == "disabled" {
		shell = "/sbin/nologin"
	}
	if err := setLoginShell(username, shell); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(shellStateDir, 0700); err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(map[string]string{"mode": mode})
	if err := os.WriteFile(shellStatePath(username), raw, 0600); err != nil {
		return nil, err
	}
	return map[string]any{"username": username, "mode": mode, "shell": shell}, nil
}

// jailShellRemove undoes everything for a terminated account. Call before the home is deleted.
func jailShellRemove(username, home string) {
	if !usernameRE.MatchString(username) {
		return
	}
	shellMu.Lock()
	defer shellMu.Unlock()
	_ = os.Remove(shellStatePath(username)) // first: jailShellRecover must not rebuild what goes
	if _, err := os.Stat(jailSSHConf(username)); err == nil {
		_ = os.Remove(jailSSHConf(username))
		_ = reloadSSHD()
	}
	jailShellUnmount(username, home)
	// The /etc copy holds no account data; remove it once nothing is mounted from it.
	if !hostMounts()[filepath.Join(jailShellRoot, username, "etc")] {
		_ = os.RemoveAll(filepath.Join(jailShellEtc, username))
	}
	removeJailSkeleton(filepath.Join(jailShellRoot, username), home)
}

// removeJailSkeleton removes the empty mount points and links of a jail whose mounts are gone.
// Only os.Remove, entry by entry, and never a recursive delete: a bind of /usr or of the home
// that is still mounted answers "busy" or "not empty", and the rest of the jail then stays.
func removeJailSkeleton(root, home string) {
	names := []string{"bin", "sbin", "lib", "lib64", "dev/ptmx", "dev/fd", "dev/stdin", "dev/stdout", "dev/stderr",
		"dev/null", "dev/zero", "dev/full", "dev/random", "dev/urandom", "dev/tty", "dev/pts", "dev",
		"usr", "etc", "proc", "tmp", "var/lib/mysql", "var/lib", "var"}
	// The home's mount point and its parents (home, or srv and srv/home), deepest first.
	for p := strings.Trim(filepath.Clean(home), "/"); p != "" && p != "."; p = strings.Trim(filepath.Dir(p), "/") {
		names = append(names, p)
	}
	for _, name := range names {
		_ = os.Remove(filepath.Join(root, name))
	}
	_ = os.Remove(root)
}

// jailShellRecover re-creates the mounts of jailed accounts after a reboot or agent restart.
func jailShellRecover() {
	shellMu.Lock()
	defer shellMu.Unlock()
	entries, _ := os.ReadDir(shellStateDir)
	for _, e := range entries {
		username := strings.TrimSuffix(e.Name(), ".json")
		if !usernameRE.MatchString(username) {
			continue
		}
		if _, err := user.Lookup(username); err != nil {
			continue // no rule for a user that is gone: a reused name would inherit it
		}
		if shellMode(username) == "disabled" {
			// An account disabled before this rule existed gets it. Only a config sshd -t
			// refuses is taken back; a failed reload alone (sshd not up yet) keeps the file
			// for sshd's next start.
			if conf := jailSSHConf(username); !fileExists(conf) {
				if err := os.WriteFile(conf, []byte(disabledSSHRule(username)), 0644); err == nil {
					_ = exec.Command("restorecon", conf).Run()
					if out, err := exec.Command("sshd", "-t").CombinedOutput(); err != nil {
						_ = os.Remove(conf)
						log.Printf("shell disabled %s: sshd test: %s", username, strings.TrimSpace(string(out)))
					} else if err := exec.Command("systemctl", "reload", "sshd").Run(); err != nil {
						log.Printf("shell disabled %s: sshd reload: %v", username, err)
					}
				}
			}
			continue
		}
		if shellMode(username) != "jailed" {
			continue
		}
		account, err := user.Lookup(username)
		if err != nil {
			continue
		}
		if err := jailShellEnsure(username, account.HomeDir); err != nil {
			log.Printf("jailed shell %s: %v", username, err)
		}
	}
}

// jailBindTmp mounts ~/tmp on the jail's /tmp by way of a folder only root can enter. The
// account can swap ~/tmp for a link to "/" just before the bind; mounted straight into a live
// jail, a session could take a working directory on the host's "/" before the check noticed.
func jailBindTmp(username, src, dst string) error {
	staging := filepath.Join("/var/lib/otono-agent/jail-staging", username)
	if err := os.MkdirAll(staging, 0700); err != nil {
		return err
	}
	if err := hostRun("mount", "--bind", src, staging); err != nil {
		return err
	}
	defer func() {
		_ = hostRun("umount", "-l", staging)
		_ = os.Remove(staging)
	}()
	if !sameDir(staging, src) {
		return errors.New("~/tmp changed while the jail was built; jail not used")
	}
	return hostRun("mount", "--bind", staging, dst)
}

// sameDir: hostPath (seen in the host mount namespace) is the directory localPath is now,
// compared by device and inode; false if localPath is not a real directory.
func sameDir(hostPath, localPath string) bool {
	info, err := os.Lstat(localPath)
	if err != nil || !info.IsDir() {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	out, err := exec.Command("nsenter", "-t", "1", "-m", "--", "stat", "-c", "%d:%i", hostPath).Output()
	return err == nil && strings.TrimSpace(string(out)) == fmt.Sprintf("%d:%d", st.Dev, st.Ino)
}
