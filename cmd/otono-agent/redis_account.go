package main

// Redis for one account (docs/REDIS.md): its own server process as the account's user, on a
// Unix socket only, with a memory limit and no data on disk. One shared Redis would let every
// account read and empty every other account's cache, sessions included.
//
// The server is Valkey on EL10 (the distribution has no redis package there) and Redis on
// older releases; both speak the same protocol.
//
// SELinux: systemd moves the server into redis_t, also when a shell starts it. redis_t may
// not enter a home folder and may only create its socket in a folder labelled
// redis_var_run_t, so the socket is in /run/otono-redis/<user>/ (0700, the account's, a small
// mount of its own), not in the home. PHP-FPM (httpd_t) and lsphp may connect to it. No policy change is needed.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/phprt"
)

const (
	redisRunDir    = "/run/otono-redis"
	redisMinMemory = 16
	redisMaxMemory = 4096
	// redisOverhead is what the process needs beside its data (MB): past limit plus this the
	// kernel ends it, which also holds for a customer who raised maxmemory with CONFIG SET.
	redisOverhead = 48
)

var redisMemoryRE = regexp.MustCompile(`--maxmemory (\d+)mb `)

// redisServers are the programs in the order they are looked for, with their package.
var redisServers = [][2]string{{"/usr/bin/valkey-server", "valkey"}, {"/usr/bin/redis-server", "redis"}}

// redisServer returns the installed server program, "" for none.
func redisServer() string {
	for _, s := range redisServers {
		if info, err := os.Stat(s[0]); err == nil && info.Mode().IsRegular() {
			return s[0]
		}
	}
	return ""
}

func redisUnit(username string) string { return "otono-redis-" + username }
func redisUnitPath(username string) string {
	return "/etc/systemd/system/" + redisUnit(username) + ".service"
}
func redisSocket(username string) string { return filepath.Join(redisRunDir, username, "redis.sock") }

// redisArgs are the server's settings, given on its command line: /etc/otono is closed to
// the accounts, so the server, which runs as one, could not read a config file there.
// Nothing in them comes from the account but its name and the limit, both checked by the caller.
func redisArgs(username string, memoryMB int) string {
	dir := filepath.Join(redisRunDir, username)
	return fmt.Sprintf(`--port 0 --unixsocket %s --unixsocketperm 600 --daemonize no --dir %s --maxmemory %dmb --maxmemory-policy allkeys-lru --save "" --appendonly no --enable-protected-configs no --enable-debug-command no --enable-module-command no`,
		filepath.Join(dir, "redis.sock"), dir, memoryMB)
}

// redisMountUnit is the name systemd demands for the mount unit of the account's socket
// folder: the path with "/" as "-" and every "-" of the path as \x2d.
func redisMountUnit(username string) string {
	return `run-otono\x2dredis-` + strings.ReplaceAll(username, "-", `\x2d`) + ".mount"
}

// redisMountText is the socket folder as a mount of its own. The account owns the folder and
// /run is memory without a quota: the mount's size is what keeps the account from filling
// it. The mount also carries the label redis_t may write to, and systemd makes it again
// after a reboot. It is not made in the service: the service's sandbox would hide it.
func redisMountText(username, uid, gid string) string {
	return fmt.Sprintf(`[Unit]
Description=Socket folder of the Otono Redis of %s
[Mount]
What=tmpfs
Where=%s
Type=tmpfs
Options=size=256k,nr_inodes=32,mode=0700,uid=%s,gid=%s,nosuid,nodev,noexec,rootcontext=system_u:object_r:redis_var_run_t:s0
`, username, filepath.Join(redisRunDir, username), uid, gid)
}

// redisUnitText is the systemd unit of the server. No network at all: "port 0" is only a
// setting, which the account could change with CONFIG SET to open a port without a password
// or to copy data to another server.
func redisUnitText(username, group, uid, server string, memoryMB int) string {
	dir := filepath.Join(redisRunDir, username)
	return fmt.Sprintf(`[Unit]
Description=Otono Redis of %s
After=network.target
RequiresMountsFor=%s
[Service]
Slice=user-%s.slice
User=%s
Group=%s
ExecStart=%s %s
MemoryMax=%dM
MemorySwapMax=0
NoNewPrivileges=yes
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=%s
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
`, username, dir, uid, username, group, server, redisArgs(username, memoryMB), memoryMB+redisOverhead, dir)
}

// redisAccount is the "redis.account" operation: {"action": "status"|"enable"|"disable"|
// "flush", "username", "memoryMb"}.
func redisAccount(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	account, _, err := panelUser(username)
	if err != nil {
		return nil, err
	}
	unit := redisUnit(username)
	switch str(payload, "action") {
	case "status":
	case "enable":
		redisUnitMu.Lock()
		defer redisUnitMu.Unlock()
		server := redisServer()
		if server == "" {
			return nil, errors.New("Redis is not installed on this server: the administrator installs it under Server configuration")
		}
		memory := intValue(payload, "memoryMb", 0)
		if memory < redisMinMemory || memory > redisMaxMemory {
			return nil, fmt.Errorf("the memory limit must be %d to %d MB", redisMinMemory, redisMaxMemory)
		}
		if err := redisWriteUnits(username, account, server, memory); err != nil {
			return nil, err
		}
		if out, err := runFor(30*time.Second, "systemctl", "enable", unit); err != nil {
			return nil, fmt.Errorf("enable: %s", strings.TrimSpace(out))
		}
		// restart: a new limit reaches a server that already runs.
		if out, err := runFor(60*time.Second, "systemctl", "restart", unit); err != nil {
			return nil, fmt.Errorf("Redis did not start: %s", strings.TrimSpace(out))
		}
		if err := redisWait(username); err != nil {
			return nil, err
		}
	case "disable":
		removeAccountRedis(username)
	case "flush":
		// Nothing is kept on disk: a restart is an empty cache.
		if exec.Command("systemctl", "is-enabled", "--quiet", unit).Run() != nil {
			return nil, errors.New("Redis is not on for this account")
		}
		if out, err := runFor(60*time.Second, "systemctl", "restart", unit); err != nil {
			return nil, fmt.Errorf("restart: %s", strings.TrimSpace(out))
		}
		if err := redisWait(username); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unknown action")
	}
	return redisStatus(username), nil
}

// redisUnitMu: a new limit must not write the units again that a removal just took away.
var redisUnitMu sync.Mutex

// redisWriteUnits writes the account's mount unit and service with this memory limit.
func redisWriteUnits(username string, account *user.User, server string, memory int) error {
	// The group's name goes into the unit: the same strict form as the user's.
	group, err := user.LookupGroupId(account.Gid)
	if err != nil || !usernameRE.MatchString(group.Name) {
		return errors.New("the account's group could not be read")
	}
	if err := redisParentDir(); err != nil {
		return err
	}
	if err := writeFileAtomic("/etc/systemd/system/"+redisMountUnit(username), []byte(redisMountText(username, account.Uid, account.Gid)), 0644); err != nil {
		return err
	}
	if err := writeFileAtomic(redisUnitPath(username), []byte(redisUnitText(username, group.Name, account.Uid, server, memory)), 0644); err != nil {
		return err
	}
	if out, err := runFor(30*time.Second, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("daemon-reload: %s", strings.TrimSpace(out))
	}
	return nil
}

// redisUnitMemory is the limit (MB) the account's unit was written with, 0 without one.
func redisUnitMemory(username string) int {
	raw, _ := os.ReadFile(redisUnitPath(username))
	if m := redisMemoryRE.FindSubmatch(raw); m != nil {
		n, _ := strconv.Atoi(string(m[1]))
		return n
	}
	return 0
}

// redisSetLimit gives an account's existing Redis a new limit. A running one restarts, which
// empties it; that of a suspended account stays stopped (try-restart).
func redisSetLimit(username string, memory int) error {
	redisUnitMu.Lock()
	defer redisUnitMu.Unlock()
	account, _, err := panelUser(username)
	if err != nil {
		return err
	}
	server := redisServer()
	if server == "" || !fileExists(redisUnitPath(username)) {
		return errors.New("the account has no Redis")
	}
	if memory < redisMinMemory || memory > redisMaxMemory {
		return fmt.Errorf("the memory limit must be %d to %d MB", redisMinMemory, redisMaxMemory)
	}
	if err := redisWriteUnits(username, account, server, memory); err != nil {
		return err
	}
	if out, err := runFor(60*time.Second, "systemctl", "try-restart", redisUnit(username)); err != nil {
		return fmt.Errorf("restart: %s", strings.TrimSpace(out))
	}
	return nil
}

// redisPHPWithout lists the installed PHP runtimes that do not load the redis extension,
// as "8.3/lsphp". Apps reach Redis only through it.
func redisPHPWithout() []string {
	out := []string{}
	for _, rt := range installedRuntimes() {
		files, _ := filepath.Glob(filepath.Join(rt.INIDir, "*.ini"))
		if !slices.ContainsFunc(files, func(p string) bool { return phpINIExtension(p) == "redis" }) {
			out = append(out, rt.Version+"/"+rt.Handler)
		}
	}
	return out
}

// redisPHP is the "redis.php" operation: it installs the redis extension for every installed
// PHP runtime without it, from the runtime's own repository, and restarts those runtimes.
func redisPHP(map[string]any) (map[string]any, error) {
	notes := []string{}
	for _, name := range redisPHPWithout() {
		version, handler, _ := strings.Cut(name, "/")
		rt, err := phprt.Get(version, handler)
		if err != nil {
			return nil, err
		}
		note := installExtensions(rt, func(pkg string) bool { return strings.Contains(pkg, "pecl-redis") })
		if note == "" {
			note = "no package in the repository, or it is installed and switched off"
		} else if err := phpRestart(rt); err != nil {
			note += "; " + err.Error()
		}
		notes = append(notes, "PHP "+name+": "+note)
	}
	return map[string]any{"notes": notes, "phpWithout": redisPHPWithout()}, nil
}

// redisParentDir makes /run/otono-redis with mode 0711, now and at every boot (tmpfiles.d):
// each account passes through to its own folder, and none can list the names of the
// accounts that use Redis. Without it systemd would make the folder 0755 for the mount.
func redisParentDir() error {
	if err := writeFileAtomic("/etc/tmpfiles.d/otono-redis.conf", []byte("# Written by Otono Panel (docs/REDIS.md).\nd "+redisRunDir+" 0711 root root -\n"), 0644); err != nil {
		return err
	}
	if err := os.MkdirAll(redisRunDir, 0711); err != nil {
		return err
	}
	return os.Chmod(redisRunDir, 0711)
}

// redisWait gives a started server up to five seconds to open its socket: systemd reports
// the start as soon as the process exists, and an app told "on" would find no socket yet.
func redisWait(username string) error {
	for i := 0; i < 50; i++ {
		if fileExists(redisSocket(username)) && exec.Command("systemctl", "is-active", "--quiet", redisUnit(username)).Run() == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("Redis did not start: its socket did not appear")
}

// redisStatus describes the account's Redis.
func redisStatus(username string) map[string]any {
	unit := redisUnit(username)
	out := map[string]any{"installed": redisServer() != "", "enabled": false, "active": false, "socket": redisSocket(username), "memoryMb": 0, "usedMb": 0}
	out["phpWithout"] = redisPHPWithout()
	out["configured"] = fileExists(redisUnitPath(username)) // also while a suspend keeps it off
	if !fileExists(redisUnitPath(username)) || exec.Command("systemctl", "is-enabled", "--quiet", unit).Run() != nil {
		return out
	}
	out["enabled"], out["memoryMb"] = true, redisUnitMemory(username)
	out["active"] = exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
	if used, err := exec.Command("systemctl", "show", "-p", "MemoryCurrent", "--value", unit).Output(); err == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(string(used)), 10, 64); err == nil {
			out["usedMb"] = n >> 20
		}
	}
	return out
}

// removeAccountRedis stops and removes the account's Redis; nothing happens when it has none.
func removeAccountRedis(username string) {
	redisUnitMu.Lock()
	defer redisUnitMu.Unlock()
	if !usernameRE.MatchString(username) {
		return
	}
	unit, unitPath := redisUnit(username), redisUnitPath(username)
	if fileExists(unitPath) || fileExists("/etc/systemd/system/"+redisMountUnit(username)) {
		_, _ = runFor(60*time.Second, "systemctl", "disable", "--now", unit)
		_, _ = runFor(30*time.Second, "systemctl", "stop", redisMountUnit(username))
		_ = os.Remove(unitPath)
		_ = os.Remove("/etc/systemd/system/" + redisMountUnit(username))
		_, _ = runFor(30*time.Second, "systemctl", "daemon-reload")
	}
	_ = os.Remove(filepath.Join(redisRunDir, username)) // the empty mount point
}

// redisUnits lists the units of the accounts that have Redis, for the watchdog (which skips
// the disabled one of a suspended account).
func redisUnits() []string {
	paths, _ := filepath.Glob("/etc/systemd/system/otono-redis-*.service")
	units := []string{}
	for _, p := range paths {
		units = append(units, strings.TrimSuffix(filepath.Base(p), ".service"))
	}
	return units
}

// redisServerOp is the "redis.server" operation of the administrator: {"action": "status"},
// {"action": "install"}, {"action": "disable", "username"} (the administrator's page, and
// the panel itself when an account's feature list loses Redis) or {"action": "limit",
// "username", "memoryMb"} (the panel, after the tweak changed).
func redisServerOp(payload map[string]any) (map[string]any, error) {
	switch str(payload, "action") {
	case "status":
	case "disable":
		// Only the form of the name: the unit of a user that is gone must go too.
		if !usernameRE.MatchString(str(payload, "username")) {
			return nil, errors.New("invalid username")
		}
		removeAccountRedis(str(payload, "username"))
	case "limit":
		if err := redisSetLimit(str(payload, "username"), intValue(payload, "memoryMb", 0)); err != nil {
			return nil, err
		}
	case "install":
		if redisServer() == "" {
			// The first name the distribution has: valkey on EL10, redis before.
			var last error
			for _, s := range redisServers {
				out, err := dnfChange(4*time.Minute, "-y", "install", s[1]) // two tries stay under the agent call's 10 minutes
				if err == nil && redisServer() != "" {
					last = nil
					break
				}
				last = fmt.Errorf("install %s: %v %s", s[1], err, lastLines(out, 2))
			}
			if last != nil {
				return nil, last
			}
		}
		// Only the accounts' own servers run: the package's shared one on 127.0.0.1:6379
		// would be open to every account. Also for a package someone installed by hand.
		for _, shared := range []string{"valkey", "redis"} {
			_, _ = runFor(30*time.Second, "systemctl", "disable", "--now", shared)
		}
	default:
		return nil, errors.New("unknown action")
	}
	server, version := redisServer(), ""
	if server != "" {
		if out, err := runFor(10*time.Second, server, "--version"); err == nil {
			version = cleanText(strings.TrimSpace(out), 120)
		}
	}
	users, memory := []string{}, map[string]int{}
	for _, unit := range redisUnits() {
		username := strings.TrimPrefix(unit, "otono-redis-")
		users, memory[username] = append(users, username), redisUnitMemory(username)
	}
	return map[string]any{"memory": memory, "phpWithout": redisPHPWithout(), "installed": server != "", "server": strings.TrimPrefix(server, "/usr/bin/"), "version": version, "users": users}, nil
}
