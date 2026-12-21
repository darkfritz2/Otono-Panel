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
// redis_var_run_t, so the socket is in /run/otono-redis/<user>/ (0700, the account's), not in
// the home. PHP-FPM (httpd_t) and lsphp may connect to it. No policy change is needed.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	redisConfDir   = "/etc/otono/redis"
	redisRunDir    = "/run/otono-redis"
	redisMinMemory = 16
	redisMaxMemory = 4096
	// redisOverhead is what the process needs beside its data (MB): past limit plus this the
	// kernel ends it, which also holds for a customer who raised maxmemory with CONFIG SET.
	redisOverhead = 48
)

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

// redisConfig is the server's config. Nothing in it comes from the account but its name and
// the limit, both checked by the caller.
func redisConfig(username string, memoryMB int) string {
	dir := filepath.Join(redisRunDir, username)
	return fmt.Sprintf(`# Written by Otono Panel; changes are overwritten.
port 0
unixsocket %s
unixsocketperm 600
daemonize no
supervised no
logfile ""
dir %s
databases 16
maxmemory %dmb
maxmemory-policy allkeys-lru
save ""
appendonly no
`, filepath.Join(dir, "redis.sock"), dir, memoryMB)
}

// redisUnitText is the systemd unit. The two root steps before the start make the socket
// folder again after a reboot (/run is empty then) with the label redis_t may write to.
func redisUnitText(username, group, uid, server string, memoryMB int) string {
	dir := filepath.Join(redisRunDir, username)
	return fmt.Sprintf(`[Unit]
Description=Otono Redis of %s
After=network.target
[Service]
Slice=user-%s.slice
User=%s
Group=%s
ExecStartPre=+/usr/bin/install -d -m 0700 -o %s -g %s %s
ExecStartPre=+/usr/bin/chcon -t redis_var_run_t %s
ExecStart=%s %s
MemoryMax=%dM
MemorySwapMax=0
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=%s
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
`, username, uid, username, group, username, group, dir, dir, server, filepath.Join(redisConfDir, username+".conf"), memoryMB+redisOverhead, dir)
}

// redisAccount is the "redis.account" operation: {"action": "status"|"enable"|"disable"|
// "flush", "username", "memoryMb"}.
func redisAccount(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	account, _, err := panelUser(username)
	if err != nil {
		return nil, err
	}
	unit, conf := redisUnit(username), filepath.Join(redisConfDir, username+".conf")
	unitPath := redisUnitPath(username)
	switch str(payload, "action") {
	case "status":
	case "enable":
		server := redisServer()
		if server == "" {
			return nil, errors.New("Redis is not installed on this server: the administrator installs it under Server configuration")
		}
		memory := intValue(payload, "memoryMb", 0)
		if memory < redisMinMemory || memory > redisMaxMemory {
			return nil, fmt.Errorf("the memory limit must be %d to %d MB", redisMinMemory, redisMaxMemory)
		}
		// The group's name goes into the unit: the same strict form as the user's.
		group, err := user.LookupGroupId(account.Gid)
		if err != nil || !usernameRE.MatchString(group.Name) {
			return nil, errors.New("the account's group could not be read")
		}
		if err := os.MkdirAll(redisConfDir, 0755); err != nil {
			return nil, err
		}
		// The account reads its config (the server runs as it) and cannot change it.
		if err := writeFileAtomic(conf, []byte(redisConfig(username, memory)), 0644); err != nil {
			return nil, err
		}
		if err := writeFileAtomic(unitPath, []byte(redisUnitText(username, group.Name, account.Uid, server, memory)), 0644); err != nil {
			return nil, err
		}
		if out, err := runFor(30*time.Second, "systemctl", "daemon-reload"); err != nil {
			return nil, fmt.Errorf("daemon-reload: %s", strings.TrimSpace(out))
		}
		if out, err := runFor(30*time.Second, "systemctl", "enable", unit); err != nil {
			return nil, fmt.Errorf("enable: %s", strings.TrimSpace(out))
		}
		// restart: a new limit reaches a server that already runs.
		if out, err := runFor(60*time.Second, "systemctl", "restart", unit); err != nil {
			return nil, fmt.Errorf("Redis did not start: %s", strings.TrimSpace(out))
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
	default:
		return nil, errors.New("unknown action")
	}
	return redisStatus(username), nil
}

// redisStatus describes the account's Redis.
func redisStatus(username string) map[string]any {
	unit := redisUnit(username)
	out := map[string]any{"installed": redisServer() != "", "enabled": false, "active": false, "socket": redisSocket(username), "memoryMb": 0, "usedMb": 0}
	raw, err := os.ReadFile(filepath.Join(redisConfDir, username+".conf"))
	if err != nil || exec.Command("systemctl", "is-enabled", "--quiet", unit).Run() != nil {
		return out
	}
	out["enabled"] = true
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "maxmemory "); ok {
			out["memoryMb"], _ = strconv.Atoi(strings.TrimSuffix(v, "mb"))
		}
	}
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
	if !usernameRE.MatchString(username) {
		return
	}
	unit, unitPath := redisUnit(username), redisUnitPath(username)
	if _, err := os.Stat(unitPath); err == nil {
		_, _ = runFor(60*time.Second, "systemctl", "disable", "--now", unit)
		_ = os.Remove(unitPath)
		_, _ = runFor(30*time.Second, "systemctl", "daemon-reload")
	}
	_ = os.Remove(filepath.Join(redisConfDir, username+".conf"))
	_ = os.RemoveAll(filepath.Join(redisRunDir, username))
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
// {"action": "install"} or {"action": "disable", "username"} (an account whose feature list
// lost Redis keeps its server until someone turns it off).
func redisServerOp(payload map[string]any) (map[string]any, error) {
	switch str(payload, "action") {
	case "status":
	case "disable":
		if _, _, err := panelUser(str(payload, "username")); err != nil {
			return nil, err
		}
		removeAccountRedis(str(payload, "username"))
	case "install":
		if redisServer() == "" {
			// The first name the distribution has: valkey on EL10, redis before.
			var last error
			for _, s := range redisServers {
				out, err := dnfChange(5*time.Minute, "-y", "install", s[1])
				if err == nil && redisServer() != "" {
					last = nil
					break
				}
				last = fmt.Errorf("install %s: %v %s", s[1], err, lastLines(out, 2))
			}
			if last != nil {
				return nil, last
			}
			// Only the accounts' own servers run: the package's shared one on 127.0.0.1:6379
			// would be open to every account.
			for _, shared := range []string{"valkey", "redis"} {
				_, _ = runFor(30*time.Second, "systemctl", "disable", "--now", shared)
			}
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
	users := []string{}
	for _, unit := range redisUnits() {
		users = append(users, strings.TrimPrefix(unit, "otono-redis-"))
	}
	return map[string]any{"installed": server != "", "server": strings.TrimPrefix(server, "/usr/bin/"), "version": version, "users": users}, nil
}
