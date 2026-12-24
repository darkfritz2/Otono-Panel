package main

// Server configuration tools: skeleton directory, time and NTP, reverse DNS check, and
// editors for the Otono-owned include files of Apache, Dovecot, Postfix and PHP-FPM.
// Every editor validates the new configuration and puts the old file back on failure.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"otonopanel/v3/internal/phprt"
)

const (
	skeletonRoot     = "/etc/otono/skeleton"
	skeletonMaxFile  = 256 << 10
	configMaxBytes   = 64 << 10
	chronySourceDir  = "/etc/otono-chrony" // not in /etc/otono (0750): chronyd drops root
	chronyOldDir     = "/etc/otono/chrony" // where builds before 2026-12-18 wrote
	chronySourceFile = chronySourceDir + "/otono.sources"
	chronyConf       = "/etc/chrony.conf"
)

var (
	// Dotfiles (.bashrc, .htaccess) are allowed; the segments . and .. are refused below.
	skeletonPathRE = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)
	timezoneRE     = regexp.MustCompile(`^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}$`)
	postconfKeyRE  = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	fpmNumberRE    = regexp.MustCompile(`^[0-9]{1,5}$`)
	fpmTimeRE      = regexp.MustCompile(`^[0-9]{1,6}[smhd]?$`)
)

// ---- skeleton ----

// skeletonPath maps a relative path to a path under the skeleton root.
func skeletonPath(rel string) (string, error) {
	if len(rel) > 255 || !skeletonPathRE.MatchString(rel) {
		return "", errors.New("invalid skeleton path")
	}
	for _, segment := range strings.Split(rel, "/") {
		if segment == "." || segment == ".." {
			return "", errors.New("invalid skeleton path")
		}
	}
	return filepath.Join(skeletonRoot, rel), nil
}

// skeletonParentsSafe refuses a path whose parent directories include a symlink.
func skeletonParentsSafe(path string) error {
	for dir := filepath.Dir(path); dir != skeletonRoot && strings.HasPrefix(dir, skeletonRoot+"/"); dir = filepath.Dir(dir) {
		if info, err := os.Lstat(dir); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return errors.New("refusing to follow symlink: " + dir)
		}
	}
	return nil
}

// skeletonOp lists, reads, writes, creates and deletes files of the skeleton that new accounts are copied from.
func skeletonOp(payload map[string]any) (map[string]any, error) {
	if err := os.MkdirAll(skeletonRoot, 0755); err != nil {
		return nil, err
	}
	switch str(payload, "action") {
	case "list", "":
		items := []map[string]any{}
		err := filepath.WalkDir(skeletonRoot, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || path == skeletonRoot {
				return nil
			}
			if len(items) >= 1000 {
				return fs.SkipAll
			}
			info, err := entry.Info()
			if err != nil {
				return nil
			}
			kind := "file"
			if entry.IsDir() {
				kind = "dir"
			} else if entry.Type()&os.ModeSymlink != 0 {
				kind = "symlink"
			}
			items = append(items, map[string]any{"path": strings.TrimPrefix(path, skeletonRoot+"/"), "type": kind, "size": info.Size()})
			return nil
		})
		return map[string]any{"root": skeletonRoot, "items": items}, err
	case "read":
		path, err := skeletonPath(str(payload, "path"))
		if err != nil {
			return nil, err
		}
		if err := skeletonParentsSafe(path); err != nil {
			return nil, err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() > skeletonMaxFile {
			return nil, errors.New("not a regular file up to 256 KiB")
		}
		raw, err := readNoFollow(path)
		if err != nil {
			return nil, err
		}
		return map[string]any{"path": str(payload, "path"), "content": string(raw)}, nil
	case "write":
		path, err := skeletonPath(str(payload, "path"))
		if err != nil {
			return nil, err
		}
		content := str(payload, "content")
		if len(content) > skeletonMaxFile {
			return nil, errors.New("file too large (256 KiB max)")
		}
		if err := skeletonParentsSafe(path); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return nil, err
		}
		if err := skeletonParentsSafe(path); err != nil {
			return nil, err
		}
		if err := writeNoFollow(path, []byte(content), 0, 0); err != nil {
			return nil, err
		}
		return map[string]any{"path": str(payload, "path"), "written": true}, nil
	case "mkdir":
		path, err := skeletonPath(str(payload, "path"))
		if err != nil {
			return nil, err
		}
		if err := skeletonParentsSafe(path); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(path, 0755); err != nil {
			return nil, err
		}
		return map[string]any{"path": str(payload, "path"), "created": true}, nil
	case "delete":
		path, err := skeletonPath(str(payload, "path"))
		if err != nil {
			return nil, err
		}
		if err := skeletonParentsSafe(path); err != nil {
			return nil, err
		}
		info, err := os.Lstat(path)
		if os.IsNotExist(err) { // the panel sends a delete to every server; one may never have had it
			return map[string]any{"path": str(payload, "path"), "deleted": true}, nil
		}
		if err != nil {
			return nil, err
		}
		if err := os.Remove(path); err != nil {
			if info.IsDir() {
				return nil, errors.New("only empty directories can be deleted")
			}
			return nil, err
		}
		return map[string]any{"path": str(payload, "path"), "deleted": true}, nil
	}
	return nil, errors.New("invalid skeleton action")
}

// ---- time and NTP ----

// timeStatus reports the clock, the timezone and the NTP state.
func timeStatus(map[string]any) (map[string]any, error) {
	result := map[string]any{"now": time.Now().UTC().Format(time.RFC3339)}
	if out, err := runFor(10*time.Second, "timedatectl", "show"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				switch key {
				case "Timezone":
					result["timezone"] = value
				case "NTP":
					result["ntpEnabled"] = value == "yes"
				case "NTPSynchronized":
					result["synchronized"] = value == "yes"
				}
			}
		}
	}
	// The zones this server knows, for the time zone dropdown.
	if out, err := runFor(10*time.Second, "timedatectl", "list-timezones"); err == nil {
		result["zones"] = strings.Fields(out)
	}
	if out, err := runFor(10*time.Second, "chronyc", "-n", "sources"); err == nil {
		result["sources"] = out
	}
	if out, err := runFor(10*time.Second, "chronyc", "-n", "tracking"); err == nil {
		result["tracking"] = out
	}
	servers := []string{}
	raw, err := os.ReadFile(chronySourceFile)
	if err != nil { // not saved since the folder moved
		raw, err = os.ReadFile(filepath.Join(chronyOldDir, "otono.sources"))
	}
	if err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "server" {
				servers = append(servers, fields[1])
			}
		}
	}
	result["servers"] = servers
	return result, nil
}

// validNTPServer accepts an IP address or a host name.
func validNTPServer(value string) bool {
	if net.ParseIP(value) != nil {
		return true
	}
	return len(value) <= 253 && domainRE.MatchString(strings.ToLower(value))
}

// timeSet changes the timezone and the extra NTP servers. The servers go to a sources
// file chrony reads through one sourcedir line; the distribution's pool stays.
func timeSet(payload map[string]any) (map[string]any, error) {
	// Validate everything before changing anything, so a bad server list leaves the timezone alone.
	zone := str(payload, "timezone")
	if zone != "" {
		if !timezoneRE.MatchString(zone) {
			return nil, errors.New("invalid timezone")
		}
		zones, err := runFor(30*time.Second, "timedatectl", "list-timezones")
		if err != nil || !containsLine(zones, zone) {
			return nil, errors.New("unknown timezone " + zone)
		}
	}
	raw, setServers := payload["servers"]
	servers := anyStrings(raw)
	if len(servers) > 10 {
		return nil, errors.New("at most 10 NTP servers")
	}
	lines := []string{"# Otono Panel NTP servers"}
	for _, server := range servers {
		if !validNTPServer(server) {
			return nil, fmt.Errorf("invalid NTP server %q", server)
		}
		lines = append(lines, "server "+server+" iburst")
	}
	if zone != "" {
		if out, err := runFor(30*time.Second, "timedatectl", "set-timezone", zone); err != nil {
			return nil, fmt.Errorf("set-timezone: %s", lastLines(out, 2))
		}
	}
	if setServers {
		restart, committed := false, false
		conf, err := os.ReadFile(chronyConf)
		if err != nil {
			return nil, err
		}
		if !containsLine(string(conf), "sourcedir "+chronySourceDir) {
			text := strings.ReplaceAll(string(conf), "# Otono Panel NTP servers (Server > Time)\nsourcedir "+chronyOldDir+"\n", "")
			text = strings.TrimRight(text, "\n") + "\n# Otono Panel NTP servers (Server > Time)\nsourcedir " + chronySourceDir + "\n"
			if err := writeFileAtomic(chronyConf, []byte(text), 0644); err != nil {
				return nil, err
			}
			restart = true
			defer func() {
				// chronyd refused the new config: put the original back and restart on it.
				if !committed {
					_ = writeFileAtomic(chronyConf, conf, 0644)
					_, _ = runFor(60*time.Second, "systemctl", "restart", "chronyd")
				}
			}()
		}
		if err := os.MkdirAll(chronySourceDir, 0755); err != nil {
			return nil, err
		}
		if err := os.Chmod(chronySourceDir, 0755); err != nil { // the agent's umask is 0077
			return nil, err
		}
		if len(servers) == 0 {
			if err := os.Remove(chronySourceFile); err != nil && !os.IsNotExist(err) {
				return nil, err
			}
		} else if err := writeFileAtomic(chronySourceFile, []byte(strings.Join(lines, "\n")+"\n"), 0644); err != nil {
			return nil, err
		}
		if restart {
			if out, err := runFor(60*time.Second, "systemctl", "restart", "chronyd"); err != nil {
				return nil, fmt.Errorf("chronyd restart: %s", lastLines(out, 2))
			}
			committed = true
			_ = os.RemoveAll(chronyOldDir)
		} else if out, err := runFor(30*time.Second, "chronyc", "reload", "sources"); err != nil {
			return nil, fmt.Errorf("chronyc reload: %s", lastLines(out, 2))
		}
	}
	if boolValue(payload, "syncNow") {
		if out, err := runFor(30*time.Second, "chronyc", "makestep"); err != nil {
			return nil, fmt.Errorf("makestep: %s", lastLines(out, 2))
		}
	}
	return timeStatus(nil)
}

// writeFileAtomic writes through a temp file and rename, so a crash never leaves half a file.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	temp := path + ".otono-tmp"
	if err := os.WriteFile(temp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(temp, mode); err != nil {
		_ = os.Remove(temp)
		return err
	} // the agent's umask is 0077: readers must never see a 0600 file
	if err := renameSynced(temp, path); err != nil {
		_ = os.Remove(temp)
		return err
	}
	return nil
}

// renameSynced puts a finished temporary file in the place of path and has both on the disk before
// it returns. A plain rename can reach the disk before the file's content does: after a power cut
// the config is then empty, and its old content gone (OpenLiteSpeed, Postfix and the DKIM tables of
// a server that was reset, 2026-12-23).
func renameSynced(temp, path string) error {
	if err := syncFile(temp); err != nil {
		_ = os.Remove(temp)
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return err
	}
	// Best effort: the new content is safe already, at worst the old file comes back.
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		dir.Close()
	}
	return nil
}

// writeFileSynced is os.WriteFile, on the disk when it returns: for a config written in place, whose
// owner and SELinux label must stay.
// shortcut: a cut during the write itself still empties the file; for one that must survive that too,
// writeKeepingOwner (it keeps the owner, not a label set by hand).
func writeFileSynced(path string, data []byte, mode os.FileMode) error {
	if err := os.WriteFile(path, data, mode); err != nil {
		return err
	}
	return syncFile(path)
}

func syncFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// containsLine reports whether a line of text equals value, ignoring surrounding spaces.
func containsLine(text, value string) bool {
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == value {
			return true
		}
	}
	return false
}

// ---- reverse DNS ----

// ptrCheck looks up the PTR of every public IPv4 address and checks that the name
// resolves back to it (forward-confirmed reverse DNS, which mail receivers require).
func ptrCheck(map[string]any) (map[string]any, error) {
	hostname, _ := os.Hostname()
	if out, err := exec.Command("hostname", "-f").Output(); err == nil && strings.TrimSpace(string(out)) != "" {
		hostname = strings.TrimSpace(string(out))
	}
	resolver := &net.Resolver{}
	items := []map[string]any{}
	for _, entry := range readServerIPs() {
		ip := net.ParseIP(entry["address"])
		if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			continue
		}
		item := map[string]any{"ip": entry["address"], "interface": entry["interface"], "ptr": []string{}, "confirmed": false}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		names, err := resolver.LookupAddr(ctx, entry["address"])
		cancel()
		if err != nil || len(names) == 0 {
			item["problem"] = "no PTR record"
			item["advice"] = "Ask your provider to set the PTR of " + entry["address"] + " to " + hostname + "."
			items = append(items, item)
			continue
		}
		clean := []string{}
		for _, name := range names {
			clean = append(clean, strings.TrimSuffix(name, "."))
		}
		item["ptr"] = clean
		for _, name := range clean {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			addrs, err := resolver.LookupHost(ctx, name)
			cancel()
			if err == nil && containsLine(strings.Join(addrs, "\n"), entry["address"]) {
				item["confirmed"] = true
				break
			}
		}
		switch {
		case item["confirmed"] != true:
			item["problem"] = "PTR name does not resolve back to this IP"
			item["advice"] = "Point an A record for " + clean[0] + " at " + entry["address"] + ", or ask your provider to set the PTR to " + hostname + "."
		case !strings.EqualFold(clean[0], hostname):
			item["problem"] = "PTR does not match the server hostname " + hostname
			item["advice"] = "Mail servers prefer the PTR to match the hostname used in HELO. Ask your provider to set it to " + hostname + ", or change the hostname."
		}
		items = append(items, item)
	}
	return map[string]any{"hostname": hostname, "items": items}, nil
}

// ---- config editors ----

// configTarget is one editable include file with its test and reload commands.
type configTarget struct {
	path   string
	test   []string
	reload []string
}

var configTargets = map[string]configTarget{
	"apache":  {path: "/etc/httpd/conf.d/00-otono-global.conf", test: []string{"httpd", "-t"}, reload: []string{"systemctl", "reload", "httpd"}},
	"dovecot": {path: "/etc/dovecot/local.conf", test: []string{"doveconf", "-n"}, reload: []string{"systemctl", "reload", "dovecot"}},
}

// configFile reads or replaces one of the configTargets files.
func configFile(payload map[string]any) (map[string]any, error) {
	name := str(payload, "target")
	target, ok := configTargets[name]
	if name == "apache" {
		target.reload = []string{"systemctl", "reload", httpdUnit()} // LiteSpeed on the lsws stack
	}
	if !ok {
		return nil, errors.New("unknown configuration target")
	}
	if _, err := os.Stat(filepath.Dir(target.path)); err != nil {
		return nil, fmt.Errorf("%s is not installed", name)
	}
	old, readErr := os.ReadFile(target.path)
	if readErr != nil && !os.IsNotExist(readErr) {
		return nil, readErr
	}
	if str(payload, "action") != "write" {
		return map[string]any{"target": name, "path": target.path, "content": string(old)}, nil
	}
	content := str(payload, "content")
	if len(content) > configMaxBytes || strings.ContainsRune(content, 0) {
		return nil, errors.New("content too large or binary")
	}
	if err := configContentSafe(name, content); err != nil {
		return nil, err
	}
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	restore := func() {
		if os.IsNotExist(readErr) {
			_ = os.Remove(target.path)
		} else {
			_ = os.WriteFile(target.path, old, 0644)
		}
	}
	if err := writeFileSynced(target.path, []byte(content), 0644); err != nil {
		return nil, err
	}
	if out, err := runFor(30*time.Second, target.test[0], target.test[1:]...); err != nil {
		restore()
		return nil, fmt.Errorf("configuration test failed, old file restored: %s", lastLines(out, 3))
	}
	if out, err := runFor(60*time.Second, target.reload[0], target.reload[1:]...); err != nil {
		restore()
		_, _ = runFor(60*time.Second, target.reload[0], target.reload[1:]...)
		return nil, fmt.Errorf("reload failed, old file restored: %s", lastLines(out, 3))
	}
	return map[string]any{"target": name, "path": target.path, "written": true}, nil
}

// postfixSettings shows main.cf overrides (postconf -n) or changes some keys. Unknown
// parameter names are refused; postfix check must pass or main.cf is restored.
func postfixSettings(payload map[string]any) (map[string]any, error) {
	if str(payload, "action") != "write" {
		out, err := runFor(30*time.Second, "postconf", "-n")
		if err != nil {
			return nil, fmt.Errorf("postconf: %s", lastLines(out, 2))
		}
		settings := map[string]string{}
		for _, line := range strings.Split(out, "\n") {
			if key, value, ok := strings.Cut(line, " = "); ok {
				settings[strings.TrimSpace(key)] = value
			}
		}
		return map[string]any{"settings": settings}, nil
	}
	raw, _ := payload["settings"].(map[string]any)
	if len(raw) == 0 || len(raw) > 50 {
		return nil, errors.New("give 1 to 50 settings")
	}
	keys := []string{}
	for key, value := range raw {
		text, ok := value.(string)
		if !ok || !postconfKeyRE.MatchString(key) || len(text) > 2000 || strings.ContainsAny(text, "\r\n\x00") {
			return nil, fmt.Errorf("invalid setting %q", key)
		}
		if postfixManaged[key] {
			return nil, fmt.Errorf("%s is set by the panel: change it through the panel's mail settings", key)
		}
		if key == "message_size_limit" {
			// The mail filter takes 25 MiB; the rest is room for the headers Postfix adds.
			if n, err := strconv.Atoi(text); err != nil || n < 1 || n > 24<<20 {
				return nil, fmt.Errorf("message_size_limit: 1 to %d bytes (24 MB), the most the mail filter takes", 24<<20)
			}
		}
		if postfixRootRisk(key) {
			return nil, fmt.Errorf("%s is not allowed in this editor (it could run programs or write files as root)", key)
		}
		if out, err := runFor(10*time.Second, "postconf", "-d", "-h", key); err != nil || strings.Contains(out, "unknown parameter") {
			return nil, fmt.Errorf("unknown Postfix parameter %q", key)
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	masterCfMu.Lock()
	defer masterCfMu.Unlock()
	snapshotBefore("postfix")
	const mainCF = "/etc/postfix/main.cf"
	backup, err := os.ReadFile(mainCF)
	if err != nil {
		return nil, err
	}
	restore := func() { _ = writeFileSynced(mainCF, backup, 0644) }
	for _, key := range keys {
		if out, err := runFor(30*time.Second, "postconf", "-e", key+"="+raw[key].(string)); err != nil {
			restore()
			return nil, fmt.Errorf("postconf %s: %s", key, lastLines(out, 2))
		}
	}
	// Exit status and fatal/error lines decide; standing warnings of a host must not block every change.
	if out, err := runFor(60*time.Second, "postfix", "check"); err != nil || strings.Contains(out, "fatal:") || strings.Contains(out, "error:") {
		restore()
		return nil, fmt.Errorf("postfix check failed, main.cf restored: %s", lastLines(out, 3))
	}
	if out, err := runFor(60*time.Second, "systemctl", "reload", "postfix"); err != nil {
		restore()
		_, _ = runFor(60*time.Second, "systemctl", "reload", "postfix")
		return nil, fmt.Errorf("reload failed, main.cf restored: %s", lastLines(out, 3))
	}
	return map[string]any{"changed": keys}, nil
}

// fpmGlobal edits the [global] section of one PHP-FPM runtime through an include in its
// pool directory (master-level limits; per-site workers come from the package).
func fpmGlobal(payload map[string]any) (map[string]any, error) {
	rt, err := phpRuntimeInstalled(str(payload, "version"), phprt.FPM)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(rt.PoolDir, "00-otono-global.conf")
	old, readErr := os.ReadFile(path)
	if readErr != nil && !os.IsNotExist(readErr) {
		return nil, readErr
	}
	if str(payload, "action") != "write" {
		settings := map[string]string{}
		for _, line := range strings.Split(string(old), "\n") {
			if key, value, ok := strings.Cut(line, "="); ok {
				settings[strings.TrimSpace(key)] = strings.TrimSpace(value)
			}
		}
		return map[string]any{"version": rt.Version, "path": path, "settings": settings}, nil
	}
	raw, _ := payload["settings"].(map[string]any)
	lines := []string{"; Otono Panel PHP-FPM global settings", "[global]"}
	keys := []string{}
	for key := range raw {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value := fmt.Sprint(raw[key])
		switch key {
		case "process.max", "emergency_restart_threshold":
			if !fpmNumberRE.MatchString(value) {
				return nil, fmt.Errorf("%s must be a number", key)
			}
		case "emergency_restart_interval", "process_control_timeout":
			if !fpmTimeRE.MatchString(value) {
				return nil, fmt.Errorf("%s must be a number with optional s, m, h or d", key)
			}
		case "log_level":
			if !containsLine("alert\nerror\nwarning\nnotice\ndebug", value) {
				return nil, errors.New("log_level must be alert, error, warning, notice or debug")
			}
		default:
			return nil, fmt.Errorf("unsupported setting %q", key)
		}
		lines = append(lines, key+" = "+value)
	}
	restore := func() {
		if os.IsNotExist(readErr) {
			_ = os.Remove(path)
		} else {
			_ = os.WriteFile(path, old, 0644)
		}
	}
	if len(keys) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	} else if err := writeFileSynced(path, []byte(strings.Join(lines, "\n")+"\n"), 0644); err != nil {
		return nil, err
	}
	if err := phpTest(rt); err != nil {
		restore()
		return nil, fmt.Errorf("%v (old settings restored)", err)
	}
	if err := phpRestart(rt); err != nil {
		restore()
		_ = phpRestart(rt)
		return nil, fmt.Errorf("%v (old settings restored)", err)
	}
	return map[string]any{"version": rt.Version, "path": path, "written": true}, nil
}
