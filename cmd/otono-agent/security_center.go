package main

// Security center: fork bomb protection, compiler access, SMTP restrictions, the
// background process killer, and per-account resource limits and usage.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	forkBombFile  = "/etc/security/limits.d/90-otono-forkbomb.conf"
	compilerGroup = "compiler"
	smtpRuleFile  = "/etc/otono/smtp-restrict.nft"
	smtpUnit      = "otono-smtp-restrict"
	smtpUnitFile  = "/etc/systemd/system/" + smtpUnit + ".service"
	smtpTable     = "otono_smtp"
)

// compilerPaths are restricted to root and the compiler group; symlinks resolve to their target.
var compilerPaths = []string{"/usr/bin/gcc", "/usr/bin/cc", "/usr/bin/c++", "/usr/bin/g++", "/usr/bin/as", "/usr/bin/ld", "/usr/bin/cpp", "/usr/bin/clang", "/usr/bin/clang++"}

// /proc/<pid>/comm holds at most 15 characters, so longer names could never match.
var procNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,15}$`)

// anyStrings returns the string items of a JSON list, trimmed.
func anyStrings(value any) []string {
	items, _ := value.([]any)
	out := []string{}
	for _, item := range items {
		if text, ok := item.(string); ok {
			out = append(out, strings.TrimSpace(text))
		}
	}
	return out
}

// panelUser resolves an account user: a regular uid whose home is a managed account
// home (/home/<x> or /home2/<x>). Root and system users never pass.
func panelUser(username string) (*user.User, int, error) {
	if !usernameRE.MatchString(username) {
		return nil, 0, errors.New("invalid username")
	}
	account, err := user.Lookup(username)
	if err != nil {
		return nil, 0, err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil || uid < 1000 || uid > 60000 {
		return nil, 0, errors.New("not a panel account")
	}
	if home, err := cleanManagedHome(account.HomeDir); err != nil || home != filepath.Clean(account.HomeDir) {
		return nil, 0, errors.New("not a panel account")
	}
	return account, uid, nil
}

// panelUserHome checks that username is a panel account and that home is its home, so
// commands that run as the user never run as root or in another account's tree.
func panelUserHome(username, home string) error {
	account, _, err := panelUser(username)
	if err != nil {
		return err
	}
	if filepath.Clean(account.HomeDir) != filepath.Clean(home) {
		return errors.New("home does not belong to the account")
	}
	return nil
}

// securityCenterStatus reports fork bomb protection, compiler access and the SMTP restriction.
func securityCenterStatus(map[string]any) (map[string]any, error) {
	result := map[string]any{}
	raw, err := os.ReadFile(forkBombFile)
	fork := map[string]any{"enabled": err == nil}
	if err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 4 && fields[2] == "nproc" {
				if n, err := strconv.Atoi(fields[3]); err == nil {
					fork[fields[1]] = n
				}
			}
		}
	}
	result["forkBomb"] = fork
	restricted, drift := true, []string{}
	found := 0
	for _, path := range compilerTargets() {
		found++
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if info.Mode().Perm()&0o001 != 0 {
			restricted = false
			drift = append(drift, path)
		}
	}
	members := []string{}
	if out, err := exec.Command("getent", "group", compilerGroup).Output(); err == nil {
		parts := strings.Split(strings.TrimSpace(string(out)), ":")
		if len(parts) == 4 && parts[3] != "" {
			members = strings.Split(parts[3], ",")
		}
	}
	result["compilers"] = map[string]any{"restricted": found > 0 && restricted, "openPaths": drift, "allowUsers": members, "found": found}
	// The table itself, not the oneshot unit: a ruleset flush removes the table while the unit stays "active".
	_, smtpErr := runFor(10*time.Second, "nft", "list", "table", "inet", smtpTable)
	_, unitErr := runFor(10*time.Second, "systemctl", "is-enabled", "--quiet", smtpUnit)
	result["smtp"] = map[string]any{"enabled": smtpErr == nil, "persisted": unitErr == nil}
	return result, nil
}

// securityForkBomb sets or removes the nproc limits for account uids (applied by pam_limits).
func securityForkBomb(payload map[string]any) (map[string]any, error) {
	if enable, _ := payload["enable"].(bool); !enable {
		if err := os.Remove(forkBombFile); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		return map[string]any{"enabled": false}, nil
	}
	soft, hard := intValue(payload, "soft", 0), intValue(payload, "hard", 0)
	if soft == 0 {
		soft = 400
	}
	if hard == 0 {
		hard = soft + soft/2
	}
	// The count covers every process and thread of the uid, PHP workers included, so a low limit locks customers out of SSH and cron.
	if soft < 100 || hard < soft || hard > 100000 {
		return nil, errors.New("limits: soft 100+, hard >= soft, hard <= 100000")
	}
	// A uid range, not '*': system users (mysql, postgres, apache) log in through su/runuser too and must not be limited.
	text := fmt.Sprintf("# Otono Panel fork bomb protection: account uids only (1000-60000), applied at login.\n1000:60000    soft    nproc    %d\n1000:60000    hard    nproc    %d\n", soft, hard)
	if err := os.WriteFile(forkBombFile, []byte(text), 0644); err != nil {
		return nil, err
	}
	return map[string]any{"enabled": true, "soft": soft, "hard": hard}, nil
}

// compilerTargets returns the real files behind compilerPaths, once each.
func compilerTargets() []string {
	seen := map[string]bool{}
	out := []string{}
	for _, path := range compilerPaths {
		real, err := filepath.EvalSymlinks(path)
		if err != nil || seen[real] || !strings.HasPrefix(real, "/usr/") {
			continue
		}
		seen[real] = true
		out = append(out, real)
	}
	return out
}

// securityCompilers restricts the compilers to root and the compiler group, or opens
// them again, and sets the members of the group.
func securityCompilers(payload map[string]any) (map[string]any, error) {
	restrict, _ := payload["restrict"].(bool)
	allow := anyStrings(payload["allowUsers"])
	for _, name := range allow {
		if _, _, err := panelUser(name); err != nil {
			return nil, fmt.Errorf("%s: %v", name, err)
		}
	}
	if _, err := exec.Command("getent", "group", compilerGroup).Output(); err != nil {
		if out, err := exec.Command("groupadd", "-r", compilerGroup).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("groupadd: %s", strings.TrimSpace(string(out)))
		}
	}
	if out, err := exec.Command("gpasswd", "-M", strings.Join(allow, ","), compilerGroup).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("gpasswd: %s", strings.TrimSpace(string(out)))
	}
	changed := []string{}
	for _, path := range compilerTargets() {
		group, mode := "root", os.FileMode(0o755)
		if restrict {
			group, mode = compilerGroup, 0o750
		}
		if out, err := exec.Command("chgrp", group, path).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("chgrp %s: %s", path, strings.TrimSpace(string(out)))
		}
		if err := os.Chmod(path, mode); err != nil {
			return nil, err
		}
		changed = append(changed, path)
	}
	return map[string]any{"restricted": restrict, "paths": changed, "allowUsers": allow}, nil
}

// smtpRules lets only root and the MTA open outbound SMTP; loopback stays open so
// local programs keep submitting through the MTA.
func smtpRules() (string, error) {
	uids := []string{"0"}
	for _, name := range []string{"postfix", "exim"} {
		if account, err := user.Lookup(name); err == nil {
			uids = append(uids, account.Uid)
		}
	}
	if len(uids) == 1 {
		return "", errors.New("no MTA user (postfix or exim) found")
	}
	return fmt.Sprintf(`table inet %[1]s {}
delete table inet %[1]s
table inet %[1]s {
  chain output {
    type filter hook output priority 0; policy accept;
    oifname "lo" accept
    meta skuid { %[2]s } accept
    tcp dport { 25, 465, 587 } counter reject with tcp reset
  }
}
`, smtpTable, strings.Join(uids, ", ")), nil
}

// securitySMTP turns the outbound SMTP restriction on or off; check only validates the rules.
func securitySMTP(payload map[string]any) (map[string]any, error) {
	enable, _ := payload["enable"].(bool)
	checkOnly, _ := payload["check"].(bool)
	if !enable {
		if checkOnly {
			return map[string]any{"checked": true}, nil
		}
		_, _ = runFor(30*time.Second, "systemctl", "disable", "--now", smtpUnit)
		if _, err := runFor(10*time.Second, "nft", "list", "table", "inet", smtpTable); err == nil {
			if out, err := runFor(10*time.Second, "nft", "delete", "table", "inet", smtpTable); err != nil {
				return nil, fmt.Errorf("nft delete: %s", lastLines(out, 3))
			}
		}
		if err := os.Remove(smtpUnitFile); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		_, _ = runFor(30*time.Second, "systemctl", "daemon-reload")
		return map[string]any{"enabled": false}, nil
	}
	rules, err := smtpRules()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(smtpRuleFile), 0755); err != nil {
		return nil, err
	}
	temp := smtpRuleFile + ".new"
	if err := os.WriteFile(temp, []byte(rules), 0644); err != nil {
		return nil, err
	}
	defer os.Remove(temp)
	if out, err := runFor(10*time.Second, "nft", "-c", "-f", temp); err != nil {
		return nil, fmt.Errorf("nft check: %s", lastLines(out, 3))
	}
	if checkOnly {
		return map[string]any{"checked": true, "rules": rules}, nil
	}
	if err := renameSynced(temp, smtpRuleFile); err != nil {
		return nil, err
	}
	unit := fmt.Sprintf("[Unit]\nDescription=Otono Panel SMTP restriction\nAfter=network-pre.target firewalld.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/sbin/nft -f %s\nExecStop=/usr/sbin/nft delete table inet %s\n[Install]\nWantedBy=multi-user.target\n", smtpRuleFile, smtpTable)
	if err := os.WriteFile(smtpUnitFile, []byte(unit), 0644); err != nil {
		return nil, err
	}
	_, _ = runFor(30*time.Second, "systemctl", "daemon-reload")
	if out, err := runFor(30*time.Second, "systemctl", "enable", "--now", smtpUnit); err != nil {
		return nil, fmt.Errorf("enable: %s", lastLines(out, 3))
	}
	_, _ = runFor(30*time.Second, "systemctl", "restart", smtpUnit) // reload changed rules
	return map[string]any{"enabled": true}, nil
}

// securityProcessKill kills account processes whose name is on the admin's list.
func securityProcessKill(payload map[string]any) (map[string]any, error) {
	names := map[string]bool{}
	for _, name := range anyStrings(payload["names"]) {
		if !procNameRE.MatchString(name) {
			return nil, fmt.Errorf("invalid process name %q", name)
		}
		names[name] = true
	}
	killed := []map[string]any{}
	if len(names) == 0 {
		return map[string]any{"killed": killed}, nil
	}
	entries, _ := os.ReadDir("/proc")
	homes := map[int]bool{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		comm, err := os.ReadFile("/proc/" + entry.Name() + "/comm")
		if err != nil || !names[strings.TrimSpace(string(comm))] {
			continue
		}
		uid := procUID(pid)
		if uid < 1000 || uid > 60000 {
			continue
		}
		if _, ok := homes[uid]; !ok {
			account, err := user.LookupId(strconv.Itoa(uid))
			homes[uid] = err == nil && func() bool {
				home, err := cleanManagedHome(account.HomeDir)
				return err == nil && home == account.HomeDir
			}()
		}
		if !homes[uid] {
			continue
		}
		if process, err := os.FindProcess(pid); err == nil && process.Kill() == nil {
			killed = append(killed, map[string]any{"pid": pid, "uid": uid, "name": strings.TrimSpace(string(comm))})
		}
	}
	return map[string]any{"killed": killed}, nil
}

// procUID is the real uid of a process, or -1.
func procUID(pid int) int {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return -1
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) > 1 {
				if uid, err := strconv.Atoi(fields[1]); err == nil {
					return uid
				}
			}
		}
	}
	return -1
}

// accountResources limits the account's user slice: SSH and cron sessions, its app units
// and its PHP-FPM masters with their workers (fpm_account.go), which all run in that
// slice. lsphp workers (OpenLiteSpeed, LiteSpeed) are limited by their pool size instead.
func accountResources(payload map[string]any) (map[string]any, error) {
	account, uid, err := panelUser(str(payload, "username"))
	if err != nil {
		return nil, err
	}
	cpu, memory, tasks := intValue(payload, "cpuPct", 0), intValue(payload, "memoryMb", 0), intValue(payload, "maxProcesses", 0)
	ioMB, iops := intValue(payload, "ioMbps", 0), intValue(payload, "iops", 0)
	if cpu < 0 || cpu > 6400 || memory < 0 || memory > 1048576 || tasks < 0 || tasks > 100000 || ioMB < 0 || ioMB > 100000 || iops < 0 || iops > 1000000 {
		return nil, errors.New("limit out of range")
	}
	// First: systemd refusing a limit must not cost the mail limit.
	if err := saveSendLimit(account.Username, payload); err != nil {
		return nil, err
	}
	value := func(n int, unit string) string {
		if n == 0 {
			return "infinity"
		}
		return strconv.Itoa(n) + unit
	}
	cpuValue := ""
	if cpu > 0 {
		cpuValue = strconv.Itoa(cpu) + "%"
	}
	slice := fmt.Sprintf("user-%d.slice", uid)
	args := []string{"set-property", slice, "CPUQuota=" + cpuValue, "MemoryMax=" + value(memory, "M"), "TasksMax=" + value(tasks, "")}
	if out, err := runFor(30*time.Second, "systemctl", args...); err != nil {
		return nil, fmt.Errorf("set-property: %s", lastLines(out, 3))
	}
	// I/O limits apply to the block device holding the home directory; systemd
	// resolves the path to its device. An empty assignment clears the old list. They go
	// in their own call: a device systemd cannot limit must not cost the CPU/memory limits.
	ioArgs := []string{"set-property", slice}
	for _, key := range []string{"IOReadBandwidthMax", "IOWriteBandwidthMax", "IOReadIOPSMax", "IOWriteIOPSMax"} {
		ioArgs = append(ioArgs, key+"=")
	}
	warning := ""
	if home := account.HomeDir; filepath.IsAbs(home) && !strings.ContainsAny(home, " \t\n") {
		if ioMB > 0 {
			ioArgs = append(ioArgs, fmt.Sprintf("IOReadBandwidthMax=%s %dM", home, ioMB), fmt.Sprintf("IOWriteBandwidthMax=%s %dM", home, ioMB))
		}
		if iops > 0 {
			ioArgs = append(ioArgs, fmt.Sprintf("IOReadIOPSMax=%s %d", home, iops), fmt.Sprintf("IOWriteIOPSMax=%s %d", home, iops))
		}
	} else if ioMB > 0 || iops > 0 {
		warning = "account home directory is not usable for I/O limits"
	}
	if out, err := runFor(30*time.Second, "systemctl", ioArgs...); err != nil {
		warning = "I/O limits not applied: " + lastLines(out, 3)
	}
	return map[string]any{"slice": slice, "cpuPct": cpu, "memoryMb": memory, "maxProcesses": tasks, "ioMbps": ioMB, "iops": iops, "warning": warning}, nil
}

// removeAccountResources drops the slice limits of a terminated account.
func removeAccountResources(uid int) {
	dir := fmt.Sprintf("/etc/systemd/system.control/user-%d.slice.d", uid)
	if _, err := os.Stat(dir); err == nil {
		_ = os.RemoveAll(dir)
		_, _ = runFor(30*time.Second, "systemctl", "daemon-reload")
	}
}

// procSample is the process count, memory and CPU time of one uid.
type procSample struct {
	count int
	rssKB int64
	ticks int64
}

// sampleUIDs sums the process count, memory and CPU ticks of each uid from /proc.
func sampleUIDs(uids map[int]bool) map[int]*procSample {
	out := map[int]*procSample{}
	for uid := range uids {
		out[uid] = &procSample{}
	}
	entries, _ := os.ReadDir("/proc")
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		sample, ok := out[procUID(pid)]
		if !ok {
			continue
		}
		sample.count++
		if raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/statm", pid)); err == nil {
			if fields := strings.Fields(string(raw)); len(fields) > 1 {
				pages, _ := strconv.ParseInt(fields[1], 10, 64)
				sample.rssKB += pages * int64(os.Getpagesize()) / 1024
			}
		}
		if raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err == nil {
			text := string(raw)
			if i := strings.LastIndex(text, ")"); i > 0 {
				fields := strings.Fields(text[i+1:])
				if len(fields) > 12 {
					u, _ := strconv.ParseInt(fields[11], 10, 64)
					s, _ := strconv.ParseInt(fields[12], 10, 64)
					sample.ticks += u + s
				}
			}
		}
	}
	return out
}

// accountUsage reports processes, memory and CPU per account user, measured over one second.
func accountUsage(payload map[string]any) (map[string]any, error) {
	names := anyStrings(payload["usernames"])
	if len(names) > 2000 {
		return nil, errors.New("too many accounts")
	}
	uids := map[int]bool{}
	byUID := map[int]string{}
	for _, name := range names {
		if _, uid, err := panelUser(name); err == nil {
			uids[uid] = true
			byUID[uid] = name
		}
	}
	// The account's cgroup (accountCgroupDirs) gives the same numbers as the metrics:
	// CPU time, NPROC and I/O counters are read before and after the second, so CPU %,
	// I/O per second and IOPS are rates over it.
	dirs := accountCgroupDirs()
	type counters struct{ cpu, rbytes, wbytes, ios uint64 }
	read := func(dir string) counters {
		c := counters{cpu: cgroupCPUUsec(dir)}
		if raw, err := os.ReadFile(filepath.Join(dir, "io.stat")); err == nil {
			c.rbytes, c.wbytes, c.ios = parseIOStat(string(raw))
		}
		return c
	}
	before := map[int]counters{}
	start := time.Now()
	for uid := range uids {
		if dir, ok := dirs[strconv.Itoa(uid)]; ok {
			before[uid] = read(dir)
		}
	}
	first := sampleUIDs(uids)
	time.Sleep(time.Second)
	second := sampleUIDs(uids)
	after := map[int]counters{}
	for uid := range before {
		after[uid] = read(dirs[strconv.Itoa(uid)])
	}
	elapsed := time.Since(start).Seconds() // the same interval as the counters above
	workers := phpWorkersByUID()
	items := []map[string]any{}
	for uid, name := range byUID {
		cpu := float64(second[uid].ticks - first[uid].ticks) // clock ticks per second are 100 on Linux
		if cpu < 0 {
			cpu = 0
		} // a process exited between the samples
		item := map[string]any{"username": name, "processes": second[uid].count, "memoryMb": second[uid].rssKB / 1024, "cpuPct": cpu, "ep": workers[uid]}
		if dir, ok := dirs[strconv.Itoa(uid)]; ok {
			b, a := before[uid], after[uid]
			rate := func(now, then uint64) float64 {
				if now < then || elapsed <= 0 {
					return 0 // the slice was made again between the reads
				}
				return float64(now-then) / elapsed
			}
			// The cgroup holds every process of the account's slice, PHP-FPM units included;
			// its numbers replace the /proc ones, which count by uid only.
			item["cpuPct"] = rate(a.cpu, b.cpu) / 10000 // microseconds per second -> % of one CPU
			item["memoryMb"] = readUintFile(filepath.Join(dir, "memory.current")) / 1024 / 1024
			item["nproc"] = readUintFile(filepath.Join(dir, "pids.current"))
			item["ioReadKBs"] = rate(a.rbytes, b.rbytes) / 1024
			item["ioWriteKBs"] = rate(a.wbytes, b.wbytes) / 1024
			item["iops"] = rate(a.ios, b.ios)
		}
		slice := fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%d.slice/", uid)
		if raw, err := os.ReadFile(slice + "memory.max"); err == nil {
			item["memoryMax"] = strings.TrimSpace(string(raw))
		}
		if raw, err := os.ReadFile(slice + "pids.max"); err == nil {
			item["tasksMax"] = strings.TrimSpace(string(raw))
		}
		if raw, err := os.ReadFile(slice + "cpu.max"); err == nil {
			item["cpuMax"] = strings.TrimSpace(string(raw))
		}
		if raw, err := os.ReadFile(slice + "io.max"); err == nil {
			item["ioMax"] = strings.TrimSpace(string(raw))
		}
		items = append(items, item)
	}
	return map[string]any{"items": items}, nil
}
