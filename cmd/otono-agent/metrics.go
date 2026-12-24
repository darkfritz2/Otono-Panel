package main

// Server metrics for the dashboard: CPU, memory, load, disk, network and service state.

import (
	"bufio"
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

var metricsMu sync.Mutex
var lastCPUTotal, lastCPUIdle uint64
var lastNetRx, lastNetTx uint64
var lastMetricAt time.Time

// readCPU returns the total and idle (idle + iowait) CPU ticks since boot.
func readCPU() (uint64, uint64) {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0
	}
	line := strings.SplitN(string(raw), "\n", 2)[0]
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return 0, 0
	}
	var total, idle uint64
	for i, value := range fields[1:] {
		parsed, _ := strconv.ParseUint(value, 10, 64)
		total += parsed
		if i == 3 || i == 4 {
			idle += parsed
		}
	}
	return total, idle
}

// readMemory returns used and total memory in MB; used is total minus MemAvailable.
func readMemory() (used, total uint64) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	values := map[string]uint64{}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		value, _ := strconv.ParseUint(fields[1], 10, 64)
		values[strings.TrimSuffix(fields[0], ":")] = value
	}
	total = values["MemTotal"] / 1024
	available := values["MemAvailable"] / 1024
	if total > available {
		used = total - available
	}
	return
}

// readNetwork returns the bytes received and sent on all interfaces except lo.
func readNetwork() (uint64, uint64) {
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	var rx, tx uint64
	for _, line := range strings.Split(string(raw), "\n") {
		parts := strings.Split(strings.TrimSpace(line), ":")
		if len(parts) != 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		if name == "lo" {
			continue
		}
		fields := strings.Fields(parts[1])
		if len(fields) < 9 {
			continue
		}
		in, _ := strconv.ParseUint(fields[0], 10, 64)
		out, _ := strconv.ParseUint(fields[8], 10, 64)
		rx += in
		tx += out
	}
	return rx, tx
}

// metricsSnapshot returns the current metrics. CPU use is measured since the previous call.
func metricsSnapshot(payload map[string]any) (map[string]any, error) {
	metricsMu.Lock()
	defer metricsMu.Unlock()
	total, idle := readCPU()
	cpuPct := 0.0
	if lastCPUTotal > 0 && total > lastCPUTotal {
		deltaTotal := total - lastCPUTotal
		deltaIdle := idle - lastCPUIdle
		if deltaTotal > 0 {
			cpuPct = (1 - float64(deltaIdle)/float64(deltaTotal)) * 100
		}
	}
	lastCPUTotal, lastCPUIdle = total, idle
	now := time.Now()
	memUsed, memTotal := readMemory()
	load := 0.0
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) > 0 {
			load, _ = strconv.ParseFloat(fields[0], 64)
		}
	}
	uptime := int64(0)
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) > 0 {
			value, _ := strconv.ParseFloat(fields[0], 64)
			uptime = int64(value)
		}
	}
	diskUsedPct, diskFreeMB := 0.0, int64(0)
	if out, err := exec.Command("df", "-P", "/", "/home", "/var").Output(); err == nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		for _, line := range lines[1:] { // the fullest: /home and /var can be disks of their own
			fields := strings.Fields(line)
			if len(fields) < 5 {
				continue
			}
			if used, err := strconv.ParseFloat(strings.TrimSuffix(fields[4], "%"), 64); err == nil && used > diskUsedPct {
				diskUsedPct, diskFreeMB = used, int64(parseKB(fields[3])/1024)
			}
		}
	}
	rx, tx := readNetwork()
	netRxMB := float64(rx) / 1024 / 1024
	netTxMB := float64(tx) / 1024 / 1024
	_ = lastNetRx
	_ = lastNetTx
	lastNetRx, lastNetTx = rx, tx
	lastMetricAt = now
	services := map[string]bool{}
	for _, service := range []string{"nginx", "httpd", "lshttpd", "php-fpm", "mariadb", "named", "postfix", "dovecot", "pure-ftpd", "sshd"} {
		// Optional services (NGINX) that are not enabled are not reported, so they raise no alert.
		if exec.Command("systemctl", "is-enabled", "--quiet", service).Run() != nil {
			continue
		}
		err := exec.Command("systemctl", "is-active", "--quiet", service).Run()
		services[service] = err == nil
	}
	problems := map[string]string{} // further conditions the monitoring alerts on, by event kind
	if why := olsHtaccessFailure.Load(); why != nil {
		problems["htaccess"] = *why
	}
	if why := olsRootRefused.Load(); why != nil {
		problems["docroot"] = *why // "" closes the alert; left out until the sites were looked at
	}
	return map[string]any{"problems": problems, "cpuPct": cpuPct, "memoryUsedMb": memUsed, "memoryTotalMb": memTotal, "load1": load, "diskUsedPct": diskUsedPct, "diskFreeMb": diskFreeMB, "netRxMb": netRxMB, "netTxMb": netTxMB, "uptimeSeconds": uptime, "services": services, "accounts": readAccountMetrics(), "at": now.UTC()}, nil
}

// readAccountMetrics reads memory and CPU use per account uid from its cgroup: the one
// builds before 2026-12-18 made (otono.slice/otono-<uid>.slice, gone after a reboot) or else
// systemd's user-<uid>.slice, where the account's PHP-FPM unit, apps, Web Disk and logins
// run. Without the second, an account without isolation cgroups had no samples at all.
// Uids that are not panel accounts are dropped by the collector.
// accountCgroupDirs maps each account uid (1000 and up, as text) to its cgroup folder:
// systemd's user-<uid>.slice, or isolation's otono-<uid>.slice where that exists.
func accountCgroupDirs() map[string]string {
	dirs := map[string]string{}
	scan := func(root, prefix string) {
		entries, _ := os.ReadDir(root)
		for _, entry := range entries {
			name := entry.Name()
			if !entry.IsDir() || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".slice") {
				continue
			}
			uid := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".slice")
			if n, err := strconv.Atoi(uid); err == nil && n >= 1000 {
				dir := filepath.Join(root, name)
				// An isolation cgroup left empty (its guard turned off) must not hide the
				// user slice where the account's processes now run.
				if prefix == "otono-" {
					if procs, _ := os.ReadFile(filepath.Join(dir, "cgroup.procs")); len(strings.TrimSpace(string(procs))) == 0 {
						continue
					}
				}
				dirs[uid] = dir
			}
		}
	}
	scan("/sys/fs/cgroup/user.slice", "user-")
	scan("/sys/fs/cgroup/otono.slice", "otono-") // isolation's own cgroup wins
	return dirs
}

// cgroupCPUUsec is usage_usec from a cgroup's cpu.stat: CPU time used, in microseconds.
func cgroupCPUUsec(dir string) uint64 {
	raw, err := os.ReadFile(filepath.Join(dir, "cpu.stat"))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "usage_usec" {
			n, _ := strconv.ParseUint(fields[1], 10, 64)
			return n
		}
	}
	return 0
}

func readAccountMetrics() []map[string]any {
	dirs := accountCgroupDirs()
	workers := phpWorkersByUID()
	items := []map[string]any{}
	for uid, dir := range dirs {
		account, err := user.LookupId(uid)
		if err != nil {
			continue
		}
		memory := readUintFile(filepath.Join(dir, "memory.current")) / 1024 / 1024
		limit := readUintFile(filepath.Join(dir, "memory.max")) / 1024 / 1024
		cpuUsec := cgroupCPUUsec(dir)
		item := map[string]any{"username": account.Username, "uid": uid, "memoryMb": memory, "memoryLimitMb": limit, "cpuUsec": cpuUsec,
			// NPROC: tasks (processes and threads) in the cgroup, what TasksMax limits.
			"nproc": readUintFile(filepath.Join(dir, "pids.current")), "nprocMax": readUintFile(filepath.Join(dir, "pids.max"))}
		if n, err := strconv.Atoi(uid); err == nil {
			item["ep"] = workers[n]
		}
		if raw, err := os.ReadFile(filepath.Join(dir, "io.stat")); err == nil {
			rbytes, wbytes, ios := parseIOStat(string(raw))
			item["ioReadBytes"], item["ioWriteBytes"], item["ioOps"] = rbytes, wbytes, ios
		}
		items = append(items, item)
	}
	return items
}

// parseIOStat sums the read and write bytes and operations of every device in a cgroup's
// io.stat ("MAJ:MIN rbytes=.. wbytes=.. rios=.. wios=.. dbytes=.. dios=.."). Counters only
// grow; the collector turns them into rates.
func parseIOStat(text string) (rbytes, wbytes, ios uint64) {
	for _, line := range strings.Split(text, "\n") {
		for _, field := range strings.Fields(line) {
			key, value, ok := strings.Cut(field, "=")
			if !ok {
				continue
			}
			n, _ := strconv.ParseUint(value, 10, 64)
			switch key {
			case "rbytes":
				rbytes += n
			case "wbytes":
				wbytes += n
			case "rios", "wios":
				ios += n
			}
		}
	}
	return rbytes, wbytes, ios
}

// isPHPWorker: PHP-FPM pool workers (the master runs as root) and LiteSpeed's lsphp.
func isPHPWorker(comm string) bool {
	return strings.HasPrefix(comm, "php-fpm") || strings.HasPrefix(comm, "lsphp")
}

// phpWorkersByUID counts each account uid's PHP worker processes: its entry processes
// (EP), the requests running PHP at once. Pools are pm = ondemand, so a worker exists
// while it serves a request. shortcut: an idle worker lives on for
// pm.process_idle_timeout (10 s) and still counts; read the pool status page if exact
// concurrency is needed.
func phpWorkersByUID() map[int]int {
	out := map[int]int{}
	entries, _ := os.ReadDir("/proc")
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
		if err != nil || !isPHPWorker(strings.TrimSpace(string(comm))) {
			continue
		}
		if uid := procUID(pid); uid >= 1000 {
			out[uid]++
		}
	}
	return out
}

// readUintFile reads a number from a cgroup file; max and errors give 0.
func readUintFile(path string) uint64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	value := strings.TrimSpace(string(raw))
	if value == "max" {
		return 0
	}
	parsed, _ := strconv.ParseUint(value, 10, 64)
	return parsed
}

func parseKB(value string) int64 {
	parsed, _ := strconv.ParseInt(value, 10, 64)
	return parsed
}
