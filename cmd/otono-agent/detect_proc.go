package main

// Site-compromise detections, part 1: suspicious processes of account users
// (detect.processes) and the kill reaction (detect.kill). See docs/DETECTIONS.md.
//
// Everything is read from /proc as root, read-only; no program of the account is run.
// Account processes are uid 1000-60000 with a managed home (/home/<x>, /home2/<x>).

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/sys/unix"
)

// procEntry is what the checks need of one process.
type procEntry struct {
	pid, ppid, uid int
	start          uint64 // clock ticks after boot (field 22 of stat): pid reuse changes it
	comm, exe      string
	cmdline        string
	sockets        []sockEntry // TCP sockets among its open files
	stdioSocket    *sockEntry  // a socket on fd 0, 1 or 2, if any
}

// sockEntry is one line of /proc/<pid>/net/tcp{,6}.
type sockEntry struct {
	local, remote string // address:port
	remotePort    int
	state         string // "01" established, "0A" listen
	localLoop     bool
	remoteLoop    bool
	localPort     int
}

// Our own rule lists (not taken from any other product). Names are compared with
// /proc/<pid>/comm (15 characters at most) and the executable's base name, lower case.
var (
	minerNames = map[string]bool{"xmrig": true, "xmr-stak": true, "xmrstak": true, "minerd": true, "cpuminer": true,
		"ccminer": true, "cgminer": true, "bfgminer": true, "ethminer": true, "nbminer": true, "t-rex": true,
		"lolminer": true, "phoenixminer": true, "gminer": true, "srbminer": true, "srbminer-multi": true,
		"teamredminer": true, "nanominer": true, "kawpowminer": true, "nheqminer": true, "xmrig-notls": true}
	// Arguments only mining software takes: pool URLs and miner options.
	minerArgs = []string{"stratum+tcp://", "stratum+ssl://", "stratum+tls://", "stratum2+tcp://", "--donate-level", "--randomx-", "--coin=monero", "-a rx/0", "--algo=rx/0", "cryptonight", "nicehash.com"}
	// Ports mining pools commonly listen on. A connection to one is a hint, not a proof.
	poolPorts = map[int]bool{3333: true, 4444: true, 5555: true, 6666: true, 7777: true, 14433: true, 14444: true, 45560: true, 45700: true}
	// Names of kernel threads. An account process that calls itself this is hiding.
	kernelNamePrefixes = []string{"kworker", "kswapd", "ksoftirqd", "kthreadd", "migration/", "rcu_", "kdevtmpfs", "khugepaged", "jbd2/", "kblockd"}
	shellNames         = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "csh": true, "tcsh": true, "busybox": true}
	netToolNames       = map[string]bool{"nc": true, "ncat": true, "netcat": true, "socat": true, "telnet": true, "wget": true, "curl": true}
)

// isInterpreter is true for perl and python, which reverse shells often use.
func isInterpreter(name string) bool {
	return name == "perl" || strings.HasPrefix(name, "python") || name == "ruby" || name == "php" || name == "lua"
}

// isPHPServer is true for the PHP process that serves web requests.
func isPHPServer(comm string) bool {
	return strings.HasPrefix(comm, "php-fpm") || strings.HasPrefix(comm, "lsphp") || strings.HasPrefix(comm, "php-cgi")
}

// cleanText cuts attacker-controlled text to n bytes and replaces control characters.
func cleanText(text string, n int) string {
	if len(text) > n {
		text = text[:n]
	}
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		if unicode.Is(unicode.Cf, r) {
			return '?' // invisible, and some turn the order of what follows around
		}
		return r
	}, strings.ToValidUTF8(text, "?"))
}

// parseStat reads ppid and start time from the text of /proc/<pid>/stat. The name in
// brackets may hold spaces and ')', so the fields are counted after the last ')'.
func parseStat(raw string) (ppid int, start uint64, ok bool) {
	i := strings.LastIndexByte(raw, ')')
	if i < 0 {
		return 0, 0, false
	}
	fields := strings.Fields(raw[i+1:])
	if len(fields) < 20 { // fields[0] is field 3 (state); field 22 is fields[19]
		return 0, 0, false
	}
	ppid, err1 := strconv.Atoi(fields[1])
	start, err2 := strconv.ParseUint(fields[19], 10, 64)
	return ppid, start, err1 == nil && err2 == nil
}

// parseNetTCP reads /proc/net/tcp or tcp6 text into sockets by inode.
func parseNetTCP(text string, v6 bool, into map[string]sockEntry) {
	for _, line := range strings.Split(text, "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		local, lport, lloop, ok1 := hexAddr(f[1], v6)
		remote, rport, rloop, ok2 := hexAddr(f[2], v6)
		if !ok1 || !ok2 || f[9] == "0" {
			continue
		}
		into[f[9]] = sockEntry{local: local, remote: remote, remotePort: rport, localPort: lport, state: f[3], localLoop: lloop, remoteLoop: rloop}
	}
}

// hexAddr decodes "0100007F:0050" (IPv4) or the 32-digit IPv6 form, both in host
// (little-endian) word order as the kernel prints them.
func hexAddr(field string, v6 bool) (text string, port int, loop bool, ok bool) {
	parts := strings.Split(field, ":")
	if len(parts) != 2 {
		return "", 0, false, false
	}
	p, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return "", 0, false, false
	}
	var ip []byte
	for i := 0; i+8 <= len(parts[0]); i += 8 {
		word, err := strconv.ParseUint(parts[0][i:i+8], 16, 32)
		if err != nil {
			return "", 0, false, false
		}
		ip = append(ip, byte(word), byte(word>>8), byte(word>>16), byte(word>>24))
	}
	if (!v6 && len(ip) != 4) || (v6 && len(ip) != 16) {
		return "", 0, false, false
	}
	addr := fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3])
	loop = ip[0] == 127
	if v6 {
		// ::ffff:a.b.c.d is IPv4; ::1 is loopback.
		if strings.Repeat("\x00", 10)+"\xff\xff" == string(ip[:12]) {
			addr = fmt.Sprintf("%d.%d.%d.%d", ip[12], ip[13], ip[14], ip[15])
			loop = ip[12] == 127
		} else {
			var b strings.Builder
			for i := 0; i < 16; i += 2 {
				if i > 0 {
					b.WriteByte(':')
				}
				fmt.Fprintf(&b, "%x", uint16(ip[i])<<8|uint16(ip[i+1]))
			}
			addr = "[" + b.String() + "]"
			loop = string(ip) == strings.Repeat("\x00", 15)+"\x01"
		}
	}
	return addr + ":" + strconv.FormatUint(p, 10), int(p), loop, true
}

// readProc reads one process; ok is false when it is gone or not an account process.
func readProc(pid int, accountUID func(int) bool, netns map[string]map[string]sockEntry) (procEntry, bool) {
	base := "/proc/" + strconv.Itoa(pid)
	p := procEntry{pid: pid, uid: procUID(pid)}
	if !accountUID(p.uid) {
		return p, false
	}
	stat, err := os.ReadFile(base + "/stat")
	if err != nil {
		return p, false
	}
	var ok bool
	if p.ppid, p.start, ok = parseStat(string(stat)); !ok {
		return p, false
	}
	comm, _ := os.ReadFile(base + "/comm")
	p.comm = cleanText(strings.TrimSpace(string(comm)), 32)
	exe, _ := os.Readlink(base + "/exe")
	p.exe = cleanText(exe, 300)
	cmd, _ := readHead(base+"/cmdline", 4096) // an argv can be megabytes; the rules need the start
	p.cmdline = cleanText(strings.TrimSpace(strings.ReplaceAll(string(cmd), "\x00", " ")), 300)
	// Sockets: the process's own network namespace, read once per namespace.
	ns, _ := os.Readlink(base + "/ns/net")
	table, seen := netns[ns]
	if !seen {
		table = map[string]sockEntry{}
		if raw, err := os.ReadFile(base + "/net/tcp"); err == nil {
			parseNetTCP(string(raw), false, table)
		}
		if raw, err := os.ReadFile(base + "/net/tcp6"); err == nil {
			parseNetTCP(string(raw), true, table)
		}
		netns[ns] = table
	}
	fds, _ := os.ReadDir(base + "/fd")
	if len(fds) > 4096 {
		fds = fds[:4096]
	}
	for _, fd := range fds {
		link, err := os.Readlink(base + "/fd/" + fd.Name())
		if err != nil || !strings.HasPrefix(link, "socket:[") {
			continue
		}
		sock, found := table[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")]
		if !found {
			continue
		}
		p.sockets = append(p.sockets, sock)
		if n := fd.Name(); (n == "0" || n == "1" || n == "2") && p.stdioSocket == nil {
			s := sock
			p.stdioSocket = &s
		}
	}
	return p, true
}

// procFinding is one finding of detect.processes. key identifies it across runs (no pid).
type procFinding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Key      string `json:"key"`
	User     string `json:"user"`
	UID      int    `json:"uid"`
	PID      int    `json:"pid"`
	Start    uint64 `json:"start"`
	Comm     string `json:"comm"`
	Exe      string `json:"exe"`
	Cmdline  string `json:"cmdline"`
	Detail   string `json:"detail"`
}

// checkProcess applies the rules to one process. parent is nil when unknown; appPorts
// are the ports the panel gave the account's apps.
func checkProcess(p procEntry, parent *procEntry, appPorts map[int]bool) []procFinding {
	out := []procFinding{}
	add := func(rule, severity, title, detail string) {
		// The key leaves out the pid and arguments (a restarted miner is the same finding),
		// but keeps the address for socket rules: ignoring one listening port of python3
		// must not silence a later one on another port.
		key := rule + "|" + p.exe
		switch rule {
		case "listen", "bind-shell", "reverse-shell", "pool-port":
			key += "|" + detail
		}
		out = append(out, procFinding{Rule: rule, Severity: severity, Title: title, Key: key, UID: p.uid,
			PID: p.pid, Start: p.start, Comm: p.comm, Exe: p.exe, Cmdline: p.cmdline, Detail: detail})
	}
	name := strings.ToLower(p.comm)
	exeBase := strings.ToLower(filepath.Base(strings.TrimSuffix(p.exe, " (deleted)")))
	lowerCmd := strings.ToLower(p.cmdline)
	if minerNames[name] || minerNames[exeBase] {
		add("miner-name", "critical", "Cryptocurrency miner running", "process name "+p.comm)
	} else {
		for _, arg := range minerArgs {
			if strings.Contains(lowerCmd, arg) {
				add("miner-args", "critical", "Process started with mining options", "argument "+arg)
				break
			}
		}
	}
	for _, prefix := range kernelNamePrefixes {
		if strings.HasPrefix(name, prefix) {
			add("kernel-name", "critical", "Account process named like a kernel thread", "name "+p.comm+", program "+p.exe)
			break
		}
	}
	switch {
	case strings.HasPrefix(p.exe, "/tmp/") || strings.HasPrefix(p.exe, "/var/tmp/") || strings.HasPrefix(p.exe, "/dev/shm/"):
		add("exe-tmp", "critical", "Program run from a temporary folder", p.exe)
	case strings.HasPrefix(p.exe, "/memfd:"):
		add("exe-memfd", "critical", "Program run from memory only (no file)", p.exe)
	case strings.HasSuffix(p.exe, " (deleted)"):
		// An updated program still running also shows this: a warning only.
		add("exe-deleted", "warning", "Program whose file was deleted", p.exe)
	}
	isShellLike := shellNames[name] || netToolNames[name] || isInterpreter(name)
	if s := p.stdioSocket; s != nil && isShellLike && s.state == "01" && !s.remoteLoop {
		add("reverse-shell", "critical", "Shell with its input or output on a network connection", "connected to "+s.remote)
	}
	pool, listen := "", ""
	for _, s := range p.sockets {
		if s.state == "01" && !s.remoteLoop && poolPorts[s.remotePort] && pool == "" {
			pool = s.remote
		}
		if s.state == "0A" && !s.localLoop && !appPorts[s.localPort] && listen == "" {
			listen = s.local
		}
	}
	if pool != "" {
		add("pool-port", "warning", "Connection to a port mining pools use", "connected to "+pool)
	}
	if listen != "" {
		// An interpreter (python -m http.server, a Node app) listening is a warning only.
		if shellNames[name] || netToolNames[name] {
			add("bind-shell", "critical", "Shell or network tool listening for connections", "listening on "+listen)
		} else {
			// Development servers (8888, 9999 and the like) do this too: never critical alone.
			add("listen", "warning", "Account program listening on a public address", "listening on "+listen)
		}
	}
	if parent != nil && isPHPServer(parent.comm) {
		switch {
		case netToolNames[name] || isInterpreter(name):
			add("php-child", "critical", "Network tool or interpreter started by a PHP worker", "parent "+parent.comm)
		case shellNames[name] && !strings.Contains(lowerCmd, "sendmail"):
			// mail() runs "sh -c sendmail ..."; image tools also go through a shell: a warning.
			add("php-shell", "warning", "Shell started by a PHP worker", "parent "+parent.comm)
		}
	}
	return out
}

// detectProcesses is the detect.processes operation. Payload: appPorts {username: [ports]}.
func detectProcesses(payload map[string]any) (map[string]any, error) {
	appPorts := map[string]map[int]bool{}
	if raw, ok := payload["appPorts"].(map[string]any); ok {
		for name, list := range raw {
			ports := map[int]bool{}
			items, _ := list.([]any)
			for _, item := range items {
				if n, ok := item.(float64); ok && n > 0 && n < 65536 {
					ports[int(n)] = true
				}
			}
			appPorts[name] = ports
		}
	}
	users := map[int]string{}
	accountUID := func(uid int) bool {
		if uid < 1000 || uid > 60000 {
			return false
		}
		name, seen := users[uid]
		if !seen {
			if account, err := user.LookupId(strconv.Itoa(uid)); err == nil {
				if home, err := cleanManagedHome(account.HomeDir); err == nil && home == filepath.Clean(account.HomeDir) {
					name = account.Username
				}
			}
			users[uid] = name
		}
		return name != ""
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	procs := map[int]procEntry{}
	netns := map[string]map[string]sockEntry{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if p, ok := readProc(pid, accountUID, netns); ok {
			procs[pid] = p
		}
	}
	findings := []procFinding{}
	for _, p := range procs {
		var parent *procEntry
		if pp, ok := procs[p.ppid]; ok {
			parent = &pp
		} else if comm, err := os.ReadFile("/proc/" + strconv.Itoa(p.ppid) + "/comm"); err == nil {
			// A PHP worker of another uid (lsphp under the web server) still counts.
			parent = &procEntry{pid: p.ppid, comm: strings.TrimSpace(string(comm))}
		}
		for _, f := range checkProcess(p, parent, appPorts[users[p.uid]]) {
			if len(findings) < 500 {
				f.User = users[p.uid]
				findings = append(findings, f)
			}
		}
	}
	return map[string]any{"findings": findings, "processes": len(procs)}, nil
}

// detectKill is the detect.kill operation: SIGKILL to pid only while its uid and start
// time are still those of the finding (a reused pid is never hit), and only for an
// account process. Payload: pid, uid, start.
func detectKill(payload map[string]any) (map[string]any, error) {
	pid, uid := intValue(payload, "pid", 0), intValue(payload, "uid", 0)
	start, err := strconv.ParseUint(str(payload, "start"), 10, 64)
	if err != nil || pid <= 1 || pid > 4194304 || uid < 1000 || uid > 60000 {
		return nil, errors.New("invalid process")
	}
	account, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return nil, errors.New("not a panel account")
	}
	if _, _, err := panelUser(account.Username); err != nil {
		return nil, err
	}
	same := func() bool {
		raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return false
		}
		_, got, ok := parseStat(string(raw))
		return ok && got == start && procUID(pid) == uid
	}
	if !same() {
		return map[string]any{"killed": false, "reason": "the process has ended or its pid now belongs to another process"}, nil
	}
	// A pidfd pins the process: the signal cannot reach a pid reused after the check.
	fd, err := unix.PidfdOpen(pid, 0)
	if err == nil {
		defer unix.Close(fd)
		if !same() {
			return map[string]any{"killed": false, "reason": "the process has ended"}, nil
		}
		if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil {
			return nil, err
		}
		return map[string]any{"killed": true}, nil
	}
	// shortcut: without pidfd (seccomp or an old kernel) the check and the kill are two steps; a pid reused in between is possible but needs the same start tick.
	if err := unix.Kill(pid, unix.SIGKILL); err != nil {
		return nil, err
	}
	return map[string]any{"killed": true}, nil
}

// readHead reads at most max bytes from the start of a /proc file.
func readHead(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}
