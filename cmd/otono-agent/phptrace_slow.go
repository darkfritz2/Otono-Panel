package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// PHP-FPM slow log for traced pools (docs/MONITOR.md): when a request runs past the trace
// threshold, the pool's master copies the worker's PHP stack into a log, internal functions
// included (usleep, mysqli_query, curl_exec), with no extension in the site.
//
// The master reads the stack with ptrace. The masters run as root in httpd_t, and SELinux
// does not let httpd_t trace httpd_t, so this needs the panel's module otono_fpm_slowlog
// (process ptrace and capability sys_ptrace, httpd_t on itself). That rule alone would also
// let PHP running as apache in the stock www pools read the memory of Apache's own workers
// (same user, same domain). kernel.yama.ptrace_scope = 1 closes that: only a parent may
// trace its children, which is what the master does. The owner approved both. The scope is
// set before the module is loaded, so the gap is never open.

const (
	slowlogModule  = "otono_fpm_slowlog"
	slowlogCIL     = "/usr/share/otono/selinux/" + slowlogModule + ".cil"
	slowlogSysctl  = "/etc/sysctl.d/90-otono-ptrace.conf"
	slowlogMarker  = phptraceStateDir + "/slowlog.ready"
	ptraceScopeKey = "/proc/sys/kernel/yama/ptrace_scope"
)

const slowlogCILText = `; Otono Panel (docs/MONITOR.md): PHP-FPM masters (root, httpd_t) read the stack of a
; worker that runs past the slow log threshold. kernel.yama.ptrace_scope = 1 keeps other
; httpd_t processes from tracing what is not their own child.
(allow httpd_t self (process (ptrace)))
(allow httpd_t self (capability (sys_ptrace)))
`

// ptraceScope is the kernel's Yama ptrace scope, -1 when unknown.
func ptraceScope() int {
	raw, err := os.ReadFile(ptraceScopeKey)
	if err != nil {
		return -1
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return -1
	}
	return n
}

// slowlogReady: the module was installed by slowlogEnsure and the scope still allows a
// master to trace its children but nothing else (1, or 2 = root only).
func slowlogReady() bool {
	s := ptraceScope()
	return (s == 1 || s == 2) && fileExists(slowlogMarker)
}

// slowlogEnsure sets the ptrace scope and loads the module, once per server.
func slowlogEnsure() error {
	if slowlogReady() {
		return nil
	}
	s := ptraceScope()
	if s < 0 || s > 2 {
		return fmt.Errorf("kernel.yama.ptrace_scope is %d: the PHP-FPM slow log cannot work", s)
	}
	// The scope is written to a file whatever it is now, so a reboot keeps it: the module
	// stays loaded across reboots. A stricter scope the admin set (2) is kept.
	want := max(1, s)
	if _, err := writeFileIfChanged(slowlogSysctl, []byte("# Otono Panel: only a parent may trace its own children (docs/MONITOR.md, PHP slow log).\nkernel.yama.ptrace_scope = "+strconv.Itoa(want)+"\n"), 0644); err != nil {
		return err
	}
	if out, err := runFor(20*time.Second, "sysctl", "-q", "-p", slowlogSysctl); err != nil || ptraceScope() != want {
		return fmt.Errorf("set kernel.yama.ptrace_scope: %s", lastLines(out, 2))
	}
	if out, _ := runFor(time.Minute, "semodule", "-l"); !strings.Contains("\n"+out, "\n"+slowlogModule+"\n") {
		if err := os.MkdirAll(filepath.Dir(slowlogCIL), 0755); err != nil {
			return err
		}
		if err := writeFileAtomic(slowlogCIL, []byte(slowlogCILText), 0644); err != nil {
			return err
		}
		if out, err := runFor(5*time.Minute, "semodule", "-i", slowlogCIL); err != nil {
			return fmt.Errorf("semodule -i %s: %s", slowlogModule, lastLines(out, 2))
		}
	}
	if err := os.MkdirAll(phptraceStateDir, 0700); err != nil {
		return err
	}
	return os.WriteFile(slowlogMarker, []byte("ok\n"), 0600)
}

// slowlogGuard keeps the scope up while the module is loaded, run by every sweep (each
// minute): /etc/sysctl.conf or a later sysctl.d file can set 0 again at boot, and an admin
// can with sysctl -w. Then the scope goes back to 1; if that fails, the module goes.
func slowlogGuard() {
	if ptraceScope() != 0 {
		return
	}
	loaded, _ := filepath.Glob("/var/lib/selinux/*/active/modules/*/" + slowlogModule)
	if len(loaded) == 0 && !fileExists(slowlogMarker) {
		return
	}
	if os.WriteFile(ptraceScopeKey, []byte("1\n"), 0644) == nil && ptraceScope() == 1 {
		return
	}
	_ = os.Remove(slowlogMarker)
	_, _ = runFor(5*time.Minute, "semodule", "-r", slowlogModule)
}

// slowlogLines are the pool lines of the slow log: the threshold in whole seconds (PHP-FPM
// counts no finer), at least one.
func slowlogLines(poolKey string, thresholdMs int) string {
	if !slowlogReady() {
		return ""
	}
	return "slowlog = " + slowlogPath(poolKey) + "\n" +
		"request_slowlog_timeout = " + strconv.Itoa(max(1, (thresholdMs+999)/1000)) + "s\n" +
		"request_slowlog_trace_depth = 40\n"
}

func slowlogPath(poolKey string) string { return filepath.Join(phptraceLogDir, poolKey+".slow") }

var (
	slowHeadRE  = regexp.MustCompile(`^\[(\d{2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2})\]\s+\[pool [^\]]+\] pid \d+$`)
	slowFrameRE = regexp.MustCompile(`^\[0x[0-9a-f]+\] (.+)\(\) (\S+):\d+$`)
)

// slowEntry is one stuck request from the slow log.
type slowEntry struct {
	at     int64
	script string
	frames []string // innermost first, "fn@file"
}

// phptraceReadSlow takes the pool's slow log away (rename: the master opens the file anew
// for every entry), reads at most 4 MB and turns at most 100 entries into samples. The
// file is root's in a root-only folder, so it is opened without following a link.
func phptraceReadSlow(poolKey, home string, thresholdMs int) []map[string]any {
	path := slowlogPath(poolKey)
	taken := path + ".read"
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	if err := os.Rename(path, taken); err != nil {
		return nil
	}
	defer os.Remove(taken)
	fd, err := syscall.Open(taken, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), taken)
	defer f.Close()
	out := []map[string]any{}
	for _, e := range parseSlowlog(io.LimitReader(f, 4<<20), home) {
		if len(out) >= 100 {
			break
		}
		if m, ok := slowSample(e, thresholdMs); ok {
			out = append(out, m)
		}
	}
	return out
}

// parseSlowlog reads the entries; paths are shown relative to the home folder.
func parseSlowlog(r io.Reader, home string) []slowEntry {
	entries := []slowEntry{}
	var cur *slowEntry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	rel := func(p string) string { return strings.TrimPrefix(p, strings.TrimSuffix(home, "/")+"/") }
	now := time.Now().Unix()
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if m := slowHeadRE.FindStringSubmatch(line); m != nil {
			at, err := time.ParseInLocation("02-Jan-2006 15:04:05", m[1], time.Local)
			if err != nil || at.Unix() < now-8*86400 || at.Unix() > now+86400 {
				cur = nil
				continue
			}
			entries = append(entries, slowEntry{at: at.Unix()})
			cur = &entries[len(entries)-1]
			continue
		}
		if cur == nil {
			continue
		}
		if s, ok := strings.CutPrefix(line, "script_filename = "); ok {
			cur.script = cutRunes(rel(s), 255)
		} else if m := slowFrameRE.FindStringSubmatch(line); m != nil && len(cur.frames) < 40 {
			// ";" joins frames and "@" splits function from file: as prepend.php does,
			// they are replaced (class@anonymous, odd file names).
			fn := strings.NewReplacer("->", "::", ";", "_", "@", "_").Replace(m[1]) // "::" as Excimer names methods
			file := strings.ReplaceAll(rel(m[2]), ";", "_")
			cur.frames = append(cur.frames, cutRunes(fn, 200)+"@"+cutRunes(file, 300))
		}
	}
	return entries
}

// slowSample is one entry as a tracer sample: one stack seen once, at least the threshold
// long (in whole seconds, as the slow log counts). A stack seen by the slow log is a moment, not time: the innermost function says
// what the request was doing, so the analysis reads its name (phptraceAnalyse, slow).
func slowSample(e slowEntry, thresholdMs int) (map[string]any, bool) {
	if len(e.frames) == 0 {
		return nil, false
	}
	key := make([]string, len(e.frames))
	for i, fr := range e.frames {
		key[len(e.frames)-1-i] = fr // outermost first, as prepend.php writes them
	}
	m, ok := phptraceAnalyse(phptraceSample{At: e.at, URI: e.script, Ms: max(1, (thresholdMs+999)/1000) * 1000, Stacks: map[string]int{strings.Join(key, ";"): 1}, slow: true})
	if ok {
		m["source"] = "slowlog"
	}
	return m, ok
}

// slowlogRemove removes the pool's slow log files (a stopped trace).
func slowlogRemove(poolKey string) {
	_ = os.Remove(slowlogPath(poolKey))
	_ = os.Remove(slowlogPath(poolKey) + ".read")
}
