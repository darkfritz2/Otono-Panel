package main

// PHP tracer (docs/MONITOR.md): which scripts of a site are slow, heavy or failing.
//
// Two levels, both started by an admin for one site and both ending by themselves:
//
//   - log: the site's PHP-FPM pool writes an access log line per request (duration,
//     CPU, peak memory, status, script). No code runs inside the site. The master
//     (root, httpd_t) writes the file under /var/log/php-fpm, which already has the log
//     label; a subfolder, so the stock logrotate rule (which signals only the shared
//     master) does not rotate it away from the account masters. phptraceCollect
//     truncates it instead (the master opens it O_APPEND).
//   - deep: also a sampling profile of slow requests: the pool prepends the panel's own
//     prepend.php (Excimer, a sampling profiler extension from Remi) as php_value, so a
//     site's own auto_prepend_file (a WAF plugin) still wins. The file stops working at
//     the end time written into the pool, so a pool file restored from a backup or
//     left behind by a failed call cannot keep profiling.
//
// The trace state lives on the agent (/etc/otono/php-trace/<pool>.json): site.apply
// renders the pool with phptraceLines, so a re-render keeps the trace.
//
// On PHP-FPM a traced pool also gets the PHP-FPM slow log (phptrace_slow.go): the stack of
// every request that runs past the threshold, internal functions included.
//
// LiteSpeed and OpenLiteSpeed run lsphp, which has no pool and no access log. There the
// vhost prepends a per-site stub (phptraceStub) in both modes: prepend.php then also writes
// one line per request (time, CPU, memory, status, script) into the spool, which collect
// sums like the access log. Those lines are written as the account user, so an account can
// forge its own numbers; they are capped and typed like the samples. The vhost is rendered
// by site.apply, which the control plane queues when an LS trace starts or stops.
//
// The CLI (cron) is not seen.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"otonopanel/v3/internal/phprt"
)

const (
	phptraceStateDir = "/etc/otono/php-trace"
	phptraceLogDir   = "/var/log/otono-trace"
	phptraceCodeDir  = "/usr/share/otono/php-trace"
	phptracePrepend  = phptraceCodeDir + "/prepend.php"
	phptraceBegin    = "; BEGIN otono-trace"
	phptraceEnd      = "; END otono-trace"
	// phptraceMaxDays: the longest trace an admin can start (also checked by the API).
	phptraceMaxDays = 7
)

var (
	poolKeyRE      = regexp.MustCompile(`^[a-z][a-z0-9_]{2,31}-[a-z0-9_-]{1,253}$`)
	poolBasedirRE  = regexp.MustCompile(`(?m)^php_admin_value\[open_basedir\] = (.*)$`)
	phptraceSpoolN = regexp.MustCompile(`^[0-9]{8}-[0-9]{1,7}\.jsonl$`)
)

// phptraceState is one traced pool. Offset and Inode remember how far the access log
// was read.
type phptraceState struct {
	Mode        string `json:"mode"` // log | deep
	Until       int64  `json:"until"`
	ThresholdMs int    `json:"thresholdMs"`
	Offset      int64  `json:"offset"`
	Inode       uint64 `json:"inode"`
	Engine      string `json:"engine,omitempty"` // "" (PHP-FPM), "lsws" or "openlitespeed"
}

// phptraceLSEngine: the web engines that run lsphp, traced through the vhost stub.
func phptraceLSEngine(engine string) bool { return engine == "lsws" || engine == "openlitespeed" }

func phptraceStatePath(poolKey string) string {
	return filepath.Join(phptraceStateDir, poolKey+".json")
}

func phptraceLoad(poolKey string) (phptraceState, bool) {
	var st phptraceState
	raw, err := os.ReadFile(phptraceStatePath(poolKey))
	if err != nil || json.Unmarshal(raw, &st) != nil || (st.Mode != "log" && st.Mode != "deep") {
		return st, false
	}
	return st, true
}

func phptraceSave(poolKey string, st phptraceState) error {
	if err := os.MkdirAll(phptraceStateDir, 0700); err != nil {
		return err
	}
	raw, _ := json.Marshal(st)
	return writeFileAtomic(phptraceStatePath(poolKey), raw, 0600)
}

// phptraceSpool is the folder prepend.php writes to: inside the account's tmp folder,
// which open_basedir allows and which is labelled httpd_sys_rw_content_t. One folder per
// pool: two traced sites of one account must not read or clear each other's requests.
func phptraceSpool(home, poolKey string) string {
	return filepath.Join(home, "tmp", ".otono-trace", poolKey)
}

// phptraceDeep reports whether the pool is in a running deep trace whose prepend file
// is in place.
func phptraceDeep(poolKey string) (phptraceState, bool) {
	st, ok := phptraceLoad(poolKey)
	return st, ok && st.Engine == "" && st.Mode == "deep" && st.Until > time.Now().Unix() && fileExists(phptracePrepend)
}

// phptraceStub is the per-site file a LiteSpeed vhost prepends, alone in its folder: the
// site's open_basedir gets that folder and prepend.php, not the other sites' stubs (which
// name their homes).
func phptraceStub(poolKey string) string {
	return filepath.Join(phptraceCodeDir, "sites", poolKey, "stub.php")
}

// phptraceLSBasedir is what a traced LiteSpeed site adds to its open_basedir. The trailing
// slash keeps the folder entry from matching a sibling name.
func phptraceLSBasedir(poolKey string) string {
	return ":" + phptracePrepend + ":" + filepath.Dir(phptraceStub(poolKey)) + "/"
}

// phptraceLSActive: a running LiteSpeed trace whose stub and prepend.php are in place.
func phptraceLSActive(poolKey string) bool {
	st, ok := phptraceLoad(poolKey)
	return ok && poolKeyRE.MatchString(poolKey) && phptraceLSEngine(st.Engine) && st.Until > time.Now().Unix() &&
		fileExists(phptraceStub(poolKey)) && fileExists(phptracePrepend)
}

// phptraceSpoolRE: the spool path goes into a PHP string literal in the stub.
var phptraceSpoolRE = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

// phptraceWriteStub writes the site's stub: the trace settings as a constant, then
// prepend.php. A stopped trace (st.Mode "") leaves an inert stub ("<?php"): a vhost not yet
// re-rendered still names the file, and a missing auto_prepend_file fails every request.
// shortcut: inert stubs are never removed (a few bytes per site ever traced); remove those
// no vhost names if that list grows.
func phptraceWriteStub(poolKey, home string, st phptraceState) error {
	if !poolKeyRE.MatchString(poolKey) {
		return errors.New("invalid pool")
	}
	dir := filepath.Dir(phptraceStub(poolKey))
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0755) // lsphp runs as the account user
	body := "<?php\n"
	if st.Mode != "" {
		spool := phptraceSpool(home, poolKey)
		if !phptraceSpoolRE.MatchString(spool) {
			return errors.New("the home folder has characters the tracer cannot use")
		}
		flags := "L" // L: one line per request; D: also profile slow requests
		if st.Mode == "deep" {
			flags = "LD"
		}
		body += "// Otono Panel PHP tracer (docs/MONITOR.md): generated while an administrator traces this site.\n" +
			"const OTONO_TRACE_CFG = '" + strconv.FormatInt(st.Until, 10) + ":" + strconv.Itoa(st.ThresholdMs) + ":" + flags + ":" + spool + "';\n" +
			"require '" + phptracePrepend + "';\n"
	}
	_, err := writeFileIfChanged(phptraceStub(poolKey), []byte(body), 0644)
	return err
}

// phptraceLSOpts adds a running trace to a LiteSpeed vhost's PHP options (lswsVhostPHP):
// the stub as auto_prepend_file and its folder in open_basedir. A site that sets its own
// auto_prepend_file in its PHP options keeps it and is not traced (docs/MONITOR.md).
func phptraceLSOpts(poolKey string, opts phpSiteOpts) phpSiteOpts {
	if opts.Basedir == "" || !phptraceLSActive(poolKey) {
		return opts
	}
	for _, line := range opts.Lines { // "kind key value"
		if f := strings.Fields(line); len(f) >= 2 && f[1] == "auto_prepend_file" {
			return opts
		}
	}
	opts.Basedir += phptraceLSBasedir(poolKey)
	opts.Lines = append(append([]string(nil), opts.Lines...), "php_value auto_prepend_file "+phptraceStub(poolKey))
	return opts
}

// phptraceOLS is the same for an OpenLiteSpeed vhost (olsVhostConf): what to add to its
// open_basedir and the phpIniOverride line. Both are "" without a running trace. The
// values hold only constant paths and a pool key (poolKeyRE: [a-z0-9_-]).
func phptraceOLS(poolKey string) (basedir, line string) {
	if !phptraceLSActive(poolKey) {
		return "", ""
	}
	return phptraceLSBasedir(poolKey), "php_value auto_prepend_file \"" + phptraceStub(poolKey) + "\"\n"
}

// phptraceBasedir is the pool's open_basedir: in a deep trace with the folder of
// prepend.php added. A prepend file outside open_basedir fails every request with a
// 500, and a second php_admin_value[open_basedir] line does not replace the first
// (tested on PHP-FPM 8.3), so the one line itself carries the folder.
func phptraceBasedir(poolKey, basedir string) string {
	if _, deep := phptraceDeep(poolKey); deep && basedir != "" {
		return basedir + ":" + phptraceCodeDir
	}
	return basedir
}

// phptraceLines is the pool block for a traced pool, "" for one that is not traced or
// whose trace ended. In a deep trace it prepends prepend.php; the pool's open_basedir
// must come from phptraceBasedir.
func phptraceLines(poolKey, home string) string {
	st, ok := phptraceLoad(poolKey)
	if !ok || st.Until <= time.Now().Unix() || !poolKeyRE.MatchString(poolKey) || st.Engine != "" {
		return ""
	}
	// Numbers first and the request URI last: PHP-FPM cuts a log line at 1024 bytes, and
	// a script path or URI can hold spaces. Tabs separate the fields.
	b := phptraceBegin + " (until " + strconv.FormatInt(st.Until, 10) + ")\n" +
		"access.log = " + filepath.Join(phptraceLogDir, poolKey+".log") + "\n" +
		"access.format = \"%{%s}T\t%{mili}d\t%{total}C\t%{kilo}M\t%s\t%m\t%f\t%r\"\n" +
		slowlogLines(poolKey, st.ThresholdMs)
	// The spool goes into the pool file: the same strict check as the LiteSpeed stub.
	if _, deep := phptraceDeep(poolKey); deep && phptraceSpoolRE.MatchString(phptraceSpool(home, poolKey)) {
		// until:threshold:flags:spool; D = profile slow requests (prepend.php).
		b += "php_value[auto_prepend_file] = " + phptracePrepend + "\n" +
			"env[OTONO_TRACE] = " + strconv.FormatInt(st.Until, 10) + ":" + strconv.Itoa(st.ThresholdMs) + ":D:" + phptraceSpool(home, poolKey) + "\n"
	}
	return b + phptraceEnd + "\n"
}

// phptraceStrip removes the trace block from a pool file's text.
func phptraceStrip(conf string) string {
	i := strings.Index(conf, phptraceBegin)
	if i < 0 {
		return conf
	}
	j := strings.Index(conf[i:], phptraceEnd)
	if j < 0 {
		return conf[:i]
	}
	rest := conf[i+j+len(phptraceEnd):]
	return conf[:i] + strings.TrimPrefix(rest, "\n")
}

// phptraceMaster finds the per-account master that runs the pool.
func phptraceMaster(poolKey string) (accountFPM, string, error) {
	for _, m := range accountFPMMasters() {
		if m.user != poolUser(poolKey) {
			continue
		}
		p := m.poolPath(poolKey)
		if fileExists(p) {
			return m, p, nil
		}
	}
	return accountFPM{}, "", errors.New("this site has no PHP-FPM pool of its own (LiteSpeed, OpenLiteSpeed and sites without PHP cannot be traced)")
}

// phptraceSet is "phptrace.set": {poolKey, mode: off|log|deep, untilUnix, thresholdMs}.
// It writes the state, puts the block into the pool, tests the master and reloads it;
// on a failed test the pool file goes back as it was.
func phptraceSet(payload map[string]any) (map[string]any, error) {
	poolKey := str(payload, "poolKey")
	mode := str(payload, "mode")
	if !poolKeyRE.MatchString(poolKey) {
		return nil, errors.New("invalid pool")
	}
	if mode != "off" && mode != "log" && mode != "deep" {
		return nil, errors.New("invalid mode")
	}
	account, _, err := panelUser(poolUser(poolKey))
	if err != nil {
		return nil, err
	}
	home := filepath.Clean(account.HomeDir)
	until := int64(intValue(payload, "untilUnix", 0))
	threshold := intValue(payload, "thresholdMs", 1000)
	now := time.Now().Unix()
	if mode != "off" && (until <= now || until > now+phptraceMaxDays*86400) {
		return nil, fmt.Errorf("the trace must end within %d days", phptraceMaxDays)
	}
	if threshold < 100 || threshold > 60000 {
		return nil, errors.New("threshold must be 100-60000 ms")
	}
	engine, version := str(payload, "engine"), str(payload, "version")
	if engine != "" && !phptraceLSEngine(engine) {
		return nil, errors.New("invalid engine")
	}
	unlock := fpmUserLock(account.Username)
	defer unlock()
	if prev, had := phptraceLoad(poolKey); phptraceLSEngine(engine) || (mode == "off" && had && phptraceLSEngine(prev.Engine)) {
		return phptraceSetLS(account.Username, home, poolKey, mode, until, threshold, engine, version)
	}
	return phptraceSetLocked(account.Username, home, poolKey, mode, until, threshold)
}

// phptraceSetLS starts or stops a LiteSpeed trace: the state and the stub. The vhost lines
// come with the next site.apply, which the control plane queues ("rerender").
func phptraceSetLS(username, home, poolKey, mode string, until int64, threshold int, engine, version string) (map[string]any, error) {
	if mode == "off" {
		// The stub goes inert first: a removed state with a live stub would trace unseen.
		if fileExists(phptraceStub(poolKey)) {
			if err := phptraceWriteStub(poolKey, home, phptraceState{}); err != nil {
				return nil, err
			}
		}
		_ = os.Remove(phptraceStatePath(poolKey))
		phptraceClearSpool(username, home, poolKey)
		return map[string]any{"mode": "off", "rerender": true}, nil
	}
	if stack := currentStack(); stack != engine {
		return nil, fmt.Errorf("the server runs the %s stack, not %s: reload the page", stack, engine)
	}
	rt, err := phprt.Get(version, phprt.LSPHP)
	if err != nil {
		return nil, err
	}
	if !fileExists(rt.CLI) {
		return nil, fmt.Errorf("lsphp %s is not installed", version)
	}
	if err := phptraceInstallCode(); err != nil {
		return nil, err
	}
	if out, err := runFor(20*time.Second, rt.CLI, "-l", phptracePrepend); err != nil {
		return nil, fmt.Errorf("prepend.php does not pass php -l on lsphp %s: %s", version, lastLines(out, 2))
	}
	if mode == "deep" {
		// shortcut: checked with the plain lsphp, not an OpenLiteSpeed site's own php.d; a site
		// whose php.d lacks Excimer gets light lines only. Check olsScanDir if that matters.
		out, err := runFor(20*time.Second, rt.CLI, "-r", `echo extension_loaded("excimer") ? "yes" : "no";`)
		if err != nil || strings.TrimSpace(out) != "yes" {
			return nil, fmt.Errorf("the Excimer profiler is not installed for lsphp %s: install it first (Monitor › PHP tracer)", version)
		}
	}
	// The spool is made as the account user: root never creates folders in a home.
	if out, err := userRun(username, home, 30*time.Second, "", nil, "/usr/bin/mkdir", "-p", "-m", "0700", "--", phptraceSpool(home, poolKey)); err != nil {
		return nil, fmt.Errorf("trace folder: %s", lastLines(out, 2))
	}
	prevState, hadState := phptraceLoad(poolKey)
	st := phptraceState{Mode: mode, Until: until, ThresholdMs: threshold, Engine: engine}
	if err := phptraceSave(poolKey, st); err != nil {
		return nil, err
	}
	if err := phptraceWriteStub(poolKey, home, st); err != nil {
		restoreState(poolKey, prevState, hadState)
		return nil, err
	}
	return map[string]any{"mode": mode, "until": until, "rerender": true}, nil
}

// phptraceSetLocked is phptraceSet with the inputs checked and fpmUserLock held, for a
// PHP-FPM pool.
func phptraceSetLocked(username, home, poolKey, mode string, until int64, threshold int) (map[string]any, error) {
	warning := ""
	if mode != "off" {
		// The slow log needs the SELinux module and the ptrace scope once per server; a
		// trace without it still runs (slowlogLines adds nothing), and says why.
		if err := slowlogEnsure(); err != nil {
			warning = "The trace runs without the PHP-FPM slow log: " + err.Error()
		}
	}
	m, poolPath, err := phptraceMaster(poolKey)
	if err != nil {
		if mode == "off" {
			_ = os.Remove(phptraceStatePath(poolKey))
			phptraceForget(username, home, poolKey)
			return map[string]any{"mode": "off"}, nil
		}
		return nil, err
	}
	if mode == "deep" {
		if err := phptraceDeepReady(m); err != nil {
			return nil, err
		}
		// The spool is made as the account user: root never creates folders in a home.
		if out, err := userRun(username, home, 30*time.Second, "", nil, "/usr/bin/mkdir", "-p", "-m", "0700", "--", phptraceSpool(home, poolKey)); err != nil {
			return nil, fmt.Errorf("trace folder: %s", lastLines(out, 2))
		}
	}
	previous, err := os.ReadFile(poolPath)
	if err != nil {
		return nil, err
	}
	prevState, hadState := phptraceLoad(poolKey)
	if mode == "off" {
		_ = os.Remove(phptraceStatePath(poolKey))
	} else {
		st := phptraceState{Mode: mode, Until: until, ThresholdMs: threshold}
		if hadState { // keep the read position of a running trace
			st.Offset, st.Inode = prevState.Offset, prevState.Inode
		}
		if err := phptraceLogDirReady(); err != nil {
			return nil, err
		}
		if err := phptraceSave(poolKey, st); err != nil {
			return nil, err
		}
	}
	conf := phptraceStrip(string(previous))
	if mm := poolBasedirRE.FindStringSubmatchIndex(conf); mm != nil {
		basedir := strings.TrimSuffix(conf[mm[2]:mm[3]], ":"+phptraceCodeDir)
		conf = conf[:mm[2]] + phptraceBasedir(poolKey, basedir) + conf[mm[3]:]
	} else if _, deep := phptraceDeep(poolKey); deep {
		restoreState(poolKey, prevState, hadState)
		return nil, errors.New("the pool has no open_basedir line: deep tracing is not possible")
	}
	conf += phptraceLines(poolKey, home)
	restore := func() {
		_ = os.WriteFile(poolPath, previous, 0640)
		restoreState(poolKey, prevState, hadState)
	}
	if err := writeFileAtomic(poolPath, []byte(conf), 0640); err != nil {
		restore()
		return nil, err
	}
	if err := m.test(); err != nil {
		restore()
		return nil, err
	}
	if err := m.apply(false); err != nil {
		restore()
		_ = m.apply(false)
		return nil, err
	}
	if mode == "off" {
		phptraceForget(username, home, poolKey)
	} else if mode == "log" {
		phptraceClearSpool(username, home, poolKey) // left over from a deep trace
	}
	return map[string]any{"mode": mode, "until": until, "warning": warning}, nil
}

// phptraceLogDirReady makes the log folder: root-owned 0700, labelled httpd_log_t (the
// per-account masters run as root in httpd_t and open the logs). Not under
// /var/log/php-fpm: that folder is apache's (0770), and a process running as apache
// could swap a subfolder there for a link that root then writes and truncates through.
// shortcut: chcon, no fcontext rule; a full restorecon of /var/log sets var_log_t, and the
// next trace start labels it again.
func phptraceLogDirReady() error {
	if err := os.Mkdir(phptraceLogDir, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	info, err := os.Lstat(phptraceLogDir)
	if err != nil {
		return err
	}
	sys, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || sys.Uid != 0 {
		return errors.New(phptraceLogDir + " is not a root-owned folder")
	}
	_ = os.Chmod(phptraceLogDir, 0700)
	if out, err := exec.Command("chcon", "-t", "httpd_log_t", phptraceLogDir).CombinedOutput(); err != nil {
		return fmt.Errorf("label %s: %s", phptraceLogDir, lastLines(string(out), 2))
	}
	return nil
}

// phptraceForget removes a stopped trace's log and the samples left in the spool.
func phptraceForget(username, home, poolKey string) {
	_ = os.Remove(filepath.Join(phptraceLogDir, poolKey+".log"))
	slowlogRemove(poolKey)
	phptraceClearSpool(username, home, poolKey)
}

// phptraceClearSpool empties the pool's spool, as the account user.
func phptraceClearSpool(username, home, poolKey string) {
	_, _ = userRun(username, home, 30*time.Second, "", nil, "/usr/bin/rm", "-rf", "--", phptraceSpool(home, poolKey))
}

// phptraceSweep is "phptrace.sweep", run every minute by the control plane: the agent's
// own clean-up of traces nobody collects (a suspended or removed site, a lost database
// row). Traces that ended or lost their pool are taken out; a running trace's log over
// 256 MB (not collected for long) is emptied; logs without a trace are removed.
func phptraceSweep(map[string]any) (map[string]any, error) {
	slowlogGuard()
	if fileExists(phptracePrepend) {
		_ = phptraceInstallCode() // an agent upgrade brings a new prepend.php
	}
	now := time.Now().Unix()
	// A trace that ended in the last 10 minutes is left to phptrace.collect, which reads its
	// last lines and re-renders a LiteSpeed vhost; the sweep takes what nobody collects.
	const grace = 600
	keep := map[string]bool{}
	stopped := 0
	entries, _ := os.ReadDir(phptraceStateDir)
	for _, e := range entries {
		poolKey, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !poolKeyRE.MatchString(poolKey) {
			continue
		}
		st, ok := phptraceLoad(poolKey)
		if ok && phptraceLSEngine(st.Engine) && st.Until > now-grace && currentStack() == st.Engine {
			if _, _, err := panelUser(poolUser(poolKey)); err == nil {
				keep[poolKey] = true // a LiteSpeed trace: no pool to check; its stub ends by itself
				continue
			}
		}
		if _, _, err := phptraceMaster(poolKey); ok && st.Engine == "" && err == nil && st.Until > now-grace {
			keep[poolKey] = true
			log := filepath.Join(phptraceLogDir, poolKey+".log")
			if info, err := os.Lstat(log); err == nil && info.Mode().IsRegular() && info.Size() > 256<<20 {
				if f, err := os.OpenFile(log, os.O_WRONLY|syscall.O_NOFOLLOW, 0); err == nil {
					_ = f.Truncate(0)
					f.Close()
				}
			}
			if info, err := os.Lstat(slowlogPath(poolKey)); err == nil && info.Mode().IsRegular() && info.Size() > 64<<20 {
				_ = os.Remove(slowlogPath(poolKey)) // not collected for long; the master opens it anew
			}
			continue
		}
		if _, err := phptraceSet(map[string]any{"poolKey": poolKey, "mode": "off"}); err == nil {
			stopped++
		} else if _, _, perr := panelUser(poolUser(poolKey)); perr != nil {
			// The account is gone, and its pools with it.
			if fileExists(phptraceStub(poolKey)) {
				_ = phptraceWriteStub(poolKey, "", phptraceState{})
			}
			_ = os.Remove(phptraceStatePath(poolKey))
			_ = os.Remove(filepath.Join(phptraceLogDir, poolKey+".log"))
			slowlogRemove(poolKey)
		}
	}
	logs, _ := os.ReadDir(phptraceLogDir)
	for _, e := range logs {
		// The state file is looked at again: a trace may have started during the sweep.
		if poolKey, ok := phptraceLogPool(e.Name()); ok && !keep[poolKey] && !fileExists(phptraceStatePath(poolKey)) {
			_ = os.Remove(filepath.Join(phptraceLogDir, e.Name()))
		}
	}
	return map[string]any{"stopped": stopped}, nil
}

// restoreState puts the trace state back as it was before a failed change.
func restoreState(poolKey string, prev phptraceState, had bool) {
	if had {
		_ = phptraceSave(poolKey, prev)
	} else {
		_ = os.Remove(phptraceStatePath(poolKey))
	}
}

// phptraceDeepReady checks that the master loads Excimer and that prepend.php is
// valid PHP for this version (a syntax error there would fail every request).
func phptraceDeepReady(m accountFPM) error {
	if err := phptraceInstallCode(); err != nil {
		return err
	}
	cmd := exec.Command(m.rt.CLI, "-r", `echo extension_loaded("excimer") ? "yes" : "no";`)
	if m.site != "" {
		cmd.Env = append(os.Environ(), "PHP_INI_SCAN_DIR="+m.scanDir())
	}
	out, err := runCmdFor(cmd, 20*time.Second)
	if err != nil || strings.TrimSpace(out) != "yes" {
		return fmt.Errorf("the Excimer profiler is not installed for PHP %s: install it first (Monitor › PHP tracer)", m.rt.Version)
	}
	if out, err := runFor(20*time.Second, m.rt.CLI, "-l", phptracePrepend); err != nil {
		return fmt.Errorf("prepend.php does not pass php -l on PHP %s: %s", m.rt.Version, lastLines(out, 2))
	}
	return nil
}

// phptraceInstallCode writes prepend.php (embedded in the agent) root-owned and
// world-readable: the pool workers run as the account users.
func phptraceInstallCode() error {
	if err := os.MkdirAll(phptraceCodeDir, 0755); err != nil {
		return err
	}
	_ = os.Chmod(filepath.Dir(phptraceCodeDir), 0755)
	_ = os.Chmod(phptraceCodeDir, 0755)
	_, err := writeFileIfChanged(phptracePrepend, []byte(phptracePrependPHP), 0644)
	return err
}

// phptraceInstall is "phptrace.install": {version, handler}. Remi's PHP versions get Remi's
// Excimer package; the OS PHP and lsphp, which have none, get it built from source
// (phptrace_build.go). Then the version's PHP processes restart (a reload does not load a
// new extension): the account masters for PHP-FPM, LiteSpeed's lsphp through a graceful
// restart of the web server when the stack runs LiteSpeed.
func phptraceInstall(payload map[string]any) (map[string]any, error) {
	handler := str(payload, "handler")
	if handler != phprt.LSPHP {
		handler = phprt.FPM
	}
	rt, err := phprt.Get(str(payload, "version"), handler)
	if err != nil {
		return nil, err
	}
	if !fileExists(rt.CLI) {
		return nil, fmt.Errorf("PHP %s (%s) is not installed", rt.Version, handler)
	}
	installed := ""
	if excimerFromSource(rt) {
		if err := excimerBuild(rt); err != nil {
			return nil, err
		}
		installed = "excimer " + excimerVersion + " (built from source)"
	} else {
		installed = rt.PkgPrefix + "pecl-excimer"
		if out, err := runFor(10*time.Minute, "dnf", "-y", "-q", "install", installed); err != nil {
			return nil, fmt.Errorf("dnf install %s: %s", installed, lastLines(out, 3))
		}
	}
	if err := phptraceInstallCode(); err != nil {
		return nil, err
	}
	if handler == phprt.LSPHP {
		// shortcut: lsphp processes started before the restart keep running without Excimer
		// until LiteSpeed recycles them (idle timeout); a deep trace says so if it finds none.
		if s := currentStack(); s == "lsws" || s == "openlitespeed" {
			if out, err := olsReload(); err != nil {
				return nil, fmt.Errorf("restart LiteSpeed: %s", lastLines(out, 2))
			}
		}
	} else if err := restartAccountFPMs(rt); err != nil {
		return nil, err
	}
	return map[string]any{"installed": installed}, nil
}

// phptraceStatus is "phptrace.status": per installed PHP build whether Excimer is loaded.
func phptraceStatus(map[string]any) (map[string]any, error) {
	out := []map[string]any{}
	for _, handler := range []string{phprt.FPM, phprt.LSPHP} {
		for _, v := range fpmVersions {
			rt, err := phprt.Get(v, handler)
			if err != nil || !fileExists(rt.Binary) || !fileExists(rt.CLI) {
				continue
			}
			res, _ := runFor(20*time.Second, rt.CLI, "-r", `echo extension_loaded("excimer") ? "yes" : "no";`)
			how := "package"
			if excimerFromSource(rt) {
				how = "source"
			}
			out = append(out, map[string]any{"version": v, "handler": handler, "excimer": strings.TrimSpace(res) == "yes", "installable": true, "install": how})
		}
	}
	return map[string]any{"versions": out}, nil
}

// phptraceLine is one request from the access log.
type phptraceLine struct {
	at     int64
	ms, kb int
	cpuPct float64
	status int
	method string
	script string
	uri    string
}

// parsePhptraceLine reads one access log line. Lines that do not match exactly are
// skipped: the script path and the URI come from the request.
func parsePhptraceLine(line string) (phptraceLine, bool) {
	f := strings.SplitN(line, "\t", 8)
	if len(f) != 8 {
		return phptraceLine{}, false
	}
	var l phptraceLine
	var err error
	now := time.Now().Unix()
	// A time far from now is not from this log: it would make an hour row never purged.
	if l.at, err = strconv.ParseInt(f[0], 10, 64); err != nil || l.at < now-8*86400 || l.at > now+86400 {
		return l, false
	}
	ms, err := strconv.ParseFloat(f[1], 64)
	if err != nil || ms < 0 || ms > 86400000 {
		return l, false
	}
	l.ms = int(ms)
	if l.cpuPct, err = strconv.ParseFloat(f[2], 64); err != nil || l.cpuPct < 0 || l.cpuPct > 10000 {
		return l, false
	}
	if l.kb, err = strconv.Atoi(f[3]); err != nil || l.kb < 0 || l.kb > 64<<20 {
		return l, false
	}
	if l.status, err = strconv.Atoi(f[4]); err != nil || l.status < 0 || l.status > 999 {
		return l, false
	}
	l.method = cutRunes(f[5], 8)
	l.script, l.uri = cutRunes(f[6], 255), f[7]
	if q := strings.IndexByte(l.uri, '?'); q >= 0 {
		l.uri = l.uri[:q] // no query strings: they can carry tokens
	}
	l.uri = cutRunes(l.uri, 255)
	return l, true
}

func cutRunes(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// phptraceCollect is "phptrace.collect": {poolKey}. It reads the new access log lines
// (at most 32 MB a call) and sums them per hour and script, then reads the deep-mode
// samples from the account's spool as the account user and removes them. An expired
// trace is taken out of the pool here too.
func phptraceCollect(payload map[string]any) (map[string]any, error) {
	poolKey := str(payload, "poolKey")
	if !poolKeyRE.MatchString(poolKey) {
		return nil, errors.New("invalid pool")
	}
	account, _, err := panelUser(poolUser(poolKey))
	if err != nil {
		return nil, err
	}
	home := filepath.Clean(account.HomeDir)
	// One lock from reading the state to saving it: a phptrace.set in between would get
	// its state overwritten, and two collects would count the same lines twice.
	unlock := fpmUserLock(account.Username)
	defer unlock()
	st, ok := phptraceLoad(poolKey)
	if !ok {
		return map[string]any{"active": false, "stats": []any{}, "samples": []any{}}, nil
	}
	expired := st.Until <= time.Now().Unix()
	samples := []map[string]any{}
	var stats []*phptraceAgg
	rerender := false
	if phptraceLSEngine(st.Engine) {
		// LiteSpeed: requests and profiles both come from the spool.
		var lines []phptraceLine
		samples, lines = phptraceReadSpool(account.Username, home, poolKey)
		byKey := map[string]*phptraceAgg{}
		for _, l := range lines {
			phptraceAggAdd(byKey, l, st.ThresholdMs)
		}
		stats = phptraceAggList(byKey)
		if expired {
			// The stub already does nothing past the end; the stop makes it inert and the
			// control plane re-renders the vhost without it.
			_, _ = phptraceSetLS(account.Username, home, poolKey, "off", 0, 1000, "", "")
			rerender = true
		}
	} else {
		var err error
		if stats, err = phptraceReadLog(poolKey, &st); err != nil {
			return nil, err
		}
		if !expired {
			_ = phptraceSave(poolKey, st)
		}
		if st.Mode == "deep" {
			samples, _ = phptraceReadSpool(account.Username, home, poolKey)
		}
		samples = append(samples, phptraceReadSlow(poolKey, home, st.ThresholdMs)...)
		if expired {
			// The samples are already read: a failed stop is retried by the sweep.
			_, _ = phptraceSetLocked(account.Username, home, poolKey, "off", 0, 1000)
		}
	}
	agg := make([]map[string]any, 0, len(stats))
	for _, s := range stats {
		agg = append(agg, map[string]any{
			"hour": s.hour, "script": s.script, "requests": s.requests, "errors": s.errors,
			"slow": s.slow, "totalMs": s.totalMs, "maxMs": s.maxMs, "cpuMs": s.cpuMs,
			"maxMemKb": s.maxKb, "sampleUri": s.uri,
		})
	}
	return map[string]any{"active": !expired, "stats": agg, "samples": samples, "rerender": rerender}, nil
}

type phptraceAgg struct {
	hour, script, uri      string
	requests, errors, slow int
	maxMs, maxKb           int
	totalMs, cpuMs         int64
}

// phptraceReadLog reads the pool's access log from the saved offset. The file is
// root's (the master writes it), so it is opened directly, without following a link.
func phptraceReadLog(poolKey string, st *phptraceState) ([]*phptraceAgg, error) {
	path := filepath.Join(phptraceLogDir, poolKey+".log")
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil // nothing logged yet
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, nil
	}
	if sys, ok := info.Sys().(*syscall.Stat_t); ok && (uint64(sys.Ino) != st.Inode || info.Size() < st.Offset) {
		st.Inode, st.Offset = uint64(sys.Ino), 0 // a new or truncated file
	}
	if _, err := f.Seek(st.Offset, io.SeekStart); err != nil {
		return nil, err
	}
	const maxRead = 32 << 20
	reader := bufio.NewReaderSize(io.LimitReader(f, maxRead), 64<<10)
	byKey := map[string]*phptraceAgg{}
	read := int64(0)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			break // a partial last line is read again next time
		}
		read += int64(len(line))
		l, ok := parsePhptraceLine(strings.TrimSuffix(line, "\n"))
		if !ok {
			continue
		}
		phptraceAggAdd(byKey, l, st.ThresholdMs)
	}
	st.Offset += read
	// The master keeps appending (O_APPEND): truncating it to zero after a full read is
	// how the file stays small. Lines written between the read and the truncate are lost.
	if st.Offset >= 64<<20 && st.Offset >= info.Size() {
		if f2, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NOFOLLOW, 0); err == nil {
			_ = f2.Truncate(0)
			f2.Close()
			st.Offset = 0
		}
	}
	return phptraceAggList(byKey), nil
}

// phptraceAggAdd sums one request into its hour and script.
func phptraceAggAdd(byKey map[string]*phptraceAgg, l phptraceLine, thresholdMs int) {
	hour := time.Unix(l.at, 0).UTC().Truncate(time.Hour).Format("2006-01-02 15:04:05")
	key := hour + "\x00" + l.script
	a := byKey[key]
	if a == nil {
		if len(byKey) >= 5000 {
			return // shortcut: at most 5000 scripts per call; more are dropped, raise if sites need it
		}
		a = &phptraceAgg{hour: hour, script: l.script}
		byKey[key] = a
	}
	a.requests++
	if l.status >= 500 || l.status == 0 {
		a.errors++
	}
	if l.ms >= thresholdMs {
		a.slow++
	}
	a.totalMs += int64(l.ms)
	a.cpuMs += int64(float64(l.ms) * l.cpuPct / 100)
	if l.ms >= a.maxMs {
		a.maxMs, a.uri = l.ms, l.uri
	}
	if l.kb > a.maxKb {
		a.maxKb = l.kb
	}
}

func phptraceAggList(byKey map[string]*phptraceAgg) []*phptraceAgg {
	out := make([]*phptraceAgg, 0, len(byKey))
	for _, a := range byKey {
		out = append(out, a)
	}
	return out
}

// phptraceSample is one profiled request as prepend.php writes it. The account can
// write anything into its spool, so every field is typed and capped here.
type phptraceSample struct {
	At     int64          `json:"t"`
	URI    string         `json:"u"`
	Method string         `json:"m"`
	Status int            `json:"s"`
	Ms     int            `json:"d"`
	CPUMs  int            `json:"c"`
	MemKb  int            `json:"k"`
	Stacks map[string]int `json:"x"`
	CPU    map[string]int `json:"y"` // CPU-time samples of the same stacks
	Light  int            `json:"l"` // 1: a request line (LiteSpeed), not a profile
	Script string         `json:"f"` // the script of a request line
	slow   bool           // from the PHP-FPM slow log: one stack seen once (phptrace_slow.go)
}

// lightLine turns a request line from the spool into an access log line. The account
// wrote it, so it gets the checks parsePhptraceLine gives the log, and the script must lie
// in the account's home: made-up names would only fill php_script_stats.
func (s phptraceSample) lightLine(home string) (phptraceLine, bool) {
	now := time.Now().Unix()
	if s.At < now-8*86400 || s.At > now+86400 || s.Ms < 0 || s.Ms > 86400000 || s.CPUMs < 0 || s.CPUMs > 86400000 ||
		s.MemKb < 0 || s.MemKb > 64<<20 || s.Status < 0 || s.Status > 999 || !strings.HasPrefix(s.Script, strings.TrimSuffix(home, "/")+"/") {
		return phptraceLine{}, false
	}
	l := phptraceLine{at: s.At, ms: s.Ms, kb: s.MemKb, status: s.Status, method: cutRunes(s.Method, 8), script: cutRunes(s.Script, 255), uri: s.URI}
	if s.Ms > 0 {
		l.cpuPct = min(10000, float64(s.CPUMs)*100/float64(s.Ms))
	}
	if q := strings.IndexByte(l.uri, '?'); q >= 0 {
		l.uri = l.uri[:q]
	}
	l.uri = cutRunes(l.uri, 255)
	return l, true
}

// phptraceSpoolTake moves the spool's files into .read (as the account user) and lists
// what is there: a file prepend.php appends to after the move is a new file, so no line
// is lost between reading and removing.
const phptraceSpoolTake = `cd -- "$1" || exit 1
mkdir -p .read || exit 1
find . -maxdepth 1 -type f -name '*.jsonl' -exec mv -f -t .read -- {} +
find .read -maxdepth 1 -type f -name '*.jsonl' -printf '%f\n'`

// phptraceReadSpool reads the pool's spool files (1 MiB each, at most 100 and 40 s a call)
// as the account user and removes them. Only names prepend.php makes are read. Profiles
// come back as samples; request lines (LiteSpeed) as access log lines.
// shortcut: a file left unread past the limits is overwritten by a newer one of the same
// process and day; raise the limits if busy LiteSpeed sites lose lines.
func phptraceReadSpool(username, home, poolKey string) ([]map[string]any, []phptraceLine) {
	spool := phptraceSpool(home, poolKey)
	list, err := userRun(username, home, 20*time.Second, "", nil, "/bin/sh", "-c", phptraceSpoolTake, "sh", spool)
	if err != nil {
		return []map[string]any{}, nil
	}
	out := []map[string]any{}
	lines := []phptraceLine{}
	done := []string{"/usr/bin/rm", "-f", "--"}
	deadline := time.Now().Add(40 * time.Second)
	for _, name := range strings.Split(list, "\n") {
		if !phptraceSpoolN.MatchString(name) || len(done) >= 103 || time.Now().After(deadline) {
			continue
		}
		path := filepath.Join(spool, ".read", name)
		raw, _ := userRead(username, path) // 1 MiB cap; a larger file is dropped
		done = append(done, path)
		for _, line := range strings.Split(string(raw), "\n") {
			var s phptraceSample
			if line == "" || len(line) > 256<<10 || json.Unmarshal([]byte(line), &s) != nil {
				continue
			}
			if s.Light == 1 {
				if l, ok := s.lightLine(home); ok && len(lines) < 200000 {
					lines = append(lines, l)
				}
				continue
			}
			if len(out) >= 200 {
				continue
			}
			if m, ok := phptraceAnalyse(s); ok {
				out = append(out, m)
			}
		}
	}
	if len(done) > 3 {
		_, _ = userRun(username, home, 20*time.Second, "", nil, done...)
	}
	return out, lines
}

// Function names that tell what a sample was waiting on (the innermost match wins).
// What a stack waits on, from the names of its PHP functions (innermost first, lower
// case, substring): Excimer records only PHP frames, so a query shows as the PHP
// function that called mysqli or PDO (wpdb::query), a request as the HTTP client.
var phptraceWaits = []struct{ kind, part string }{
	{"database", "mysqli"}, {"database", "pdo"}, {"database", "wpdb::"}, {"database", "::query"}, {"database", "db::"}, {"database", "database"},
	{"external", "curl"}, {"external", "wp_http"}, {"external", "guzzlehttp"}, {"external", "requests"}, {"external", "http"}, {"external", "soap"}, {"external", "socket"},
	{"session", "session"}, {"sleep", "sleep"},
	{"files", "file"}, {"files", "flock"},
}

var phptraceComponentRE = []struct {
	re   *regexp.Regexp
	kind string
}{
	{regexp.MustCompile(`(?:^|/)wp-content/plugins/([^/]+)/`), "plugin"},
	{regexp.MustCompile(`(?:^|/)wp-content/mu-plugins/([^/]+)`), "mu-plugin"},
	{regexp.MustCompile(`(?:^|/)wp-content/themes/([^/]+)/`), "theme"},
	{regexp.MustCompile(`(?:^|/)(wp-includes|wp-admin)/`), "wordpress"},
	{regexp.MustCompile(`(?:^|/)vendor/([^/]+/[^/]+)/`), "package"},
	{regexp.MustCompile(`(?:^|/)(?:catalog|admin)/controller/extension/([^/]+)/`), "extension"},
	{regexp.MustCompile(`(?:^|/)modules/([^/]+)/`), "module"},
	{regexp.MustCompile(`(?:^|/)(system|catalog|admin|app|src|includes|core)/`), "code"},
}

// phptraceAnalyse turns a sample's stacks ("fn@file;fn@file" -> samples, outermost
// first) into time per wait kind, per component and per function.
func phptraceAnalyse(s phptraceSample) (map[string]any, bool) {
	if s.Ms < 0 || s.Ms > 86400000 || s.CPUMs < 0 || s.CPUMs > 86400000 || s.MemKb < 0 || s.MemKb > 64<<20 || s.Status < 0 || s.Status > 999 || len(s.Stacks) > 2000 || len(s.CPU) > 2000 {
		return nil, false
	}
	uri := s.URI
	if q := strings.IndexByte(uri, '?'); q >= 0 {
		uri = uri[:q]
	}
	waits := map[string]int{}
	comps := map[string]int{}
	self := map[string]int{}
	type stack struct {
		key string
		n   int
	}
	stacks := []stack{}
	total := 0
	for key, n := range s.Stacks {
		if n <= 0 || n > 1000000 || len(key) > 8000 {
			continue
		}
		total += n
		frames := strings.Split(key, ";")
		kind, comp := "", ""
		for i := len(frames) - 1; i >= 0; i-- {
			fn, file, _ := strings.Cut(frames[i], "@")
			if kind == "" {
				low := strings.ToLower(fn)
				for _, w := range phptraceWaits {
					if strings.Contains(low, w.part) {
						kind = w.kind
						break
					}
				}
			}
			if comp == "" {
				for _, c := range phptraceComponentRE {
					if m := c.re.FindStringSubmatch(file); m != nil {
						comp = c.kind + ": " + m[1]
						break
					}
				}
			}
		}
		if comp == "" {
			comp = "other"
		}
		// Wall samples minus CPU samples: the part of this stack spent waiting.
		cpu := s.CPU[key]
		if cpu < 0 {
			cpu = 0
		} else if cpu > n {
			cpu = n
		}
		switch {
		case s.slow:
			// One moment of a stuck request: the innermost function says what it was doing.
			if kind == "" {
				kind = "PHP working"
			}
			waits[kind] += n
		default:
			if kind == "" {
				kind = "other waiting"
			}
			waits["PHP working (CPU)"] += cpu
			if n > cpu {
				waits[kind] += n - cpu
			}
		}
		comps[cutRunes(comp, 120)] += n
		self[cutRunes(frames[len(frames)-1], 200)] += n
		stacks = append(stacks, stack{cutRunes(key, 1000), n})
	}
	sort.Slice(stacks, func(i, j int) bool { return stacks[i].n > stacks[j].n })
	if len(stacks) > 50 {
		stacks = stacks[:50]
	}
	stackOut := make([]map[string]any, 0, len(stacks))
	for _, st := range stacks {
		stackOut = append(stackOut, map[string]any{"stack": st.key, "samples": st.n})
	}
	return map[string]any{
		"at": s.At, "uri": cutRunes(uri, 255), "method": cutRunes(s.Method, 8), "status": s.Status, "ms": s.Ms,
		"cpuMs": s.CPUMs, "memKb": s.MemKb, "samples": total,
		"waits": traceTop(waits, 10), "components": traceTop(comps, 15), "functions": traceTop(self, 25), "stacks": stackOut,
	}, true
}

// traceTop: the n largest entries of a count map, largest first.
func traceTop(m map[string]int, n int) []map[string]any {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return m[keys[i]] > m[keys[j]] || (m[keys[i]] == m[keys[j]] && keys[i] < keys[j]) })
	if len(keys) > n {
		keys = keys[:n]
	}
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, map[string]any{"name": k, "samples": m[k]})
	}
	return out
}

// phptraceLogPool is the pool a file in the log folder belongs to (.log, .slow, .slow.read).
func phptraceLogPool(name string) (string, bool) {
	for _, suffix := range []string{".log", ".slow", ".slow.read"} {
		if poolKey, ok := strings.CutSuffix(name, suffix); ok {
			return poolKey, true
		}
	}
	return "", false
}
