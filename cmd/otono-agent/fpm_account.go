package main

// Per-account PHP-FPM masters. Every account gets one PHP-FPM master per PHP version it
// uses, as its own systemd unit in the account's user-<uid>.slice: the workers are the
// master's children, so the slice's CPU, memory, task and I/O limits (security_center.go)
// cover the account's PHP. A shared master (php-fpm, phpXY-php-fpm) would keep every
// site's workers in its own cgroup, out of reach of those limits.
//
// Layout: /etc/otono/php-fpm/<user>/<XY>/php-fpm.conf and otono-<pool>.conf, unit
// otono-php<XY>-<user>.service. The master runs as root like the stock one (pools switch
// to the account user) and is started by systemd from the same php-fpm binary
// (httpd_exec_t), so SELinux runs it as httpd_t exactly as before. Sockets keep their
// /run/php-fpm paths: web server configs need no change.

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"otonopanel/v3/internal/phprt"
)

const accountFPMRoot = "/etc/otono/php-fpm"

// fpmVersions lists every PHP-FPM runtime the panel manages (phprt.PoolDirs' versions).
var fpmVersions = []string{"7.4", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5", "8.6"}

// fpmLocks: one lock per account, so a slow start of one account's master (up to the
// unit's 30 s start timeout) does not hold up every other account's site.apply.
var fpmLocks struct {
	sync.Mutex
	m map[string]*sync.Mutex
}

// fpmUserLock locks the account's masters and returns the unlock.
func fpmUserLock(username string) func() {
	fpmLocks.Lock()
	if fpmLocks.m == nil {
		fpmLocks.m = map[string]*sync.Mutex{}
	}
	mu := fpmLocks.m[username]
	if mu == nil {
		mu = &sync.Mutex{}
		fpmLocks.m[username] = mu
	}
	fpmLocks.Unlock()
	mu.Lock()
	return mu.Unlock
}

// accountFPM is one master: the account's own for a PHP version (site ""), or a site's
// own (site = its pool key) when the site chose extensions that differ from the server's.
// PHP-FPM loads extensions once, in the master: a pool can add one (php_admin_value) but
// never unload one, so a site that turns an extension off needs a master of its own,
// started with its own php.d (PHP_INI_SCAN_DIR, php_site.go). A site master has one pool.
type accountFPM struct {
	user string
	rt   phprt.Runtime
	site string
}

// siteFPM is the site master of a pool key ("<user>-<safe>").
func siteFPM(poolKey string, rt phprt.Runtime) accountFPM {
	return accountFPM{user: poolUser(poolKey), rt: rt, site: poolKey}
}

// suffix is "" for the account master, "-<safe>" for a site master.
func (m accountFPM) suffix() string {
	if m.site == "" {
		return ""
	}
	return "-" + strings.TrimPrefix(m.site, m.user+"-")
}

func (m accountFPM) dir() string {
	return filepath.Join(accountFPMRoot, m.user, phprt.Digits(m.rt.Version)+m.suffix())
}

func (m accountFPM) unit() string {
	return "otono-php" + phprt.Digits(m.rt.Version) + "-" + m.user + m.suffix() + ".service"
}

// scanDir is a site master's php.d: links to the runtime's ini files, with the site's choices.
func (m accountFPM) scanDir() string { return filepath.Join(m.dir(), "php.d") }

func (m accountFPM) choicesPath() string { return filepath.Join(m.dir(), "extensions.json") }

func (m accountFPM) poolPath(poolKey string) string {
	return filepath.Join(m.dir(), "otono-"+poolKey+".conf")
}

func accountFPMDir(username string, rt phprt.Runtime) string {
	return accountFPM{user: username, rt: rt}.dir()
}

func accountFPMUnit(username string, rt phprt.Runtime) string {
	return accountFPM{user: username, rt: rt}.unit()
}

func accountPoolPath(username, poolKey string, rt phprt.Runtime) string {
	return accountFPM{user: username, rt: rt}.poolPath(poolKey)
}

// poolUser is the account a pool key belongs to: user names have no "-" (usernameRE).
func poolUser(poolKey string) string {
	user, _, _ := strings.Cut(poolKey, "-")
	return user
}

// config is the master's php-fpm.conf. Its log goes to syslog (the journal, tagged with
// the unit's name): a file in the version's log folder would be rotated by the stock
// logrotate rule, which signals only the shared master to reopen it. The admin's global
// settings (00-otono-global.conf, fpmGlobal) are included when present; a glob without a
// match is not an error for PHP-FPM.
//
// process_control_timeout: without it a reload kills running requests (a 503 for the
// visitor). New requests wait meanwhile, so it stays short. It comes before the admin's
// include, which can override it.
func (m accountFPM) config() string {
	who := "account " + m.user
	if m.site != "" {
		who = "site " + m.site
	}
	return "; Otono Panel: PHP-FPM " + m.rt.Version + " master of " + who + " (generated; edits are overwritten)\n" +
		"[global]\n" +
		"error_log = syslog\n" +
		"syslog.ident = " + strings.TrimSuffix(m.unit(), ".service") + "\n" +
		"daemonize = no\n" +
		"process_control_timeout = 10s\n" +
		"include = " + filepath.Join(m.rt.PoolDir, "00-otono-global*.conf") + "\n" +
		"include = " + filepath.Join(m.dir(), "otono-*.conf") + "\n"
}

// unitFile: RuntimeDirectory makes /run/php-fpm when the stock php-fpm.service (which
// also owns it) is not running; Preserve keeps it, and the other masters' sockets in it,
// when this unit stops. A start that does not report ready in 30 s fails (the default
// 90 s would keep the account's sites and its lock waiting); a master that keeps failing
// stops being restarted after 5 tries in 5 minutes. A site master runs in the account's
// slice too, so the account's limits cover it.
func (m accountFPM) unitFile(uid int) string {
	env := ""
	if m.site != "" {
		env = "Environment=PHP_INI_SCAN_DIR=" + m.scanDir() + "\n"
	}
	who := "account " + m.user
	if m.site != "" {
		who = "site " + m.site
	}
	return fmt.Sprintf(`# Otono Panel: PHP-FPM %s for %s (generated; edits are overwritten)
[Unit]
Description=PHP-FPM %s for %s
After=network.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=notify
%sExecStart=%s --nodaemonize --fpm-config %s
ExecReload=/bin/kill -USR2 $MAINPID
PrivateTmp=true
Restart=on-failure
RestartSec=5
TimeoutStartSec=30
RuntimeDirectory=php-fpm
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
Slice=user-%d.slice

[Install]
WantedBy=multi-user.target
`, m.rt.Version, who, m.rt.Version, who, env, m.rt.Binary, filepath.Join(m.dir(), "php-fpm.conf"), uid)
}

// accountFPMSetup writes the account master's config and unit.
func accountFPMSetup(username string, rt phprt.Runtime) error {
	_, err := accountFPM{user: username, rt: rt}.setup()
	return err
}

// setup writes the master's config and unit (systemd reloads its units when the unit file
// changed) and a site master's php.d from its extensions.json. scanChanged reports a new
// php.d: the master must restart to load it (a reload keeps the loaded extensions).
func (m accountFPM) setup() (scanChanged bool, err error) {
	if m.rt.Handler != phprt.FPM {
		return false, errors.New("not a PHP-FPM runtime")
	}
	if !fileExists(m.rt.Binary) {
		return false, fmt.Errorf("PHP-FPM %s is not installed", m.rt.Version)
	}
	_, uid, err := panelUser(m.user)
	if err != nil {
		return false, fmt.Errorf("php-fpm master for %s: %w", m.user, err)
	}
	dir := m.dir()
	for _, d := range []string{accountFPMRoot, filepath.Dir(dir), dir} {
		if err := os.MkdirAll(d, 0750); err != nil {
			return false, err
		}
		_ = os.Chmod(d, 0750) // root only: the master reads it as root
	}
	if m.site != "" {
		on, off := readExtChoices(m.choicesPath())
		if scanChanged, err = writeScanDir(m.scanDir(), m.rt, on, off, 0750); err != nil {
			return false, err
		}
	}
	if _, err := writeFileIfChanged(filepath.Join(dir, "php-fpm.conf"), []byte(m.config()), 0640); err != nil {
		return false, err
	}
	unitPath := filepath.Join("/etc/systemd/system", m.unit())
	changed, err := writeFileIfChanged(unitPath, []byte(m.unitFile(uid)), 0644)
	if err != nil {
		return false, err
	}
	if changed {
		if out, err := runFor(60*time.Second, "systemctl", "daemon-reload"); err != nil {
			return false, fmt.Errorf("daemon-reload: %s", lastLines(out, 2))
		}
	}
	return scanChanged, nil
}

// writeFileIfChanged writes a file atomically unless it already holds data; it reports
// whether it wrote.
func writeFileIfChanged(path string, data []byte, mode os.FileMode) (bool, error) {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return false, nil
	}
	if err := writeFileAtomic(path, data, mode); err != nil {
		return false, err
	}
	return true, os.Chmod(path, mode) // the agent's umask is 0077
}

// accountFPMTest is php-fpm -t on the account master's config.
func accountFPMTest(username string, rt phprt.Runtime) error {
	return accountFPM{user: username, rt: rt}.test()
}

func (m accountFPM) test() error {
	conf := filepath.Join(m.dir(), "php-fpm.conf")
	cmd := exec.Command(m.rt.Binary, "-t", "--fpm-config", conf)
	if m.site != "" {
		cmd.Env = append(os.Environ(), "PHP_INI_SCAN_DIR="+m.scanDir())
	}
	if out, err := runCmdFor(cmd, 30*time.Second); err != nil {
		return fmt.Errorf("php-fpm %s config test (%s): %s", m.rt.Version, strings.TrimSuffix(m.unit(), ".service"), lastLines(out, 3))
	}
	return nil
}

func accountFPMPools(username string, rt phprt.Runtime) []string {
	return accountFPM{user: username, rt: rt}.pools()
}

func (m accountFPM) pools() []string {
	pools, _ := filepath.Glob(filepath.Join(m.dir(), "otono-*.conf"))
	return pools
}

// accountFPMApply starts the account master or makes it read its pools again.
func accountFPMApply(username string, rt phprt.Runtime) error {
	return accountFPM{user: username, rt: rt}.apply(false)
}

// apply starts the master or makes it read its pools again (restart: also its php.d); a
// master without pools is stopped and removed (PHP-FPM refuses to run without one). The
// caller holds fpmUserLock.
func (m accountFPM) apply(restart bool) error {
	if len(m.pools()) == 0 {
		m.drop()
		return nil
	}
	unit := m.unit()
	if serviceActive(unit) {
		action := "reload"
		if restart {
			action = "restart"
		}
		if out, err := runFor(60*time.Second, "systemctl", action, unit); err != nil {
			return fmt.Errorf("%s %s: %s", unit, action, lastLines(out, 3))
		}
		return nil
	}
	_, _ = runFor(30*time.Second, "systemctl", "reset-failed", unit) // after a start limit
	if out, err := runFor(60*time.Second, "systemctl", "enable", "--now", unit); err != nil {
		return fmt.Errorf("%s start: %s", unit, lastLines(out, 3))
	}
	return nil
}

// accountFPMDrop stops the account master and removes it.
func accountFPMDrop(username string, rt phprt.Runtime) {
	accountFPM{user: username, rt: rt}.drop()
}

// drop stops a master and removes its unit and folder. A master that does not stop keeps
// its unit file, so systemd can still stop it later.
func (m accountFPM) drop() {
	unit := m.unit()
	unitPath := filepath.Join("/etc/systemd/system", unit)
	if fileExists(unitPath) {
		_, _ = runFor(60*time.Second, "systemctl", "disable", "--now", unit)
		if serviceActive(unit) {
			log.Printf("php-fpm: %s did not stop; its unit stays", unit)
			return
		}
		_ = os.Remove(unitPath)
		_, _ = runFor(60*time.Second, "systemctl", "daemon-reload")
	}
	dir := m.dir()
	_ = os.RemoveAll(m.scanDir()) // links only
	leftovers, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, f := range leftovers { // pools, php-fpm.conf and temporary files of a crashed write
		_ = os.Remove(f)
	}
	_ = os.Remove(dir)
	_ = os.Remove(filepath.Dir(dir)) // only once empty
}

// masterDirRE: a version folder ("83") or a site master's ("83-example_com").
var masterDirRE = regexp.MustCompile(`^([0-9]{2})(-[a-z0-9_-]{1,253})?$`)

// accountFPMMasters lists the masters, account and site ones, that have a config on disk.
func accountFPMMasters() []accountFPM {
	var out []accountFPM
	users, _ := os.ReadDir(accountFPMRoot)
	for _, u := range users {
		if !u.IsDir() || !usernameRE.MatchString(u.Name()) {
			continue
		}
		dirs, _ := os.ReadDir(filepath.Join(accountFPMRoot, u.Name()))
		for _, d := range dirs {
			mm := masterDirRE.FindStringSubmatch(d.Name())
			if !d.IsDir() || mm == nil {
				continue
			}
			rt, err := phprt.Get(mm[1][:1]+"."+mm[1][1:], phprt.FPM)
			if err != nil {
				continue
			}
			m := accountFPM{user: u.Name(), rt: rt}
			if mm[2] != "" {
				m.site = u.Name() + mm[2]
			}
			if fileExists(filepath.Join(m.dir(), "php-fpm.conf")) {
				out = append(out, m)
			}
		}
	}
	return out
}

// restartAccountFPMs restarts every master of a runtime after its php.ini, extensions or
// global settings changed (a reload does not read php.d again).
func restartAccountFPMs(rt phprt.Runtime) error {
	var failed []string
	for _, m := range accountFPMMasters() {
		if m.rt.Version != rt.Version {
			continue
		}
		unlock := fpmUserLock(m.user)
		if len(m.pools()) > 0 {
			if err := m.restartTested(); err != nil {
				failed = append(failed, err.Error())
			}
		}
		unlock()
	}
	if len(failed) > 0 {
		return errors.New(strings.Join(failed, "; "))
	}
	return nil
}

// restartTested restarts a master once its config passes the test. A site master gets its
// php.d rebuilt first: an extension installed or removed server-wide changes it. The caller
// holds fpmUserLock.
func (m accountFPM) restartTested() error {
	// A site's choices are checked again first: an extension installed or removed
	// server-wide can make them fail. Such a master is not restarted (it keeps the
	// extensions it loaded) and is reported, so the admin sees it.
	if m.site != "" {
		on, off := readExtChoices(m.choicesPath())
		if err := phpCheckChoices(m.rt, on, off); err != nil && !errors.Is(err, errPHPUnavailable) {
			return errors.New(m.site + ": its extension choices no longer load (" + err.Error() + "); the site keeps running, change its choices")
		}
	}
	if _, err := m.setup(); err != nil {
		return err
	}
	if err := m.test(); err != nil {
		return err
	}
	if out, err := runFor(60*time.Second, "systemctl", "restart", m.unit()); err != nil {
		return fmt.Errorf("%s: %s", m.unit(), lastLines(out, 2))
	}
	return nil
}

// startAccountFPMs (re)starts every master that has pools: after a web stack rollback
// put their files back.
func startAccountFPMs() {
	_, _ = runFor(60*time.Second, "systemctl", "daemon-reload")
	for _, m := range accountFPMMasters() {
		unlock := fpmUserLock(m.user)
		if err := m.apply(false); err != nil {
			log.Printf("php-fpm: %v", err)
		}
		unlock()
	}
}

// ---- moving pools out of the shared masters ----------------------------------------

var (
	poolUserLineRE   = regexp.MustCompile(`(?m)^user = ([a-z][a-z0-9_]{2,31})$`)
	poolListenLineRE = regexp.MustCompile(`(?m)^listen = (/run/php-fpm/[A-Za-z0-9_.-]+\.sock)$`)
)

// dropSharedPools takes site pools out of one runtime's shared master, reloads it once and
// waits until their sockets are gone: the shared master unlinks the socket of a pool it
// no longer serves when it reloads (tested), which would remove the account master's
// socket of the same name if that one were already there. Only this runtime's shared
// pools go: a site moving to another version keeps its old pool until its vhost points at
// the new socket (removeSitePools). handed reports whether anything was taken; undo puts
// it back.
func dropSharedPools(poolKeys []string, rt phprt.Runtime) (undo func(), handed bool, err error) {
	type removed struct {
		path string
		data []byte
	}
	var gone []removed
	var sockets []string
	undo = func() {
		for _, r := range gone {
			_ = os.WriteFile(r.path, r.data, 0644)
		}
		if len(gone) > 0 {
			_ = fpmReload(rt.Service)
		}
	}
	for _, key := range poolKeys {
		path := filepath.Join(rt.PoolDir, "otono-"+key+".conf")
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if m := poolListenLineRE.FindStringSubmatch(string(data)); m != nil {
			sockets = append(sockets, m[1])
		}
		if err := os.Remove(path); err != nil {
			undo()
			return nil, false, err
		}
		gone = append(gone, removed{path: path, data: data})
	}
	if len(gone) == 0 {
		return undo, false, nil
	}
	if serviceActive(rt.Service) {
		if out, err := runFor(60*time.Second, "systemctl", "reload", rt.Service); err != nil {
			undo()
			return nil, false, fmt.Errorf("%s reload: %s", rt.Service, lastLines(out, 2))
		}
	}
	waitSocketsGone(sockets)
	return undo, true, nil
}

// waitSocketsGone waits up to 15 s per socket for it to disappear: longer than
// process_control_timeout, since a reloading master lets go only after that. A socket file still
// there with nothing listening is a leftover and is removed; one that still answers is
// left alone (the new master unlinks the name before it binds).
func waitSocketsGone(sockets []string) {
	for _, s := range sockets {
		deadline := time.Now().Add(15 * time.Second)
		for fileExists(s) && time.Now().Before(deadline) {
			time.Sleep(200 * time.Millisecond)
		}
		if fileExists(s) && !socketListening(s) {
			_ = os.Remove(s)
		}
	}
}

func socketListening(path string) bool {
	conn, err := net.DialTimeout("unix", path, 500*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// migrateSharedPools moves every site pool from the shared masters to its account's
// master: at agent start, so a server set up before this moves over once; a pool already
// moved is not in the shared folder any more. One account and version at a time: its
// pools leave the shared master in one reload and its own master starts, so its sites are
// down for about as long as that takes (a second or two; the start times out after 30 s).
// The first failure puts that account back on the shared master and stops the move: the
// next agent start tries again.
func migrateSharedPools() {
	if fileExists("/etc/otono/php-fpm.no-migrate") {
		// An administrator who wants the shared masters kept for now (a test first);
		// new and re-applied sites still get the account master.
		log.Printf("php-fpm: pools stay on the shared masters (/etc/otono/php-fpm.no-migrate)")
		return
	}
	for _, v := range fpmVersions {
		rt, err := phprt.Get(v, phprt.FPM)
		if err != nil || !fileExists(rt.Binary) {
			continue
		}
		pools, _ := filepath.Glob(filepath.Join(rt.PoolDir, "otono-*.conf"))
		byUser := map[string][]string{}
		var order []string
		for _, pool := range pools {
			raw, err := os.ReadFile(pool)
			if err != nil {
				continue
			}
			m := poolUserLineRE.FindStringSubmatch(string(raw))
			key := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(pool), "otono-"), ".conf")
			if m == nil || !strings.Contains(key, "-") || poolUser(key) != m[1] {
				continue // not a site pool of the form otono-<user>-<site>.conf
			}
			if byUser[m[1]] == nil {
				order = append(order, m[1])
			}
			byUser[m[1]] = append(byUser[m[1]], pool)
		}
		for _, user := range order {
			if err := migrateUserPools(user, rt, byUser[user]); err != nil {
				log.Printf("php-fpm: moving %s %s to its own master failed, it stays on the shared one; no further accounts moved: %v", user, rt.Version, err)
				return
			}
			log.Printf("php-fpm: %d pool(s) of %s moved to %s", len(byUser[user]), user, accountFPMUnit(user, rt))
		}
	}
}

func migrateUserPools(username string, rt phprt.Runtime, shared []string) error {
	defer fpmUserLock(username)()
	if err := accountFPMSetup(username, rt); err != nil {
		return err
	}
	var copied, keys, sockets []string
	// cleanup removes only what this move added; pools the account master already had
	// stay and are reloaded.
	cleanup := func() {
		for _, c := range copied {
			_ = os.Remove(c)
		}
		if err := accountFPMApply(username, rt); err != nil {
			log.Printf("php-fpm: %v", err)
		}
	}
	for _, pool := range shared {
		key := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(pool), "otono-"), ".conf")
		keys = append(keys, key)
		target := filepath.Join(accountFPMDir(username, rt), filepath.Base(pool))
		if fileExists(target) {
			continue // the account master has it already: only the shared copy goes
		}
		raw, err := os.ReadFile(pool)
		if err != nil {
			cleanup()
			return err
		}
		if m := poolListenLineRE.FindStringSubmatch(string(raw)); m != nil {
			sockets = append(sockets, m[1])
		}
		if err := writeFileAtomic(target, raw, 0640); err != nil {
			cleanup()
			return err
		}
		copied = append(copied, target)
	}
	if err := accountFPMTest(username, rt); err != nil {
		cleanup()
		return err
	}
	undo, _, err := dropSharedPools(keys, rt)
	if err != nil {
		cleanup()
		return err
	}
	if err := accountFPMApply(username, rt); err != nil {
		cleanup()
		waitSocketsGone(sockets) // the account master lets go before the shared one takes them again
		undo()
		return err
	}
	return nil
}

// ensureFPMRuntimeDirKept stops the stock php-fpm.service from deleting /run/php-fpm (its
// RuntimeDirectory) when it stops: the account masters' sockets live there too. Only a
// drop-in and a daemon-reload; the service itself is not restarted. (The Remi units have
// no RuntimeDirectory.)
func ensureFPMRuntimeDirKept() {
	if !fileExists("/usr/lib/systemd/system/php-fpm.service") {
		return
	}
	dir := "/etc/systemd/system/php-fpm.service.d"
	if err := os.MkdirAll(dir, 0755); err != nil {
		log.Printf("php-fpm drop-in: %v", err)
		return
	}
	_ = os.Chmod(dir, 0755)
	changed, err := writeFileIfChanged(filepath.Join(dir, "otono-keep-run.conf"),
		[]byte("# Otono Panel: the per-account PHP-FPM masters keep their sockets in /run/php-fpm too.\n[Service]\nRuntimeDirectoryPreserve=yes\n"), 0644)
	if err != nil {
		log.Printf("php-fpm drop-in: %v", err)
		return
	}
	if changed {
		_, _ = runFor(60*time.Second, "systemctl", "daemon-reload")
	}
}

// fpmFilesReplaced reports whether a master's /proc/<pid>/maps still holds a php-fpm binary
// or a PHP extension that is no longer on disk. Other deleted mappings do not count: opcache's
// shared memory always shows as "/dev/zero (deleted)".
func fpmFilesReplaced(maps string) bool {
	for _, line := range strings.Split(maps, "\n") {
		path, deleted := strings.CutSuffix(line, " (deleted)")
		if deleted && (strings.HasSuffix(path, "/php-fpm") || strings.Contains(path, "/php/modules/")) {
			return true
		}
	}
	return false
}

// rpmBusy reports whether a package transaction runs: rpm holds a write lock on this file.
func rpmBusy() bool {
	f, err := os.Open("/var/lib/rpm/.rpm.lock")
	if err != nil {
		return false
	}
	defer f.Close()
	lock := syscall.Flock_t{Type: syscall.F_RDLCK}
	return syscall.FcntlFlock(f.Fd(), syscall.F_GETLK, &lock) == nil && lock.Type == syscall.F_WRLCK
}

// refreshUpdatedFPMs restarts account masters whose php-fpm binary or extensions were
// replaced by a package update (dnf restarts only the stock units): they would keep running
// the old build, security fixes included. Checked every 5 minutes. A master whose config
// fails on the new build keeps running the old one: its sites stay up, and the log says so.
func refreshUpdatedFPMs() {
	for _, m := range accountFPMMasters() {
		// Halfway through an update the new binary would start without the extensions not
		// yet replaced, and php-fpm -t passes when one does not load. The next check does it.
		if rpmBusy() {
			return
		}
		m.refreshUpdated()
	}
}

func (m accountFPM) refreshUpdated() {
	// Read under the lock: a site change may be stopping or removing this master.
	defer fpmUserLock(m.user)()
	out, err := runFor(10*time.Second, "systemctl", "show", "-p", "MainPID", "--value", m.unit())
	pid := strings.TrimSpace(out)
	if err != nil || pid == "" || pid == "0" || len(m.pools()) == 0 {
		return
	}
	maps, err := os.ReadFile("/proc/" + pid + "/maps")
	if err != nil || !fpmFilesReplaced(string(maps)) {
		return
	}
	if err := m.restartTested(); err != nil {
		log.Printf("php-fpm: %s not restarted on the updated PHP build: %v", m.unit(), err)
		return
	}
	log.Printf("php-fpm: %s restarted on the updated PHP build", m.unit())
}
