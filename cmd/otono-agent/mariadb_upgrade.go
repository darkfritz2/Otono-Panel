package main

// Upgrade of the local MariaDB to a newer version (docs/DATABASES.md, docs/RECOVERY.md). The panel
// keeps its own data there, so the order is: check everything that can be checked beforehand, fetch
// the packages of both versions, then leave the agent for a unit of its own (mariadb_upgrade_run.go)
// that stops the panel, dumps, copies the data folder, changes the packages and opens the server to
// the sites only after the new version passed its checks.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"otonopanel/v3/internal/selfupdate"
)

const (
	mariadbUpgradeUnit = "otono-mariadb-upgrade"
	mariadbUpgradeLog  = "/var/log/otono-mariadb-upgrade.log"
	mariadbUpgradeFile = "/var/lib/otono-agent/mariadb-upgrade.json"
)

// mariadbSupport is the end of the community support of each long-term version (mariadb.org/about).
// A version that is not here is shown without a date.
var mariadbSupport = map[string]string{
	"10.5": "2025-06-24", "10.6": "2026-07-06", "10.11": "2028-02-16", "11.4": "2029-05-29", "11.8": "2028-06-04", "12.3": "2029-06-12",
}

// mariadbUpgradeStatus is the state of the last upgrade; the unit writes it, the panel reads it.
type mariadbUpgradeStatus struct {
	State    string   `json:"state"` // running, ok, not_applied, rolled_back, failed, interrupted
	Step     string   `json:"step"`
	From     string   `json:"from"`
	To       string   `json:"to"`
	Message  string   `json:"message"`
	Manual   []string `json:"manual,omitempty"` // what to do by hand, one command or sentence each
	Opened   string   `json:"opened,omitempty"` // since when the sites may write to the new version
	Folder   string   `json:"folder"`           // the dump, the data copy and the packages
	Kept     bool     `json:"kept"`             // the folder is there
	Started  string   `json:"started"`
	Finished string   `json:"finished,omitempty"`
}

// mariadbUpgrade holds the paths and the side effects, so that a test replaces them.
type mariadbUpgrade struct {
	data, conf, confDir, work, status string // work: the folder that holds one folder per upgrade
	panelDB                           string
	panel                             bool // the panel runs here: it is stopped meanwhile, and its data must be there
	run                               func(timeout time.Duration, name string, args ...string) (string, error)
	dump                              func(file string) error // every database, compressed
	healthy                           func() bool             // the panel answers
	panelLogin                        func(socket string) error
	free                              func(dir string) uint64
	sleep                             func(time.Duration)
}

var mariadbUpgradeMu sync.Mutex

func localMariadbUpgrade() *mariadbUpgrade {
	db, _ := panelDBName()
	return &mariadbUpgrade{
		data: "/var/lib/mysql", conf: "/etc/my.cnf", confDir: "/etc/my.cnf.d", work: "/var/lib/otono-mariadb-upgrade", status: mariadbUpgradeFile,
		panelDB: db, panel: !isNode(), run: runFor, dump: dumpAllDatabases, panelLogin: panelDBLogin, sleep: time.Sleep,
		healthy: func() bool { return panelHealthy(selfupdate.Version, 3*time.Minute) },
		free: func(dir string) uint64 {
			var st syscall.Statfs_t
			if syscall.Statfs(dir, &st) != nil {
				return 0
			}
			return st.Bavail * uint64(st.Bsize)
		},
	}
}

// mariadbUpgrading: the unit runs. An upgrade cut off by a reboot is not running: then the
// administrator must be able to start MariaDB again.
func mariadbUpgrading() bool {
	out, _ := exec.Command("systemctl", "is-active", mariadbUpgradeUnit).Output()
	state := strings.TrimSpace(string(out))
	return state == "active" || state == "activating"
}

// mariadbUpgradeBlocks are the operations that write databases, restart MariaDB, change packages or
// restart the panel: they wait until an upgrade is over.
var mariadbUpgradeBlocks = map[string]bool{
	"db.service": true, "mariadb.tuning": true, "database.remote-service": true, "monitor.action": true, "system.service": true,
	"os.update": true, "os.reboot": true, "panel.update": true, "node.update": true, "web.stack": true, "php.stack": true, "php.extension": true,
	"software.packages": true, "mail.scanners": true, "mail.mailscanner": true, "phptrace.install": true,
	"dbserver.sync": true, "database.create": true, "database.delete": true, "database.rename": true, "database.repair": true,
	"database.move": true, "database.move.clean": true,
	"database.user": true, "database.password": true, "backup.restore": true, "backup.partial": true, "backup.account.restore": true,
	"migration.restore": true, "pma.sso": true,
}

func (m *mariadbUpgrade) readStatus() (mariadbUpgradeStatus, bool) {
	var st mariadbUpgradeStatus
	raw, err := os.ReadFile(m.status)
	if err != nil || json.Unmarshal(raw, &st) != nil {
		return st, false
	}
	st.Kept = st.Folder != "" && fileExists(st.Folder)
	return st, true
}

func (m *mariadbUpgrade) writeStatus(st mariadbUpgradeStatus) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.status), 0700); err != nil {
		return err
	}
	return writeFileAtomic(m.status, raw, 0600)
}

// installed is the package of the running server and its version.
func (m *mariadbUpgrade) installed() (pkg, version string, err error) {
	out, err := m.run(time.Minute, "rpm", "-qf", "--qf", `%{NAME} %{VERSION}\n`, "/usr/libexec/mariadbd")
	f := strings.Fields(out)
	if err != nil || len(f) != 2 || !mariadbServerRE.MatchString(f[0]) {
		return "", "", errors.New("MariaDB is not installed from the packages of the operating system, so the panel cannot upgrade it")
	}
	return f[0], f[1], nil
}

var (
	mariadbServerRE = regexp.MustCompile(`^mariadb([0-9]{2}\.[0-9]{1,2})?-server$`)
	mariadbTargetRE = regexp.MustCompile(`^[0-9]{2}\.[0-9]{1,2}$`)
)

// mariadbSeries is "10.11" of "10.11.19".
func mariadbSeries(version string) string {
	p := strings.SplitN(version, ".", 3)
	if len(p) < 2 {
		return version
	}
	return p[0] + "." + p[1]
}

// mariadbCompare orders two series by their numbers: 10.11 comes after 10.6.
func mariadbCompare(a, b string) int {
	x, y := strings.Split(a+".0", "."), strings.Split(b+".0", ".")
	for i := range 2 {
		n, _ := strconv.Atoi(x[i])
		k, _ := strconv.Atoi(y[i])
		if n != k {
			return n - k
		}
	}
	return 0
}

// offers reads the repositories that are enabled; none is ever added.
func (m *mariadbUpgrade) offers(current string, refresh bool) ([]map[string]any, error) {
	args := []string{"-q", "repoquery", "--qf", `%{name} %{version}\n`, "mariadb*-server"}
	if !refresh {
		args = append([]string{"--cacheonly"}, args...)
	}
	out, err := m.run(50*time.Second, "dnf", args...) // the panel answers a browser within 60 seconds
	if err != nil {
		return nil, errors.New(lastLines(out, 2))
	}
	return mariadbOffers(out, current), nil
}

func mariadbOffers(out, current string) []map[string]any {
	found := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || !mariadbServerRE.MatchString(f[0]) {
			continue
		}
		// Only a package with the version in its name is a choice of its own; a newer plain
		// mariadb-server comes with the system updates.
		if series := mariadbSeries(f[1]); f[0] == "mariadb"+series+"-server" && mariadbCompare(series, current) > 0 {
			found[series] = f[1] // dnf lists the older build first
		}
	}
	list := []map[string]any{}
	for series, version := range found {
		list = append(list, map[string]any{"series": series, "version": version, "supportEnds": mariadbSupport[series]})
	}
	slices.SortFunc(list, func(a, b map[string]any) int { return mariadbCompare(a["series"].(string), b["series"].(string)) })
	return list
}

// mariadbUpgradeInfo is the op mariadb.upgrade.info {refresh}.
func mariadbUpgradeInfo(payload map[string]any) (map[string]any, error) {
	m := localMariadbUpgrade()
	today := time.Now().UTC().Format(time.DateOnly)
	result := map[string]any{"running": mariadbUpgrading(), "today": today}
	if st, ok := m.readStatus(); ok {
		result["last"] = st
		if raw, err := os.ReadFile(mariadbUpgradeLog); err == nil {
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			result["log"] = strings.Join(lines[max(0, len(lines)-60):], "\n")
		}
	}
	if result["running"] == true { // dnf holds its lock
		return result, nil
	}
	_, version, err := m.installed()
	if err != nil {
		result["error"] = err.Error()
		return result, nil
	}
	series := mariadbSeries(version)
	result["version"], result["series"], result["supportEnds"] = version, series, mariadbSupport[series]
	refresh, _ := payload["refresh"].(bool)
	offers, err := m.offers(series, refresh)
	if err != nil {
		result["error"] = "The repositories were not read: " + err.Error()
		return result, nil
	}
	result["offers"] = offers
	// Supported versions that no enabled repository has: the page says what they would need.
	missing := []string{}
	for s, ends := range mariadbSupport {
		if mariadbCompare(s, series) > 0 && ends > today && !slices.ContainsFunc(offers, func(o map[string]any) bool { return o["series"] == s }) {
			missing = append(missing, s)
		}
	}
	slices.SortFunc(missing, mariadbCompare)
	result["missing"] = missing
	return result, nil
}

// mariadbUpgradeClean is the op mariadb.upgrade.clean: it removes the dump, the data copy and the
// packages of the last upgrade, once the administrator no longer needs the way back.
func mariadbUpgradeClean() (map[string]any, error) {
	if !mariadbUpgradeMu.TryLock() {
		return nil, errors.New("an upgrade is being prepared")
	}
	defer mariadbUpgradeMu.Unlock()
	if mariadbUpgrading() {
		return nil, errors.New("an upgrade is running")
	}
	return localMariadbUpgrade().clean()
}

func (m *mariadbUpgrade) clean() (map[string]any, error) {
	st, ok := m.readStatus()
	if !ok || !st.Kept {
		return map[string]any{"removed": false}, nil
	}
	if st.State != "ok" && st.State != "rolled_back" {
		return nil, errors.New("the last upgrade did not end well: its folder may hold the only good copy of the databases. When you are sure, remove it by hand: " + st.Folder)
	}
	if filepath.Dir(st.Folder) != m.work {
		return nil, errors.New("unexpected folder " + st.Folder)
	}
	return map[string]any{"removed": true}, os.RemoveAll(st.Folder)
}

// mariadbUpgradeBusy names what must not run beside an upgrade.
func mariadbUpgradeBusy() error {
	if updatePreparing.Load() || updateApplying() || osUpdateRunning() || fileExists("/run/systemd/shutdown/scheduled") {
		return errors.New("a panel update, a system update or a reboot is under way: try again when it is over")
	}
	return nil
}

// mariadbUpgradeStart is the op mariadb.upgrade {target}: every check, then the unit. It takes as
// long as the table check and the download; nothing is changed before the unit starts.
func mariadbUpgradeStart(payload map[string]any) (map[string]any, error) {
	target := str(payload, "target")
	if !mariadbTargetRE.MatchString(target) {
		return nil, errors.New("invalid version")
	}
	if !mariadbUpgradeMu.TryLock() {
		return nil, errors.New("an upgrade is being prepared")
	}
	defer mariadbUpgradeMu.Unlock()
	if mariadbUpgrading() {
		return nil, errors.New("an upgrade is running")
	}
	if err := mariadbUpgradeBusy(); err != nil {
		return nil, err
	}
	m := localMariadbUpgrade()
	st, err := m.prepare(target, func(step string) { jobStep(payload, "%s", step) })
	if err != nil {
		return nil, err
	}
	fail := func(err error) (map[string]any, error) {
		_ = os.RemoveAll(st.Folder)
		return nil, err
	}
	if err := mariadbUpgradeBusy(); err != nil { // the checks took a while
		return fail(err)
	}
	self, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	if err := m.writeStatus(st); err != nil {
		return fail(err)
	}
	if out, err := m.run(30*time.Second, "systemd-run", "--unit="+mariadbUpgradeUnit, "--collect", "--quiet", "--setenv=LC_ALL=C",
		"-p", "StandardOutput=truncate:"+mariadbUpgradeLog, "-p", "StandardError=inherit", "--", self, "mariadb-upgrade-apply"); err != nil {
		st.State, st.Message, st.Finished = "not_applied", "the upgrade could not start: "+lastLines(out, 2), time.Now().UTC().Format(time.RFC3339)
		_ = m.writeStatus(st)
		return fail(errors.New(st.Message))
	}
	jobStep(payload, "everything is ready: the panel goes down in a few seconds and comes back by itself")
	return map[string]any{"from": st.From, "to": st.To, "folder": st.Folder}, nil
}

// sql asks the server as root; socket is empty for the usual one.
func (m *mariadbUpgrade) sql(socket, query string) ([]string, error) {
	args := []string{"-N", "-B", "-e", query}
	if socket != "" {
		args = append([]string{"--socket=" + socket}, args...)
	}
	out, err := m.run(2*time.Minute, "mariadb", args...)
	if err != nil {
		return nil, errors.New(lastLines(out, 2))
	}
	if out == "" {
		return nil, nil
	}
	return strings.Split(out, "\n"), nil
}

// prepare makes every check and fetches the packages. After an error its folder is gone and
// nothing has changed.
func (m *mariadbUpgrade) prepare(target string, step func(string)) (st mariadbUpgradeStatus, err error) {
	if last, ok := m.readStatus(); ok && last.Kept {
		return st, errors.New("the copies of the last upgrade are still there: remove them first (" + last.Folder + ")")
	}
	pkg, version, err := m.installed()
	if err != nil {
		return st, err
	}
	series := mariadbSeries(version)
	if mariadbCompare(target, series) <= 0 {
		return st, fmt.Errorf("MariaDB %s is not newer than the installed %s; there is no way to an older version", target, version)
	}
	step("checking the server")
	if err := m.checkServer(series); err != nil {
		return st, err
	}
	tables, err := m.tables("")
	if err != nil {
		return st, err
	}
	if m.panel && (m.panelDB == "" || tables[m.panelDB] == 0) {
		return st, errors.New("the panel's own database was not found on this server: nothing is upgraded before that is clear")
	}
	// 0711: MariaDB's own user reads the unpacked package in there. What is secret is 0600.
	if err := errors.Join(os.MkdirAll(m.work, 0711), os.Chmod(m.work, 0711)); err != nil {
		return st, err
	}
	folder := filepath.Join(m.work, time.Now().UTC().Format("20060102-150405"))
	if err := os.Mkdir(folder, 0711); err != nil {
		return st, err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(folder)
		}
	}()
	if err := os.Chmod(folder, 0711); err != nil { // the agent's umask is 0077
		return st, err
	}
	if err := m.checkSpace(folder); err != nil {
		return st, err
	}
	step("checking every table; this can take a while")
	out, runErr := m.run(3*time.Hour, "mariadb-check", "--all-databases", "--check")
	if bad := mariadbCheckProblems(out); len(bad) > 0 {
		return st, errors.New("the table check found problems; repair them first: " + strings.Join(bad, "; "))
	} else if runErr != nil {
		return st, errors.New("the table check failed: " + lastLines(out, 3))
	}
	step("fetching the packages of both versions")
	if err := m.fetch(pkg, version, target, folder); err != nil {
		return st, err
	}
	step("asking MariaDB " + target + " whether it takes the settings")
	if err := m.checkSettings(folder); err != nil {
		return st, err
	}
	return mariadbUpgradeStatus{State: "running", Step: "starting", From: version, To: target, Folder: folder, Started: time.Now().UTC().Format(time.RFC3339)}, nil
}

// checkServer refuses what the upgrade could not put back or does not know.
func (m *mariadbUpgrade) checkServer(series string) error {
	if fi, err := os.Lstat(m.data); err != nil || !fi.IsDir() {
		return errors.New(m.data + " is not a plain folder: the panel cannot copy and swap it. Upgrade by hand")
	}
	if _, err := m.run(10*time.Second, "mountpoint", "-q", m.data); err == nil {
		return errors.New(m.data + " is a disk of its own: the panel cannot swap it. Upgrade by hand, with a snapshot of that disk")
	}
	rows, err := m.sql("", "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('datadir','innodb_data_home_dir','innodb_log_group_home_dir','innodb_undo_directory','wsrep_on')")
	if err != nil {
		return fmt.Errorf("MariaDB does not answer: %w", err)
	}
	for _, row := range rows {
		name, value, _ := strings.Cut(row, "\t")
		path := strings.TrimSuffix(value, "/")
		switch {
		case name == "wsrep_on":
			if value != "OFF" {
				return errors.New("this server is part of a Galera cluster: upgrade it by hand, node by node")
			}
		case path != m.data && (name == "datadir" || path != "" && path != "."):
			return fmt.Errorf("MariaDB keeps files outside %s (%s = %s): upgrade by hand", m.data, name, value)
		}
	}
	if rows, err := m.sql("", "SHOW ALL SLAVES STATUS"); err != nil || len(rows) > 0 {
		return errors.New("this server copies from another one (replication): upgrade by hand")
	}
	if rows, err := m.sql("", "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE COMMAND LIKE 'Binlog Dump%'"); err != nil || len(rows) != 1 || rows[0] != "0" {
		return errors.New("another server copies from this one (replication): upgrade by hand")
	}
	// A table kept elsewhere would be missing from the data copy.
	outside := ""
	err = filepath.WalkDir(m.data, func(path string, d fs.DirEntry, err error) error {
		if err != nil && !os.IsNotExist(err) { // a temporary table may go meanwhile
			return err
		}
		if d != nil && d.Type()&fs.ModeSymlink != 0 || strings.HasSuffix(path, ".isl") {
			outside = path
			return fs.SkipAll
		}
		return nil
	})
	if err != nil {
		return err
	}
	if outside != "" {
		return errors.New("a table is kept outside the data folder (" + outside + "): upgrade by hand")
	}
	// Settings under [mariadb-10.11] are read by that version only: they would be lost silently.
	files, _ := filepath.Glob(filepath.Join(m.confDir, "*.cnf"))
	for _, file := range append(files, m.conf) {
		raw, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if versionGroupSettings(string(raw), series) {
			return fmt.Errorf("%s has settings in a group that only MariaDB %s reads: move them to [mysqld] first", file, series)
		}
	}
	return m.copying()
}

// versionGroupSettings: a group such as [mariadb-10.11] holds a setting.
func versionGroupSettings(conf, series string) bool {
	in := false
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.ContainsRune("#;!", rune(line[0])):
		case line[0] == '[':
			in = line == "[mariadb-"+series+"]" || line == "[mysqld-"+series+"]" || line == "[mariadbd-"+series+"]"
		case in:
			return true
		}
	}
	return false
}

// copying refuses while something dumps or imports a database.
func (m *mariadbUpgrade) copying() error {
	for _, name := range []string{"mariadb-dump", "mysqldump", "mariadb-import", "mysqlimport", "mariadb-backup", "mariabackup"} {
		if out, err := m.run(10*time.Second, "pgrep", "-x", name); err == nil && out != "" {
			return errors.New("a copy or import of a database is running (" + name + "): try again when it is over")
		}
	}
	return nil
}

// tables counts the tables and views of each customer database and of the panel's own.
func (m *mariadbUpgrade) tables(socket string) (map[string]int, error) {
	rows, err := m.sql(socket, "SELECT TABLE_SCHEMA, COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA NOT IN ('information_schema','performance_schema','mysql','sys') GROUP BY TABLE_SCHEMA")
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, row := range rows {
		db, n, _ := strings.Cut(row, "\t")
		if out[db], err = strconv.Atoi(n); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// checkSpace: the dump, the copy of the data folder, and 1.5 GB for the packages and to work with.
func (m *mariadbUpgrade) checkSpace(folder string) error {
	rows, err := m.sql("", "SELECT COALESCE(SUM(DATA_LENGTH),0) FROM information_schema.TABLES")
	if err != nil || len(rows) != 1 {
		return fmt.Errorf("size of the databases: %v", err)
	}
	need, err := strconv.ParseUint(rows[0], 10, 64)
	if err != nil {
		return err
	}
	var dataBytes uint64
	err = filepath.WalkDir(m.data, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info, err := d.Info(); err == nil && info.Mode().IsRegular() {
			dataBytes += uint64(info.Size())
		}
		return nil
	})
	if err != nil {
		return err
	}
	// The way back renames the copy into place: that works within one file system only.
	var a, b syscall.Stat_t
	if err := errors.Join(syscall.Stat(m.data, &a), syscall.Stat(folder, &b)); err != nil {
		return err
	}
	if a.Dev != b.Dev {
		return errors.New(m.data + " and " + m.work + " are on different disks: upgrade by hand")
	}
	// XFS copies by reference: only what the new version rewrites takes space then.
	source, clone := filepath.Join(folder, "probe"), filepath.Join(folder, "probe2")
	if err := os.WriteFile(source, make([]byte, 8192), 0600); err != nil {
		return err
	}
	if _, err := m.run(10*time.Second, "cp", "--reflink=always", source, clone); err == nil {
		dataBytes /= 4
	}
	_, _ = os.Remove(source), os.Remove(clone)
	need += dataBytes + 1536<<20
	if have := m.free(folder); have < need {
		return fmt.Errorf("not enough disk space: the dump and the copy of the databases need %s, %s is free", humanBytes(int64(need)), humanBytes(int64(have)))
	}
	return nil
}

// mariadbCheckProblems reads the answer of mariadb-check: "db.table  OK", or the table's name and
// then lines such as "error : ...".
func mariadbCheckProblems(out string) []string {
	bad, table := []string{}, ""
	for _, line := range strings.Split(out, "\n") {
		kind, text, _ := strings.Cut(line, ":")
		text = strings.TrimSpace(text)
		switch strings.ToLower(strings.TrimSpace(kind)) {
		case "error":
			bad = append(bad, table+": "+text)
		case "status":
			if text != "OK" {
				bad = append(bad, table+": "+text)
			}
		case "note", "warning", "info", "":
		default:
			table = strings.Fields(line)[0]
		}
		if len(bad) == 10 {
			break
		}
	}
	return bad
}

// fetch downloads the packages of the new version, and those of the installed one for the way
// back, checks their signatures and lets rpm test the change.
func (m *mariadbUpgrade) fetch(pkg, version, target, folder string) error {
	out, err := m.run(time.Minute, "rpm", "-qa", "--qf", `%{NAME} %{VERSION}-%{RELEASE}.%{ARCH} %{SOURCERPM}\n`)
	if err != nil {
		return errors.New("list of packages: " + lastLines(out, 2))
	}
	old, names, err := mariadbPackages(out, pkg, target)
	if err != nil {
		return err
	}
	arch, err := m.run(10*time.Second, "uname", "-m")
	if err != nil {
		return errors.New("uname: " + arch)
	}
	get := func(dir string, want []string, dnf ...string) error {
		path := filepath.Join(folder, dir)
		if err := os.Mkdir(path, 0700); err != nil {
			return err
		}
		args := append(append([]string{"-q", "-y"}, dnf...), "--destdir="+path)
		if out, err := m.run(30*time.Minute, "dnf", append(args, want...)...); err != nil {
			return errors.New(lastLines(out, 3))
		}
		files, _ := filepath.Glob(filepath.Join(path, "*.rpm"))
		if len(files) < len(want) {
			return errors.New("not every package came")
		}
		for _, file := range files {
			// Without a signature it says "digests OK", and dnf does not check a local file itself.
			if out, err := m.run(time.Minute, "rpmkeys", "--checksig", file); err != nil || !strings.HasSuffix(out, "digests signatures OK") {
				return errors.New("no good signature: " + lastLines(out, 1))
			}
		}
		return nil
	}
	if err := get("old", old, "download", "--arch=noarch,"+arch); err != nil {
		return fmt.Errorf("the packages of the installed MariaDB %s are needed for the way back, and the repositories do not give them (%w). Install the system updates first, then try again", version, err)
	}
	// Not "download --resolve": that keeps the installed version in its sum, and the two conflict.
	// This asks for the change itself, with whatever else the new version needs, and stops before it.
	if err := get("new", names, "install", "--downloadonly", "--allowerasing"); err != nil {
		return fmt.Errorf("packages of MariaDB %s: %w", target, err)
	}
	// rpm checks conflicts and disk space here, and changes nothing.
	out, err = m.install(filepath.Join(folder, "new"), true)
	if err != nil {
		return errors.New("the packages do not fit this server: " + lastLines(out, 4))
	}
	if extra := dnfRemoves(out); len(extra) > 0 {
		return errors.New("the new version would remove other packages: " + strings.Join(extra, ", "))
	}
	return nil
}

// mariadbPackages finds the installed packages of this MariaDB by the source they were built from,
// and the names of the same packages in the new version.
func mariadbPackages(out, server, target string) (old, names []string, err error) {
	source := ""
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 3 && f[0] == server {
			source = f[2]
		}
	}
	if source == "" {
		return nil, nil, errors.New("the installed MariaDB packages were not found")
	}
	prefix := strings.TrimSuffix(server, "-server") // mariadb, or mariadb11.8
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[2] != source {
			continue
		}
		rest, ok := strings.CutPrefix(f[0], prefix)
		if !ok || rest != "" && rest[0] != '-' {
			return nil, nil, errors.New("the package " + f[0] + " has no known counterpart in the new version")
		}
		old = append(old, f[0]+"-"+f[1])
		names = append(names, "mariadb"+target+rest)
	}
	return old, names, nil
}

// install puts the packages of a folder in place of the installed ones, without any repository.
func (m *mariadbUpgrade) install(dir string, test bool) (string, error) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.rpm"))
	if len(files) == 0 {
		return "no packages in " + dir, errors.New("no packages")
	}
	args := []string{"-y", "--disablerepo=*", "--allowerasing"}
	if test {
		args = append(args, "--setopt=tsflags=test")
	}
	return m.run(30*time.Minute, "dnf", append(append(args, "install"), files...)...)
}

// dnfRemoves lists what a dnf transaction removes besides MariaDB itself.
func dnfRemoves(out string) []string {
	extra, in := []string{}, false
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		switch {
		case strings.HasPrefix(line, "Removing"):
			in = true
		case !strings.HasPrefix(line, " "):
			in = false
		case in && len(f) > 0 && !strings.HasPrefix(f[0], "mariadb") && strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "  "):
			extra = append(extra, f[0]) // a wrapped line goes on with more than one space
		}
	}
	return extra
}

// checkSettings runs the new server's own reading of the configuration, from the unpacked package
// and with an empty data folder: it prints its options and ends, or names the setting it refuses.
func (m *mariadbUpgrade) checkSettings(folder string) error {
	root, empty := filepath.Join(folder, "unpacked"), filepath.Join(folder, "empty")
	for _, dir := range []string{root, empty} {
		if err := errors.Join(os.Mkdir(dir, 0755), os.Chmod(dir, 0755)); err != nil {
			return err
		}
		defer os.RemoveAll(dir)
	}
	files, _ := filepath.Glob(filepath.Join(folder, "new", "mariadb*.rpm"))
	for _, file := range files {
		if out, err := m.run(5*time.Minute, "sh", "-c", `umask 022; cd "$1" && rpm2cpio "$2" | cpio -idm --quiet --no-absolute-filenames`, "sh", root, file); err != nil {
			return errors.New("unpack " + filepath.Base(file) + ": " + lastLines(out, 2))
		}
	}
	// --user: it refuses to run as root, even to print its options.
	out, err := m.run(2*time.Minute, filepath.Join(root, "usr/libexec/mariadbd"), "--verbose", "--help", "--user=mysql", "--datadir="+empty,
		"--plugin-dir="+filepath.Join(root, "usr/lib64/mariadb/plugin"), "--lc-messages-dir="+filepath.Join(root, "usr/share/mariadb"))
	if err == nil {
		return nil
	}
	reasons := []string{}
	for _, line := range strings.Split(out, "\n") {
		if _, reason, ok := strings.Cut(line, "[ERROR] "); ok {
			reasons = append(reasons, reason)
		}
	}
	if len(reasons) == 0 {
		reasons = []string{lastLines(out, 2)}
	}
	return errors.New("the new version refuses the settings in " + m.confDir + ": " + strings.Join(reasons, "; "))
}

// recoverMariadbUpgrade reports an upgrade that a reboot or a crash cut off. It changes nothing:
// what is right depends on the step, and the folder holds everything for the way back.
func recoverMariadbUpgrade() {
	m := localMariadbUpgrade()
	if st, ok := m.readStatus(); ok && st.State == "running" && !mariadbUpgrading() {
		st.State, st.Finished = "interrupted", time.Now().UTC().Format(time.RFC3339)
		st.Message, st.Manual = "the upgrade was cut off at: "+st.Step, m.manual(st)
		if err := m.writeStatus(st); err != nil {
			log.Printf("mariadb upgrade: %v", err)
		}
	}
}
