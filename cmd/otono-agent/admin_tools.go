package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"otonopanel/v3/internal/phprt"
)

// serverToolMu serialises config writes and restarts so two requests cannot interleave.
var serverToolMu sync.Mutex

// Phase 3 server tools: Security Advisor, MariaDB tuning and OWASP CRS management.

// runFor runs a command with a deadline and returns its trimmed combined output.
func runFor(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C") // parsers below read English output
	// SIGTERM, not SIGKILL, so rpm can finish or roll back its transaction cleanly.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 2 * time.Minute
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("%s timed out", name)
	}
	return strings.TrimSpace(string(out)), err
}

// ---- Security Advisor ---------------------------------------------------------------

// securityAdvisor checks common weak points (SSH, SELinux, firewall, MariaDB, mail TLS,
// public database ports, pending security updates) and returns what it finds.
func securityAdvisor(map[string]any) (map[string]any, error) {
	checks := []map[string]any{}
	add := func(id, severity, title, detail, fix string) {
		checks = append(checks, map[string]any{"id": id, "severity": severity, "title": title, "detail": detail, "fix": fix})
	}
	if out, err := runFor(10*time.Second, "sshd", "-T"); err == nil {
		conf := map[string]string{}
		for _, line := range strings.Split(out, "\n") {
			if k, v, ok := strings.Cut(line, " "); ok {
				conf[k] = v
			}
		}
		if conf["permitrootlogin"] == "yes" {
			add("ssh_root_password", "high", "SSH allows root login with a password", "PermitRootLogin is yes.", "Set PermitRootLogin prohibit-password (keys only) in /etc/ssh/sshd_config.")
		}
		if conf["passwordauthentication"] == "yes" {
			add("ssh_password_auth", "medium", "SSH accepts passwords", "Password logins can be brute-forced.", "Use SSH keys and set PasswordAuthentication no.")
		}
	}
	if out, err := runFor(5*time.Second, "getenforce"); err == nil && out != "Enforcing" {
		add("selinux", "medium", "SELinux is "+out, "SELinux confines services if one is compromised.", "Set SELINUX=enforcing in /etc/selinux/config and reboot.")
	}
	firewall := "firewalld"
	if csfActive() {
		firewall = "csf"
	}
	if out, _ := runFor(5*time.Second, "systemctl", "is-active", firewall); out != "active" {
		add("firewall", "high", "The firewall is not running", firewall+" is "+out+".", "Start and enable "+firewall+".")
	}
	sql := func(q string) string { out, _ := runFor(10*time.Second, "mariadb", "-N", "-B", "-e", q); return out }
	if bind := sql("SELECT @@bind_address"); bind != "" && bind != "127.0.0.1" && bind != "localhost" && bind != "::1" {
		add("mariadb_bind", "medium", "MariaDB listens on "+bind, "The database port is reachable from the network unless the firewall blocks it.", "Bind MariaDB to 127.0.0.1 unless remote access is needed.")
	}
	if n := sql("SELECT COUNT(*) FROM mysql.user WHERE user=''"); n != "" && n != "0" {
		add("mariadb_anonymous", "high", "MariaDB has anonymous users", n+" account(s) without a user name.", "Drop them (mariadb-secure-installation does this).")
	}
	if n := sql("SELECT COUNT(*) FROM mysql.user WHERE user='root' AND host NOT IN ('localhost','127.0.0.1','::1')"); n != "" && n != "0" {
		add("mariadb_remote_root", "high", "MariaDB root can log in remotely", "", "Remove root accounts for hosts other than localhost.")
	}
	if out, err := runFor(5*time.Second, "postconf", "-h", "smtpd_tls_auth_only"); err == nil && out != "yes" {
		add("smtp_plain_auth", "medium", "SMTP accepts passwords before TLS", "smtpd_tls_auth_only is "+out+": mail passwords can cross port 25 unencrypted.", "Set smtpd_tls_auth_only = yes in Postfix.")
	}
	if out, err := runFor(5*time.Second, "doveconf", "-h", "auth_allow_cleartext"); err == nil && out == "yes" {
		add("imap_plain_auth", "medium", "IMAP/POP3 accept passwords without TLS", "auth_allow_cleartext is yes.", "Set auth_allow_cleartext = no in Dovecot.")
	} else if out, err := runFor(5*time.Second, "doveconf", "-h", "disable_plaintext_auth"); err == nil && out == "no" {
		add("imap_plain_auth", "medium", "IMAP/POP3 accept passwords without TLS", "disable_plaintext_auth is no.", "Set disable_plaintext_auth = yes in Dovecot.")
	}
	risky := map[string]string{"3306": "MariaDB", "5432": "PostgreSQL", "6379": "Redis", "11211": "Memcached", "27017": "MongoDB"}
	if out, err := runFor(5*time.Second, "ss", "-ltnH"); err == nil {
		seen := map[string]bool{}
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) < 4 {
				continue
			}
			addr := f[3]
			i := strings.LastIndex(addr, ":")
			if i < 0 {
				continue
			}
			host, port := addr[:i], addr[i+1:]
			if name, ok := risky[port]; ok && !seen[port] && host != "[::1]" && !strings.HasPrefix(host, "127.") {
				seen[port] = true
				add("listen_"+port, "high", name+" listens on a public address", addr, "Bind it to 127.0.0.1 or close the port in the firewall.")
			}
		}
	}
	if crs := crsStatus(); crs["installed"] != true {
		add("waf_crs", "low", "OWASP Core Rule Set is not installed", "The web application firewall only runs the panel's own rules.", "Install it under Security > OWASP CRS.")
	} else if crs["enabled"] != true {
		add("waf_crs", "low", "OWASP Core Rule Set is disabled", "", "Enable it under Security > OWASP CRS.")
	}
	if out, err := runFor(60*time.Second, "dnf", "-q", "--cacheonly", "updateinfo", "list", "--security"); err == nil {
		n := 0
		for _, line := range strings.Split(out, "\n") {
			if strings.TrimSpace(line) != "" {
				n++
			}
		}
		if n > 0 {
			add("security_updates", "high", fmt.Sprintf("%d security update(s) pending", n), "From the last dnf metadata refresh.", "Run dnf upgrade --security in a maintenance window.")
		}
	}
	return map[string]any{"checks": checks}, nil
}

// ---- MariaDB tuning ------------------------------------------------------------------

const mariadbTuningPath = "/etc/my.cnf.d/otono-tuning.cnf"

var plainNumberRE = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,6})?$`)

var sizeRE = regexp.MustCompile(`^([0-9]{1,6})([KMG]?)$`)

// parseSize parses a number with an optional K, M or G suffix into bytes.
func parseSize(value string) (int64, bool) {
	m := sizeRE.FindStringSubmatch(strings.ToUpper(value))
	if m == nil {
		return 0, false
	}
	n, _ := strconv.ParseInt(m[1], 10, 64)
	switch m[2] {
	case "K":
		n <<= 10
	case "M":
		n <<= 20
	case "G":
		n <<= 30
	}
	return n, true
}

// tuneRule is the allowed range of one MariaDB setting; size marks byte sizes.
type tuneRule struct {
	size     bool
	min, max float64
}

var mariadbTunable = map[string]tuneRule{
	"innodb_buffer_pool_size": {true, 32 << 20, 64 << 30},
	"innodb_log_file_size":    {true, 4 << 20, 4 << 30},
	"max_allowed_packet":      {true, 1 << 20, 1 << 30},
	"tmp_table_size":          {true, 1 << 20, 4 << 30},
	"max_heap_table_size":     {true, 1 << 20, 4 << 30},
	"max_connections":         {false, 10, 5000},
	"table_open_cache":        {false, 64, 100000},
	"wait_timeout":            {false, 60, 86400},
	"slow_query_log":          {false, 0, 1},
	"long_query_time":         {false, 0.1, 3600},
}

// mariadbTuning shows the tunable MariaDB variables and, with settings in the payload,
// writes them and restarts MariaDB. A failed restart puts the old file back.
func mariadbTuning(payload map[string]any) (map[string]any, error) {
	if settings, write := payload["settings"].(map[string]any); write {
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		lines := []string{}
		for key, raw := range settings {
			rule, ok := mariadbTunable[key]
			if !ok {
				return nil, fmt.Errorf("%s cannot be changed here", key)
			}
			value := strings.ToUpper(strings.TrimSpace(fmt.Sprint(raw)))
			if value == "" {
				continue
			} // empty keeps the MariaDB default
			if !rule.size && !plainNumberRE.MatchString(value) {
				return nil, fmt.Errorf("%s: not a number", key)
			}
			var n float64
			if rule.size {
				size, ok := parseSize(value)
				if !ok {
					return nil, fmt.Errorf("%s: use a number with K, M or G", key)
				}
				n = float64(size)
			} else {
				f, err := strconv.ParseFloat(value, 64)
				if err != nil {
					return nil, fmt.Errorf("%s: not a number", key)
				}
				if key != "long_query_time" && f != float64(int64(f)) {
					return nil, fmt.Errorf("%s: whole numbers only", key)
				}
				n = f
			}
			if n < rule.min || n > rule.max {
				return nil, fmt.Errorf("%s is out of range", key)
			}
			if key == "innodb_buffer_pool_size" {
				if mem := memTotalBytes(); mem > 0 && n > float64(mem)*0.7 {
					return nil, errors.New("innodb_buffer_pool_size must stay under 70% of RAM")
				}
			}
			lines = append(lines, key+" = "+value)
		}
		sort.Strings(lines)
		old, readErr := os.ReadFile(mariadbTuningPath)
		content := "# Managed by Otono Panel (Server > MariaDB). Edits here are overwritten.\n[mysqld]\n" + strings.Join(lines, "\n") + "\n"
		if err := writeFileAtomic(mariadbTuningPath, []byte(content), 0644); err != nil {
			return nil, err
		}
		if out, err := runFor(180*time.Second, "systemctl", "restart", "mariadb"); err != nil {
			// Put the previous file back so the database comes up again.
			if readErr == nil {
				_ = writeFileAtomic(mariadbTuningPath, old, 0644)
			} else {
				_ = os.Remove(mariadbTuningPath)
			}
			if out2, err2 := runFor(180*time.Second, "systemctl", "restart", "mariadb"); err2 != nil {
				return nil, fmt.Errorf("MariaDB did not start with these settings, and also failed after rollback: %s", lastLines(out2, 3))
			}
			return nil, fmt.Errorf("MariaDB did not start with these settings and was rolled back: %s %v", lastLines(out, 3), err)
		}
	}
	names := make([]string, 0, len(mariadbTunable))
	for key := range mariadbTunable {
		names = append(names, "'"+key+"'")
	}
	sort.Strings(names)
	out, err := runFor(10*time.Second, "mariadb", "-N", "-B", "-e", "SHOW GLOBAL VARIABLES WHERE Variable_name IN ("+strings.Join(names, ",")+")")
	if err != nil {
		return nil, fmt.Errorf("read MariaDB variables: %s", out)
	}
	current := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, "\t"); ok {
			current[k] = v
		}
	}
	configured := map[string]string{}
	if raw, err := os.ReadFile(mariadbTuningPath); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				configured[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	return map[string]any{"current": current, "configured": configured, "path": mariadbTuningPath}, nil
}

// ---- OWASP CRS ------------------------------------------------------------------------

const (
	crsDir      = "/etc/httpd/modsecurity.d"
	crsSetup    = crsDir + "/crs-setup.conf"
	crsDisabled = crsDir + "/otono-crs-disabled" // a directory: the *.conf includes do not read it
)

// crsFiles lists the CRS files that are live, or parked when disabled.
func crsFiles(parked bool) []string {
	base := crsDir
	if parked {
		base = crsDisabled
	}
	files := []string{}
	if fileExists(filepath.Join(base, "crs-setup.conf")) {
		files = append(files, "crs-setup.conf")
	}
	matches, _ := filepath.Glob(filepath.Join(base, "activated_rules", "*.conf"))
	for _, m := range matches {
		files = append(files, filepath.Join("activated_rules", filepath.Base(m)))
	}
	return files
}

// crsRename moves the package's rule files between live and parked; undo moves them back.
func crsRename(enable bool) (undo func(), err error) {
	from, to := crsDir, crsDisabled
	if enable {
		from, to = crsDisabled, crsDir
	}
	files := crsFiles(enable) // enable moves the parked files; disable the live ones
	if len(files) == 0 {
		return nil, errors.New("no rule files to move: already in that state")
	}
	if err := os.MkdirAll(filepath.Join(to, "activated_rules"), 0755); err != nil {
		return nil, err
	}
	moved := []string{}
	undo = func() {
		for _, f := range moved {
			_ = os.Rename(filepath.Join(to, f), filepath.Join(from, f))
		}
	}
	for _, f := range files {
		if err := os.Rename(filepath.Join(from, f), filepath.Join(to, f)); err != nil {
			undo()
			return nil, err
		}
		moved = append(moved, f)
	}
	return undo, nil
}

// crsMove switches the package's rules on or off, then checks Apache's config; on a bad
// config it moves them back.
func crsMove(enable bool) error {
	if enable && currentStack() == "openlitespeed" {
		return errors.New("OpenLiteSpeed does not read the distribution's rule set; update the rules first")
	}
	undo, err := crsRename(enable)
	if err != nil {
		return err
	}
	if out, err := runFor(30*time.Second, "httpd", "-t"); err != nil {
		undo()
		return fmt.Errorf("Apache rejected the configuration: %s", lastLines(out, 3))
	}
	if out, err := runFor(60*time.Second, "systemctl", "reload", httpdUnit()); err != nil {
		undo()
		return fmt.Errorf("reload httpd: %s", out)
	}
	return nil
}

// crsRulesOn: Apache loads the OWASP rules, the package's or the panel's own. Files only, so that no
// slow rpm can read as "off".
func crsRulesOn() bool {
	if currentStack() == "openlitespeed" {
		return olsWAFWanted() && crsOwnStatus() != nil
	}
	if fileExists(crsSetup) {
		return true
	}
	own := crsOwnStatus()
	return own != nil && own["enabled"] == true
}

// crsStatus reports whether the rule set is installed and enabled. "source" is "panel" for the
// project's own releases (waf_crs_update.go), "package" for the distribution's older one.
func crsStatus() map[string]any {
	// The package's rules win when both are live (crsIncludeText).
	if own := crsOwnStatus(); own != nil && !fileExists(crsSetup) {
		return own
	}
	version, err := runFor(10*time.Second, "rpm", "-q", "--qf", "%{VERSION}", "mod_security_crs")
	if err != nil {
		return map[string]any{"installed": false, "source": "", "version": "", "enabled": false, "activeFiles": 0}
	}
	return map[string]any{"installed": true, "source": "package", "version": version, "enabled": crsRulesOn(), "activeFiles": len(crsFiles(false))}
}

// wafCRS installs, updates, enables or disables the OWASP Core Rule Set and returns its status.
func wafCRS(payload map[string]any) (map[string]any, error) {
	action, channel := str(payload, "action"), "lts"
	if str(payload, "channel") == "latest" {
		channel = "latest"
	}
	switch action {
	case "status", "":
		return crsStatus(), nil
	case "check":
		status := crsStatus()
		latest, newLine, err := crsLatest(channel, fmt.Sprint(status["version"]))
		if err != nil {
			return nil, err
		}
		status["latest"], status["newLine"] = latest, newLine
		return status, nil
	}
	// Not while a stack switch writes and tests the same files; it takes the two locks in this order.
	webStackMu.RLock()
	defer webStackMu.RUnlock()
	serverToolMu.Lock()
	defer serverToolMu.Unlock()
	source := crsStatus()["source"]
	var err error
	switch action {
	case "install":
		if !fileExists(modSecurityModule) {
			if out, err := dnfChange(5*time.Minute, "-y", "install", "mod_security"); err != nil {
				return nil, fmt.Errorf("install ModSecurity: %s", lastLines(out, 5))
			}
		}
		err = crsUpdate(channel, false)
	case "update":
		err = crsUpdate(channel, false)
	case "newline":
		err = crsUpdate(channel, true)
	case "previous":
		st := crsReadState()
		if source != "panel" || st.Previous == "" {
			return nil, errors.New("there is no earlier version to go back to")
		}
		if !fileExists(crsInclude) {
			return nil, errors.New("the rules are switched off; enable them first")
		}
		if err = crsApacheReady(); err == nil {
			if err = crsActivate(st.Previous); err == nil {
				err = crsWriteState(crsState{Version: st.Previous, Previous: st.Version})
			}
		}
	case "enable", "disable":
		switch source {
		case "panel":
			st := crsReadState()
			if err = crsWriteState(st); err != nil { // the include file, which knows better, may go now
				break
			}
			if action == "disable" {
				st.Version = ""
			}
			if err = crsApacheReady(); err == nil {
				err = crsActivate(st.Version)
			}
		case "package":
			// shortcut: a dnf update of mod_security_crs restores crs-setup.conf and so re-enables the rules; an update on the page replaces the package.
			err = crsMove(action == "enable")
		default:
			err = errors.New("install the rule set first")
		}
	default:
		err = errors.New("unknown action")
	}
	if err != nil {
		return nil, err
	}
	return crsStatus(), nil
}

// memTotalBytes returns the machine's RAM in bytes, or 0 if unknown.
func memTotalBytes() int64 {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
			kb, _ := strconv.ParseInt(f[1], 10, 64)
			return kb << 10
		}
	}
	return 0
}

// lastLines returns the last n lines of text joined with " | ", for short error messages.
func lastLines(text string, n int) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

// ---- Software manager (PHP extensions, Apache modules) -------------------------------

// System PHP (php-*), Remi collections (phpXY-php-*), lsphp (lsphpXY-*) and Apache modules.
var softwarePackageRE = regexp.MustCompile(`^(php-[a-z0-9][a-z0-9-]{0,40}|php(74|8[0-6])-php-[a-z0-9][a-z0-9-]{0,40}|lsphp(74|8[0-6])-[a-z0-9][a-z0-9-]{0,40}|mod_[a-z0-9_]{1,40})$`)

// softwareProtected are packages the panel itself depends on; they cannot be removed here.
var softwareProtected = map[string]bool{
	"php-cli": true, "php-common": true, "php-fpm": true, "php-mysqlnd": true, "php-pdo": true, "php-xml": true, "php-mbstring": true,
	"mod_security": true, "mod_security_crs": true, "mod_ssl": true, "mod_http2": true, "mod_lua": true,
}

// softwareIsProtected also covers the core packages of every Remi and lsphp runtime;
// whole runtimes are removed under PHP stacks instead.
func softwareIsProtected(name string) bool {
	if softwareProtected[name] {
		return true
	}
	rt, ok := phprt.FromPackage(name)
	if !ok || rt.System {
		return false
	}
	for _, core := range []string{"fpm", "cli", "common"} {
		if name == rt.PkgPrefix+core {
			return true
		}
	}
	return false
}

// softwareListed hides development, debug and library-only packages from the catalogue.
func softwareListed(name string) bool {
	if !softwarePackageRE.MatchString(name) {
		return false
	}
	for _, suffix := range []string{"-devel", "-dbg", "-doc", "-diagnostics", "-embedded"} {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	for _, part := range []string{"fedora", "zetacomponents", "theseer", "nikic", "patchwork", "smarty", "maxmind-db-reader"} {
		if strings.Contains(name, part) {
			return false
		}
	}
	return true
}

// rpmNames keeps the listed package names of out, sorted and without duplicates.
func rpmNames(out string) []string {
	names := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		name := strings.TrimSpace(line)
		if softwareListed(name) && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// transactionSections returns every dnf summary header ("Installing:", "Enabling module
// streams:", ...) plus "Replacing" when an install obsoletes another package. Callers
// refuse any header they do not expect, so unknown sections fail closed.
func transactionSections(out string) []string {
	headers := []string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, " \r")
		if strings.HasPrefix(strings.TrimSpace(line), "replacing ") {
			headers = append(headers, "Replacing")
			continue
		}
		if line == "" || !strings.HasSuffix(line, ":") || strings.HasPrefix(line, " ") {
			continue
		}
		headers = append(headers, strings.TrimSuffix(line, ":"))
	}
	return headers
}

// rpmInstalled reports whether exactly this package name is installed (not just provided).
func rpmInstalled(name string) bool {
	out, err := runFor(30*time.Second, "rpm", "-q", "--qf", "%{NAME}", name)
	return err == nil && out == name
}

// softwarePackages lists, installs or removes PHP extension and Apache module packages.
// A change that fails the configuration tests is undone.
func softwarePackages(payload map[string]any) (map[string]any, error) {
	action := str(payload, "action")
	if action == "list" || action == "" {
		// One catalogue per runtime: the system PHP with Apache modules, or one Remi/lsphp version.
		patterns := []string{"php-*", "mod_*"}
		if version := str(payload, "version"); version != "" {
			rt, err := phprt.Get(version, str(payload, "handler"))
			if err != nil {
				return nil, err
			}
			if !rt.System {
				patterns = []string{rt.PkgPrefix + "*"}
			}
		}
		installedOut, _ := runFor(30*time.Second, "rpm", append([]string{"-qa", "--qf", "%{NAME}\n"}, patterns...)...)
		availableOut, err := runFor(180*time.Second, "dnf", append([]string{"-q", "repoquery", "--qf", "%{name}\n"}, patterns...)...)
		if err != nil {
			return nil, fmt.Errorf("read the package catalogue: %s", lastLines(availableOut, 3))
		}
		installed := rpmNames(installedOut)
		protected := []string{}
		for _, name := range append(rpmNames(availableOut), installed...) {
			if softwareIsProtected(name) {
				protected = append(protected, name)
			}
		}
		sort.Strings(protected)
		return map[string]any{"installed": installed, "available": rpmNames(availableOut), "protected": protected}, nil
	}
	name := str(payload, "package")
	if !softwareListed(name) {
		return nil, errors.New("only PHP extension (php-*, phpXY-php-*, lsphpXY-*) and Apache module (mod_*) packages can be managed here")
	}
	if action != "install" && action != "remove" {
		return nil, errors.New("unknown action")
	}
	if action == "remove" && softwareIsProtected(name) {
		return nil, fmt.Errorf("%s is required by the panel", name)
	}
	// dnf remove resolves Provides (php-mysqli -> php-mysqlnd), so require the exact package.
	if action == "remove" && !rpmInstalled(name) {
		return nil, fmt.Errorf("%s is not installed under that name", name)
	}
	// A Remi or lsphp extension belongs to an installed runtime, which is tested and restarted.
	var runtime *phprt.Runtime
	if rt, ok := phprt.FromPackage(name); ok && !rt.System {
		if _, err := phpRuntimeInstalled(rt.Version, rt.Handler); err != nil {
			return nil, err
		}
		runtime = &rt
	}
	serverToolMu.Lock()
	defer serverToolMu.Unlock()
	// A config that is already broken must not be blamed on (and "reverted" from) this package.
	if out, err := runFor(30*time.Second, "httpd", "-t"); err != nil {
		return nil, fmt.Errorf("Apache configuration is already invalid; fix it first: %s", lastLines(out, 3))
	}
	if out, err := runFor(30*time.Second, "php-fpm", "-t"); err != nil {
		return nil, fmt.Errorf("PHP-FPM configuration is already invalid; fix it first: %s", lastLines(out, 3))
	}
	if runtime != nil {
		if err := phpTest(*runtime); err != nil {
			return nil, fmt.Errorf("PHP %s is already failing; fix it first: %w", runtime.Version, err)
		}
	}
	args := []string{"install", name}
	allowed := map[string]bool{"Installing": true, "Installing dependencies": true, "Installing weak dependencies": true}
	if action == "remove" {
		args = []string{"--noautoremove", "remove", name}
		allowed = map[string]bool{"Removing": true}
	}
	// Dry run first: refuse anything beyond adding (or removing) just this package, such as
	// upgrading PHP itself or removing applications that depend on it.
	plan, _ := runFor(120*time.Second, "dnf", append([]string{"--assumeno"}, args...)...)
	if strings.Contains(plan, "Nothing to do") || strings.Contains(plan, "already installed") {
		return nil, fmt.Errorf("%s: nothing to do", name)
	}
	if strings.Contains(plan, "Error:") || strings.Contains(plan, "No match for argument") {
		return nil, fmt.Errorf("dnf: %s", lastLines(plan, 4))
	}
	sections := transactionSections(plan)
	if len(sections) == 0 {
		return nil, fmt.Errorf("dnf: unexpected output: %s", lastLines(plan, 4))
	}
	for _, section := range sections {
		if !allowed[section] {
			return nil, refusedSection(section)
		}
	}
	// Keep the metadata the plan was made with (no refresh), but allow package downloads.
	if out, err := dnfChange(8*time.Minute, append([]string{"-y", "--setopt=metadata_expire=-1"}, args...)...); err != nil {
		return nil, fmt.Errorf("dnf failed: %s", lastLines(out, 4))
	}
	// Undo the whole transaction (dependencies included); services are touched only if the config passes again.
	undo := func() string {
		out, err := dnfChange(8*time.Minute, "-y", "--setopt=metadata_expire=-1", "history", "undo", "last")
		if err != nil {
			return "; undo failed: " + lastLines(out, 2)
		}
		return "; change reverted"
	}
	if out, err := runFor(30*time.Second, "httpd", "-t"); err != nil {
		note := undo()
		if _, err := runFor(30*time.Second, "httpd", "-t"); err == nil {
			_, _ = runFor(60*time.Second, "systemctl", "reload", httpdUnit())
		}
		return nil, fmt.Errorf("Apache rejected the configuration%s: %s", note, lastLines(out, 3))
	}
	if out, err := runFor(30*time.Second, "php-fpm", "-t"); err != nil {
		note := undo() // the running php-fpm keeps serving with its old config meanwhile
		return nil, fmt.Errorf("PHP-FPM rejected the configuration%s: %s", note, lastLines(out, 3))
	}
	if runtime != nil {
		if err := phpTest(*runtime); err != nil {
			note := undo()
			return nil, fmt.Errorf("PHP %s rejected the change%s: %v", runtime.Version, note, err)
		}
		if err := phpRestart(*runtime); err != nil {
			return nil, err
		}
		return map[string]any{"package": name, "action": action, "transaction": sections}, nil
	}
	if strings.HasPrefix(name, "mod_") || action == "remove" {
		if out, err := runFor(60*time.Second, "systemctl", "reload", httpdUnit()); err != nil {
			return nil, fmt.Errorf("reload httpd: %s", out)
		}
	}
	if strings.HasPrefix(name, "php-") {
		if out, err := runFor(60*time.Second, "systemctl", "restart", "php-fpm"); err != nil {
			return nil, fmt.Errorf("restart php-fpm: %s", out)
		}
	}
	return map[string]any{"package": name, "action": action, "transaction": sections}, nil
}
