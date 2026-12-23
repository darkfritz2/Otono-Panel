package main

// Optional mail scanners, server-wide: a spam filter (SpamAssassin through
// spamass-milter) and an antivirus (ClamAV through clamav-milter). Both are off on a
// fresh install; base mail is Postfix, Dovecot, OpenDKIM, SPF/DMARC, RBLs and
// greylisting. Turning a scanner on installs its packages when missing, starts its
// units and adds its milter; off removes the milter and stops and disables the units.
// Packages stay installed. Other milters (OpenDKIM) are never touched.
//
// A change can take minutes (packages, the first signature download, clamd loading
// them), so "set" starts it in the background and "status" reports progress.

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// spamass-milter-postfix: the milter runs as sa-milt and gives the socket to postfix.
	spamMilter       = "unix:/run/spamass-milter/postfix/sock"
	spamSocket       = "/run/spamass-milter/postfix/sock"
	spamLegacyMilter = "unix:/run/spamass-milter/spamass-milter.sock" // root variant of older agents
	clamMilter       = "unix:/run/clamav-milter/clamav-milter.socket"
	clamMilterSock   = "/run/clamav-milter/clamav-milter.socket"
	clamdSock        = "/run/clamd.scan/clamd.sock"
	dkimMilter       = "local:/run/opendkim/opendkim.sock"
	// clamd with the signatures loaded needs about this much memory.
	clamMinAvailableMB = 1400
)

var (
	spamPackages = []string{"spamassassin", "spamass-milter", "spamass-milter-postfix"}
	spamUnits    = []string{"spamassassin", "spamass-milter"}
	clamPackages = []string{"clamd", "clamav-milter", "clamav-freshclam"}
	// clamav-freshclam stays on when the antivirus is off: the account malware scan
	// (clamscan) uses the same signatures.
	clamUnits              = []string{"clamd@scan", "clamav-milter"}
	milterSplit            = regexp.MustCompile(`[\s,]+`)
	scannerInstallSections = map[string]bool{"Installing": true, "Installing dependencies": true, "Installing weak dependencies": true, "Upgrading": true}
)

// milterMu serialises every edit of smtpd_milters and non_smtpd_milters (scanners and DKIM).
var milterMu sync.Mutex

var scannerTask struct {
	sync.Mutex
	busy    bool
	started time.Time
	lastErr string
	lastEnd time.Time
}

// packagesInstalled: every named RPM is installed.
func packagesInstalled(names []string) bool {
	return exec.Command("rpm", append([]string{"-q", "--quiet"}, names...)...).Run() == nil
}

// unitActive: systemd reports the unit as running.
func unitActive(unit string) bool {
	return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
}

// postconfValue is one main.cf setting as Postfix reads it (default included).
func postconfValue(name string) (string, error) {
	out, err := exec.Command("postconf", "-h", name).Output()
	if err != nil {
		return "", fmt.Errorf("postconf %s: %w", name, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// milterList splits a milter setting. Entries with per-milter options ({ ... }) are
// refused: splitting them would corrupt the setting.
func milterList(value string) ([]string, error) {
	if strings.ContainsAny(value, "{}") {
		return nil, errors.New("milter settings with { } options are not managed by the panel; edit them by hand")
	}
	items := []string{}
	for _, item := range milterSplit.Split(value, -1) {
		if item != "" {
			items = append(items, item)
		}
	}
	return items, nil
}

// sameMilter treats unix: and local: as the same socket.
func sameMilter(a, b string) bool {
	norm := func(s string) string { return strings.TrimPrefix(strings.TrimPrefix(s, "unix:"), "local:") }
	return norm(a) == norm(b)
}

// hasMilter reports whether smtpd_milters names the milter's socket.
func hasMilter(milter string) bool {
	value, err := postconfValue("smtpd_milters")
	if err != nil {
		return false
	}
	items, _ := milterList(value)
	for _, item := range items {
		if sameMilter(item, milter) {
			return true
		}
	}
	return false
}

// editMilters changes smtpd_milters and non_smtpd_milters with edit (called per
// setting), runs postfix check and reloads. On failure both settings are put back.
// The caller holds milterMu.
func editMilters(edit func(setting string, items []string) []string) error {
	previous := map[string]string{}
	for _, name := range []string{"smtpd_milters", "non_smtpd_milters"} {
		value, err := postconfValue(name)
		if err != nil {
			return err
		}
		previous[name] = value
	}
	restore := func() {
		for name, value := range previous {
			_ = exec.Command("postconf", "-e", name+"="+value).Run()
		}
		_ = reloadPostfix()
	}
	next := map[string]string{}
	for name, value := range previous {
		items, err := milterList(value)
		if err != nil {
			return err
		}
		next[name] = strings.Join(edit(name, items), ",")
	}
	for name, value := range next {
		if out, err := exec.Command("postconf", "-e", name+"="+value).CombinedOutput(); err != nil {
			restore()
			return fmt.Errorf("postconf %s: %s", name, strings.TrimSpace(string(out)))
		}
	}
	if out, err := exec.Command("postfix", "check").CombinedOutput(); err != nil {
		restore()
		return fmt.Errorf("postfix check: %s", strings.TrimSpace(string(out)))
	}
	if err := reloadPostfix(); err != nil {
		restore()
		return err
	}
	return nil
}

// without returns items less the milters in drop.
func without(items []string, drop ...string) []string {
	kept := []string{}
	for _, item := range items {
		keep := true
		for _, d := range drop {
			if sameMilter(item, d) {
				keep = false
			}
		}
		if keep {
			kept = append(kept, item)
		}
	}
	return kept
}

// setScannerMilter puts a scanner first in smtpd_milters, or takes it out. Scanners
// never go in non_smtpd_milters: locally submitted mail is not scanned.
func setScannerMilter(milter string, on bool, also ...string) error {
	milterMu.Lock()
	defer milterMu.Unlock()
	return editMilters(func(setting string, items []string) []string {
		items = without(items, append([]string{milter}, also...)...)
		if on && setting == "smtpd_milters" {
			items = append([]string{milter}, items...)
		}
		return items
	})
}

// ensureDKIMMilter adds OpenDKIM to both settings (signing local mail too), keeping
// every other milter where it is. Used by mail.dkim.
func ensureDKIMMilter() error {
	milterMu.Lock()
	defer milterMu.Unlock()
	if out, err := exec.Command("postconf", "-e", "milter_default_action=accept").CombinedOutput(); err != nil {
		return fmt.Errorf("postconf: %s", strings.TrimSpace(string(out)))
	}
	return editMilters(func(_ string, items []string) []string {
		items = without(items, "inet:127.0.0.1:8891", dkimMilter)
		return append(items, dkimMilter)
	})
}

// stopUnits stops and disables the units, last first.
func stopUnits(units []string) {
	for i := len(units) - 1; i >= 0; i-- {
		_ = exec.Command("systemctl", "disable", "--now", units[i]).Run()
	}
}

// startUnits enables and restarts, so a config written now takes effect even when
// the unit was already running.
func startUnits(units []string, timeout time.Duration) error {
	for _, unit := range units {
		if out, err := runFor(30*time.Second, "systemctl", "enable", unit); err != nil {
			return fmt.Errorf("enable %s: %s", unit, lastLines(out, 2))
		}
		if out, err := runFor(timeout, "systemctl", "restart", unit); err != nil {
			return fmt.Errorf("start %s: %s", unit, lastLines(out, 2))
		}
	}
	return nil
}

// waitSocket waits for a unix socket to appear.
func waitSocket(path string, wait time.Duration) bool {
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
		if info, err := os.Stat(path); err == nil && info.Mode()&os.ModeSocket != 0 {
			return true
		}
	}
	return false
}

// postfixCanUse checks, as user postfix, that the socket's folders can be traversed
// and the socket written. A milter Postfix cannot reach lets mail through unscanned.
func postfixCanUse(socket string) bool {
	return exec.Command("runuser", "-u", "postfix", "--", "/usr/bin/test", "-w", socket).Run() == nil
}

// waitPostfixCanUse allows for the milter setting the socket's group just after bind.
func waitPostfixCanUse(socket string) bool {
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		if postfixCanUse(socket) {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

// installScanner installs the missing packages. dnfGuarded refuses a transaction that would
// do anything other than install or upgrade.
func installScanner(packages []string) error {
	missing := []string{}
	for _, name := range packages {
		if exec.Command("rpm", "-q", "--quiet", name).Run() != nil {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	_, err := dnfGuarded(5*time.Minute, scannerInstallSections, append([]string{"install"}, missing...)...)
	return err
}

// memAvailableMB: MemAvailable of /proc/meminfo, or -1.
func memAvailableMB() int {
	file, err := os.Open("/proc/meminfo")
	if err != nil {
		return -1
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		f := strings.Fields(scanner.Text())
		if len(f) >= 2 && f[0] == "MemAvailable:" {
			kb, _ := strconv.Atoi(f[1])
			return kb / 1024
		}
	}
	return -1
}

// mailScanners is the mail.scanners op: the status, or switch the spam filter and the
// antivirus on or off in the background.
func mailScanners(payload map[string]any) (map[string]any, error) {
	if action := str(payload, "action"); action == "status" || action == "" {
		return mailScannerStatus(), nil
	}
	spam, spamSet := payload["spam"].(bool)
	av, avSet := payload["antivirus"].(bool)
	if !spamSet && !avSet {
		return nil, errors.New("nothing to change")
	}
	if ((spamSet && spam) || (avSet && av)) && mailScannerEngine() {
		return nil, errors.New("MailScanner scans the mail on this server: the milters stay off while it is on")
	}
	scannerTask.Lock()
	if scannerTask.busy {
		scannerTask.Unlock()
		return nil, errors.New("a mail scanner change is already running")
	}
	scannerTask.busy, scannerTask.started, scannerTask.lastErr = true, time.Now(), ""
	scannerTask.Unlock()
	go func() {
		var err error
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("internal error: %v", r)
				serverToolMu.Unlock()
			}
			scannerTask.Lock()
			scannerTask.busy, scannerTask.lastEnd = false, time.Now()
			if err != nil {
				scannerTask.lastErr = err.Error()
			}
			scannerTask.Unlock()
		}()
		serverToolMu.Lock()
		if ((spamSet && spam) || (avSet && av)) && mailScannerEngine() { // MailScanner may have come on while this waited
			serverToolMu.Unlock()
			err = errors.New("MailScanner scans the mail on this server: the milters stay off while it is on")
			return
		}
		if spamSet {
			if e := setSpamFilter(spam); e != nil {
				err = fmt.Errorf("spam filter: %w", e)
			}
		}
		if err == nil && avSet {
			if e := setAntivirus(av); e != nil {
				err = fmt.Errorf("antivirus: %w", e)
			}
		}
		serverToolMu.Unlock()
	}()
	return mailScannerStatus(), nil
}

// mailScannerStatus: per scanner whether it is installed, running, in Postfix and reachable.
func mailScannerStatus() map[string]any {
	scanner := func(packages, units []string, socket string, milters ...string) map[string]any {
		running := true
		for _, unit := range units {
			if !unitActive(unit) {
				running = false
			}
		}
		on := false
		for _, milter := range milters {
			if hasMilter(milter) {
				on = true
			}
		}
		reachable := socket != "" && postfixCanUse(socket)
		return map[string]any{"installed": packagesInstalled(packages), "running": running, "milter": on, "reachable": reachable, "enabled": on && running && reachable}
	}
	scannerTask.Lock()
	task := map[string]any{"busy": scannerTask.busy, "error": scannerTask.lastErr}
	if !scannerTask.started.IsZero() {
		task["started"] = scannerTask.started.UTC()
	}
	if !scannerTask.lastEnd.IsZero() {
		task["finished"] = scannerTask.lastEnd.UTC()
	}
	scannerTask.Unlock()
	spamSock := spamSocket
	if !fileExists(spamSocket) && hasMilter(spamLegacyMilter) {
		spamSock = "/run/spamass-milter/spamass-milter.sock"
	}
	spamUnitsNow := spamUnits
	if spamSock != spamSocket {
		spamUnitsNow = []string{"spamassassin", "spamass-milter-root"}
	}
	return map[string]any{
		"spam":           scanner(spamPackages[:2], spamUnitsNow, spamSock, spamMilter, spamLegacyMilter),
		"antivirus":      scanner(clamPackages, clamUnits, clamMilterSock, clamMilter),
		"task":           task,
		"memAvailableMb": memAvailableMB(),
	}
}

// legacySpamCleanup removes the root spamass-milter setup of older agents.
func legacySpamCleanup() {
	_ = exec.Command("systemctl", "disable", "--now", "spamass-milter-root").Run()
	_ = os.Remove("/etc/systemd/system/spamass-milter-root.service.d/otono.conf")
	_ = os.Remove("/etc/systemd/system/spamass-milter-root.service.d")
	// Older agents replaced /etc/sysconfig/spamass-milter with these two lines.
	if raw, err := os.ReadFile("/etc/sysconfig/spamass-milter"); err == nil {
		kept := []string{}
		for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
			if line == "SOCKET=/run/spamass-milter/spamass-milter.sock" || line == "SOCKET_OPTIONS=" {
				continue
			}
			kept = append(kept, line)
		}
		_ = writeFileSynced("/etc/sysconfig/spamass-milter", []byte(strings.Join(kept, "\n")+"\n"), 0644)
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
}

// spamExtraFlags makes the milter skip authenticated senders (-a) and mail from
// localhost (-i 127.0.0.1: webmail, scripts and the panel's own reinjection, already
// scanned on the way in), unless the admin set EXTRA_FLAGS. A line this function wrote
// (after its marker comment) is rewritten.
func spamExtraFlags() error {
	const marker = "# Otono Panel: authenticated senders and localhost are not scored"
	path := "/etc/sysconfig/spamass-milter"
	raw, _ := os.ReadFile(path)
	kept := []string{}
	ours := false
	for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		if line == marker {
			ours = true
			continue
		}
		if ours && strings.HasPrefix(line, "EXTRA_FLAGS=") {
			ours = false
			continue
		}
		ours = false
		if strings.HasPrefix(strings.TrimSpace(line), "EXTRA_FLAGS=") {
			return nil
		} // the admin's
		kept = append(kept, line)
	}
	text := strings.TrimLeft(strings.Join(kept, "\n"), "\n")
	if text != "" {
		text += "\n"
	}
	return os.WriteFile(path, []byte(text+marker+"\nEXTRA_FLAGS=\"-a -i 127.0.0.1\"\n"), 0644)
}

// setSpamFilter turns SpamAssassin on or off. The milter goes into Postfix only after its
// socket exists and user postfix can write to it.
func setSpamFilter(on bool) error {
	if !on {
		if err := setScannerMilter(spamMilter, false, spamLegacyMilter); err != nil {
			return err
		}
		stopUnits(spamUnits)
		legacySpamCleanup()
		return nil
	}
	if err := installScanner(spamPackages); err != nil {
		return err
	}
	// The root variant of older agents keeps filtering (it shares spamd) until the new
	// milter is proven and in Postfix; only then is it removed.
	legacy := unitActive("spamass-milter-root")
	fail := func(err error) error {
		if legacy {
			_ = exec.Command("systemctl", "disable", "--now", "spamass-milter").Run()
		} else {
			stopUnits(spamUnits)
		}
		return err
	}
	if err := spamExtraFlags(); err != nil {
		return err
	}
	// spamass-milter needs the _ macro (client name) from Postfix.
	if macros, err := postconfValue("milter_connect_macros"); err == nil && !strings.Contains(" "+macros+" ", " _ ") {
		_ = exec.Command("postconf", "-e", "milter_connect_macros="+macros+" _").Run()
	}
	if err := startUnits(spamUnits, 2*time.Minute); err != nil {
		return fail(err)
	}
	if !waitSocket(spamSocket, 15*time.Second) {
		return fail(errors.New("spamass-milter did not create its socket"))
	}
	if !waitPostfixCanUse(spamSocket) {
		return fail(fmt.Errorf("postfix cannot write %s", spamSocket))
	}
	if err := setScannerMilter(spamMilter, true, spamLegacyMilter); err != nil {
		return fail(err)
	}
	legacySpamCleanup()
	return nil
}

// configLines rewrites a ClamAV config: drops the "Example" guard line and the named
// keys, then appends the wanted values.
func configLines(path string, values [][2]string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	drop := map[string]bool{"example": true}
	for _, kv := range values {
		drop[strings.ToLower(kv[0])] = true
	}
	kept := []string{}
	for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		if line == "# Otono Panel" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 && drop[strings.ToLower(fields[0])] {
			continue
		}
		kept = append(kept, line)
	}
	if len(values) > 0 {
		kept = append(kept, "# Otono Panel")
	}
	for _, kv := range values {
		kept = append(kept, kv[0]+" "+kv[1])
	}
	return os.WriteFile(path, []byte(strings.Join(kept, "\n")+"\n"), 0644)
}

// setAntivirus turns ClamAV on or off, in the same order: units first, Postfix last.
func setAntivirus(on bool) error {
	if !on && msUsesClamd() {
		return errors.New("MailScanner scans with ClamAV and would hold all mail without it: turn off its virus scan first (Server configuration › MailScanner)")
	}
	if !on {
		if err := setScannerMilter(clamMilter, false); err != nil {
			return err
		}
		stopUnits(clamUnits)
		return nil
	}
	if !unitActive("clamd@scan") {
		if mb := memAvailableMB(); mb >= 0 && mb < clamMinAvailableMB {
			return fmt.Errorf("only %d MB of memory available; ClamAV needs about %d MB", mb, clamMinAvailableMB)
		}
	}
	if err := installScanner(clamPackages); err != nil {
		return err
	}
	// AlertExceedsMax stays off: with it clamd calls every mail with a large or deeply packed
	// attachment infected, and the milter below would refuse it. So clamd answers OK for a file
	// it did not unpack to the end, to the malware scan too (docs/MALWARE.md).
	if err := configLines("/etc/clamd.d/scan.conf", [][2]string{{"LocalSocket", clamdSock}, {"LocalSocketGroup", "virusgroup"}, {"LocalSocketMode", "660"}, {"ConcurrentDatabaseReload", "no"}}); err != nil {
		return err
	}
	if err := configLines("/etc/freshclam.conf", nil); err != nil {
		return err
	}
	// OnFail Accept: like an unreachable milter (milter_default_action=accept), a clamd
	// outage lets mail through instead of deferring all of it.
	if err := configLines("/etc/mail/clamav-milter.conf", [][2]string{
		{"MilterSocket", clamMilterSock}, {"MilterSocketMode", "660"},
		{"ClamdSocket", "unix:" + clamdSock}, {"OnInfected", "Reject"}, {"OnFail", "Accept"}, {"AddHeader", "Replace"}, {"LogInfected", "Basic"}, {"LocalNet", "127.0.0.1"},
	}); err != nil {
		return err
	}
	// clamav-milter reaches clamd through virusgroup; Postfix reaches the milter through
	// group clamilt (its socket folder is 0710 clamilt:clamilt; Postfix keeps its
	// supplementary groups, as for OpenDKIM).
	if out, err := exec.Command("usermod", "-aG", "virusgroup", "clamilt").CombinedOutput(); err != nil {
		return fmt.Errorf("usermod clamilt: %s", strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("usermod", "-aG", "clamilt", "postfix").CombinedOutput(); err != nil {
		return fmt.Errorf("usermod postfix: %s", strings.TrimSpace(string(out)))
	}
	// clamd refuses to start without signatures: the first download takes a while.
	haveSigs := false
	for _, name := range []string{"main.cvd", "main.cld"} {
		if fileExists("/var/lib/clamav/" + name) {
			haveSigs = true
		}
	}
	if !haveSigs {
		if out, err := runFor(4*time.Minute, "freshclam", "--quiet"); err != nil {
			return fmt.Errorf("freshclam: %s", lastLines(out, 3))
		}
	}
	_ = exec.Command("systemctl", "enable", "--now", "clamav-freshclam").Run()
	if err := startUnits(clamUnits, 5*time.Minute); err != nil {
		stopUnits(clamUnits)
		return err
	}
	if !waitSocket(clamdSock, 3*time.Minute) {
		stopUnits(clamUnits)
		return errors.New("clamd did not create its socket")
	}
	if !waitSocket(clamMilterSock, 30*time.Second) {
		stopUnits(clamUnits)
		return errors.New("clamav-milter did not create its socket")
	}
	if !waitPostfixCanUse(clamMilterSock) {
		stopUnits(clamUnits)
		return fmt.Errorf("postfix cannot write %s", clamMilterSock)
	}
	if err := setScannerMilter(clamMilter, true); err != nil {
		stopUnits(clamUnits)
		return err
	}
	return nil
}
