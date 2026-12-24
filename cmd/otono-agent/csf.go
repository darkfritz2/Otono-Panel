package main

// Optional CSF firewall (Aetherinox csf-firewall, GPLv3; installed as a separate program,
// none of its code is part of the panel). firewalld stays the default. The administrator
// installs CSF, then switches to it: open ports and IP rules move over, and the switch rolls
// back to firewalld by itself after 5 minutes unless it is confirmed from the panel. The
// way back to firewalld carries ports opened under CSF over again.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	csfBin          = "/usr/sbin/csf"
	csfConf         = "/etc/csf/csf.conf"
	firewallState   = "/etc/otono/firewall" // "csf-pending", "csf" or "firewalld"
	csfRollbackUnit = "otono-csf-rollback"
	csfConfirmAfter = 5 * time.Minute
	csfWorkDir      = "/var/lib/otono/csf-install"
	csfDeadlineFile = "/var/lib/otono/csf-rollback-at"
)

// csfRollbackScript puts firewalld back. It runs from a systemd timer, so it works even if
// the agent or the panel cannot be reached after the switch.
const csfRollbackScript = csfBin + ` -x >/dev/null 2>&1; systemctl disable --now lfd csf >/dev/null 2>&1; systemctl reset-failed lfd csf >/dev/null 2>&1; systemctl unmask firewalld; systemctl enable --now firewalld; rm -f ` + csfDeadlineFile + `; printf 'firewalld\n' > ` + firewallState

var (
	csfRequired = []string{"iptables-nft", "ipset", "perl", "perl-libwww-perl", "perl-LWP-Protocol-https"}
	csfOptional = []string{"perl-IO-Socket-INET6", "perl-Socket6", "perl-IO-Socket-SSL", "perl-Net-SSLeay", "perl-Time-HiRes", "perl-Math-BigInt", "perl-JSON-PP", "bind-utils", "net-tools", "perl-Net-LibIDN2"}
	csfMu       sync.Mutex
	csfTask     struct {
		sync.Mutex
		busy    bool
		action  string
		lastErr string
		notes   []string
		lastEnd time.Time
	}
	csfAlertRE = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)
	richRuleRE = regexp.MustCompile(`^rule family="ipv[46]" source address="([^"]+)" (accept|drop|reject)$`)
)

// csfListRE matches the KEY = "value" line of csf.conf for key.
func csfListRE(key string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^(` + key + `\s*=\s*")([^"]*)(")`)
}

// firewallMode returns the recorded firewall mode (empty before the first switch).
func firewallMode() string {
	raw, _ := os.ReadFile(firewallState)
	return strings.TrimSpace(string(raw))
}

// csfActive reports whether CSF is the firewall, confirmed or still pending.
func csfActive() bool {
	m := firewallMode()
	return (m == "csf" || m == "csf-pending") && fileExists(csfBin)
}

// csfOp: {action: status|check|install|update|enable|confirm|disable}.
func csfOp(payload map[string]any) (map[string]any, error) {
	action := str(payload, "action")
	switch action {
	case "", "status":
		return csfStatus(), nil
	case "check":
		_, _ = csfLatest() // what went wrong is in the status
		return csfStatus(), nil
	case "install", "update", "enable", "disable":
		// lfd mails root when LF_ALERT_TO is empty, and SELinux blocks local delivery to /root/Maildir.
		alertTo := str(payload, "alertTo")
		if !csfAlertRE.MatchString(alertTo) {
			alertTo = ""
		} // a bad stored address must not block the firewall change
		run := map[string]func() ([]string, error){
			"install": func() ([]string, error) { return csfInstall(alertTo) },
			"update":  csfUpdate,
			"enable":  func() ([]string, error) { return csfEnable(alertTo) },
			"disable": csfDisable,
		}[action]
		if err := csfBackground(action, run); err != nil {
			return nil, err
		}
		return csfStatus(), nil
	case "confirm":
		csfMu.Lock()
		defer csfMu.Unlock()
		if err := csfConfirm(); err != nil {
			return nil, err
		}
		return csfStatus(), nil
	}
	return nil, errors.New("unknown action")
}

// csfBackground runs one change of the firewall at a time; the status shows how it ended.
func csfBackground(action string, run func() ([]string, error)) error {
	csfTask.Lock()
	defer csfTask.Unlock()
	if csfTask.busy {
		return errors.New("a firewall change is already running")
	}
	csfTask.busy, csfTask.action, csfTask.lastErr, csfTask.notes = true, action, "", nil
	go func() {
		var notes []string
		var err error
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("internal error: %v", r)
			}
			csfTask.Lock()
			csfTask.busy, csfTask.lastEnd, csfTask.notes = false, time.Now(), notes
			if err != nil {
				csfTask.lastErr = err.Error()
			}
			csfTask.Unlock()
		}()
		csfMu.Lock()
		defer csfMu.Unlock()
		notes, err = run()
	}()
	return nil
}

// csfStatus reports the install state, the mode, the running units and the last background task.
func csfStatus() map[string]any {
	csfTask.Lock()
	task := map[string]any{"busy": csfTask.busy, "action": csfTask.action, "error": csfTask.lastErr, "notes": csfTask.notes}
	if !csfTask.lastEnd.IsZero() {
		task["finished"] = csfTask.lastEnd.UTC()
	}
	csfTask.Unlock()
	mode := firewallMode()
	if mode == "" {
		mode = "firewalld"
	}
	installed := csfInstalledVersion()
	latest, latestErr := csfLatestSeen()
	out := map[string]any{"installed": fileExists(csfBin), "mode": mode, "version": installed, "latest": latest, "latestError": latestErr,
		"updateAvailable": installed != "" && latest != "" && csfNewer(latest, installed), "task": task,
		"csfRunning": unitActive("csf"), "lfdRunning": unitActive("lfd"), "firewalldRunning": unitActive("firewalld"),
		"pending": mode == "csf-pending", "kernelReady": csfKernelReady()}
	if raw, err := os.ReadFile(csfConf); err == nil {
		for _, key := range []string{"TCP_IN", "UDP_IN", "TESTING"} {
			if m := csfListRE(key).FindStringSubmatch(string(raw)); m != nil {
				out[strings.ToLower(key)] = m[2]
			}
		}
		// Settings that CSF's own page can change and the panel would rather see otherwise.
		warnings := []string{}
		for key, why := range map[string]string{
			"AUTO_UPDATES": "AUTO_UPDATES is on: CSF updates itself, without the signature check of the panel's Update button.",
			"UI":           "UI is on: CSF's own web server answers on its own port, with a password of its own.",
		} {
			if m := csfListRE(key).FindStringSubmatch(string(raw)); m != nil && m[2] == "1" {
				warnings = append(warnings, why)
			}
		}
		if m := csfListRE("RESTRICT_UI").FindStringSubmatch(string(raw)); m != nil && m[2] == "0" {
			warnings = append(warnings, "RESTRICT_UI is off: CSF's page can change the programs CSF runs as root.")
		}
		sort.Strings(warnings)
		out["warnings"] = warnings
	}
	if at, err := os.ReadFile(csfDeadlineFile); err == nil && mode == "csf-pending" {
		out["rollbackAt"] = strings.TrimSpace(string(at))
	}
	return out
}

// csfKernelReady: CSF needs the iptables compatibility modules (kernel-modules-extra on EL10).
func csfKernelReady() bool {
	for _, m := range []string{"nft_compat", "xt_multiport", "xt_conntrack", "xt_LOG", "xt_limit"} {
		if err := exec.Command("modprobe", "-n", m).Run(); err != nil {
			return false
		}
	}
	return true
}

// csfInstall installs the newest CSF release with TESTING on, then puts firewalld back:
// CSF stays off until the administrator switches.
func csfInstall(alertTo string) ([]string, error) {
	var notes []string
	if fileExists(csfBin) {
		return nil, errors.New("CSF is already installed")
	}
	if !csfKernelReady() {
		kernel, _ := exec.Command("uname", "-r").Output()
		_, _ = dnfChange(10*time.Minute, "-y", "install", "kernel-modules-extra-"+strings.TrimSpace(string(kernel)))
		if !csfKernelReady() {
			return notes, fmt.Errorf("the running kernel %s has no iptables compatibility modules (package kernel-modules-extra). Install the latest kernel and kernel-modules-extra, reboot into it, then install CSF again", strings.TrimSpace(string(kernel)))
		}
	}
	if out, err := dnfChange(10*time.Minute, append([]string{"-y", "install"}, csfRequired...)...); err != nil {
		return nil, fmt.Errorf("install %s: %s", strings.Join(csfRequired, " "), lastLines(out, 3))
	}
	for _, p := range csfOptional {
		if _, err := dnfChange(5*time.Minute, "-y", "install", p); err != nil {
			notes = append(notes, p+" not available (optional)")
		}
	}
	version, err := csfLatest()
	if err != nil {
		return notes, err
	}
	dir, err := csfFetch(version)
	if err != nil {
		return notes, err
	}
	defer os.RemoveAll(csfWorkDir)
	err = csfRunInstaller(dir)
	if e := csfStandDown(); e != nil {
		return notes, e
	}
	if err != nil {
		return notes, err
	}
	if err := csfSetValues(map[string]string{"TESTING": "1", "TESTING_INTERVAL": "15", "AUTO_UPDATES": "0",
		// Outgoing traffic stays open, as under firewalld: backups, webhooks and mail must keep working.
		"TCP_OUT": "1:65535", "UDP_OUT": "1:65535", "TCP6_OUT": "1:65535", "UDP6_OUT": "1:65535", "LF_ALERT_TO": alertTo}); err != nil {
		return notes, err
	}
	return append(notes, "CSF "+version+" installed; firewalld is still the firewall"), nil
}

// csfSetValues sets KEY = "value" lines in csf.conf.
func csfSetValues(values map[string]string) error {
	raw, err := os.ReadFile(csfConf)
	if err != nil {
		return err
	}
	conf := string(raw)
	for key, value := range values {
		re := csfListRE(key)
		if !re.MatchString(conf) {
			return fmt.Errorf("csf.conf has no %s line", key)
		}
		line := key + ` = "` + value + `"`
		conf = re.ReplaceAllStringFunc(conf, func(string) string { return line })
	}
	return writeKeepingOwner(csfConf, []byte(conf))
}

// portSpec is a firewalld port: "80"/"tcp" or "30000-35000"/"udp".
type portSpec struct{ port, proto string }

// firewalldOpenPorts lists the ports firewalld lets in, from the default and every active zone.
func firewalldOpenPorts() ([]portSpec, []string) {
	zones := map[string]bool{}
	if z, err := exec.Command("firewall-cmd", "--get-default-zone").Output(); err == nil {
		zones[strings.TrimSpace(string(z))] = true
	}
	if out, err := exec.Command("firewall-cmd", "--get-active-zones").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
				zones[strings.Fields(line)[0]] = true
			}
		}
	}
	var ports []portSpec
	var rich []string
	add := func(fields []string) {
		for _, f := range fields {
			p, proto, ok := strings.Cut(f, "/")
			if ok && (proto == "tcp" || proto == "udp") {
				ports = append(ports, portSpec{p, proto})
			}
		}
	}
	// A service may only include others (smtp-submission includes submission), so follow includes.
	seen := map[string]bool{}
	var addService func(svc string)
	addService = func(svc string) {
		if seen[svc] {
			return
		}
		seen[svc] = true
		info, _ := exec.Command("firewall-cmd", "--info-service="+svc).Output()
		for _, line := range strings.Split(string(info), "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "ports:") {
				add(strings.Fields(strings.TrimPrefix(l, "ports:")))
			}
			if strings.HasPrefix(l, "includes:") {
				for _, inc := range strings.Fields(strings.TrimPrefix(l, "includes:")) {
					addService(inc)
				}
			}
		}
	}
	for zone := range zones {
		if zone == "" {
			continue
		}
		if out, err := exec.Command("firewall-cmd", "--zone="+zone, "--list-ports").Output(); err == nil {
			add(strings.Fields(string(out)))
		}
		if out, err := exec.Command("firewall-cmd", "--zone="+zone, "--list-services").Output(); err == nil {
			for _, svc := range strings.Fields(string(out)) {
				addService(svc)
			}
		}
		if out, err := exec.Command("firewall-cmd", "--zone="+zone, "--list-rich-rules").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if strings.TrimSpace(line) != "" {
					rich = append(rich, strings.TrimSpace(line))
				}
			}
		}
	}
	return ports, rich
}

// csfJoin renders a port set as a sorted, comma separated CSF list.
func csfJoin(set map[string]bool) string {
	list := make([]string, 0, len(set))
	for p := range set {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool {
		a, _ := strconv.Atoi(strings.SplitN(list[i], ":", 2)[0])
		b, _ := strconv.Atoi(strings.SplitN(list[j], ":", 2)[0])
		return a < b
	})
	return strings.Join(list, ",")
}

// csfEnable switches from firewalld to CSF: it copies the open ports and the simple IP
// rules, schedules the rollback, then starts CSF.
func csfEnable(alertTo string) ([]string, error) {
	if !fileExists(csfBin) {
		return nil, errors.New("install CSF first")
	}
	if csfActive() {
		return nil, errors.New("CSF is already the firewall")
	}
	if !unitActive("firewalld") {
		return nil, errors.New("firewalld is not running, so its rules cannot be carried over")
	}
	var notes []string
	ports, rich := firewalldOpenPorts()
	tcp, udp := map[string]bool{}, map[string]bool{}
	for _, p := range ports {
		port := strings.ReplaceAll(p.port, "-", ":")
		if p.proto == "tcp" {
			tcp[port] = true
		} else {
			udp[port] = true
		}
	}
	for _, p := range sshPorts() {
		tcp[strconv.Itoa(p)] = true
	} // never closed by the switch
	if len(tcp) < 2 {
		return nil, errors.New("firewalld lists almost no open ports; refusing to switch")
	}
	tcp["25"] = true // see csfKeepSMTP; after the check above, which counts what firewalld lists
	if err := csfSetValues(map[string]string{"TCP_IN": csfJoin(tcp), "TCP6_IN": csfJoin(tcp), "UDP_IN": csfJoin(udp), "UDP6_IN": csfJoin(udp), "TESTING": "1", "LF_ALERT_TO": alertTo}); err != nil {
		return nil, err
	}
	notes = append(notes, "TCP in: "+csfJoin(tcp), "UDP in: "+csfJoin(udp))
	if alertTo == "" {
		notes = append(notes, "No alert address is set, so lfd alerts go to root. Set one under Monitoring or on your admin profile.")
	}
	// Simple source rules carry over; anything else is listed for the administrator.
	var allow, deny []string
	for _, r := range rich {
		if isNode() && strings.Contains(r, `port port="7443"`) {
			if !csfIsPanelRule(r) { // the panel's way in comes from csfAllowPanel
				notes = append(notes, "not carried over: "+r)
			}
			continue
		}
		m := richRuleRE.FindStringSubmatch(r)
		valid := m != nil
		if valid {
			_, e1 := netip.ParsePrefix(m[1])
			_, e2 := netip.ParseAddr(m[1])
			valid = e1 == nil || e2 == nil
		}
		if !valid {
			notes = append(notes, "not carried over: "+r)
			continue
		}
		if m[2] == "accept" {
			allow = append(allow, m[1]+" # otono: from firewalld")
		} else {
			deny = append(deny, m[1]+" # otono: from firewalld")
		}
	}
	if err := csfPanelCheck(); err != nil {
		return notes, err
	}
	for file, lines := range map[string][]string{"/etc/csf/csf.allow": allow, "/etc/csf/csf.deny": deny} {
		raw, err := os.ReadFile(file)
		if err != nil {
			return notes, err
		}
		kept := []string{}
		for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
			if !strings.Contains(line, "# otono: from firewalld") {
				kept = append(kept, line)
			} // from an earlier switch
		}
		if err := writeKeepingOwner(file, []byte(strings.Join(append(kept, lines...), "\n")+"\n")); err != nil {
			return notes, err
		}
	}
	if _, err := csfAllowPanel(); err != nil {
		return notes, err
	}
	raw, err := os.ReadFile(csfPignore)
	if err != nil {
		return notes, err
	}
	if text := csfIgnoreServices(string(raw)); text != string(raw) {
		if err := writeKeepingOwner(csfPignore, []byte(text)); err != nil {
			return notes, err
		}
	}
	// The safety rollback first: if the switch locks the administrator out, firewalld returns.
	_, _ = runFor(30*time.Second, "systemctl", "stop", csfRollbackUnit+".timer")
	_, _ = runFor(30*time.Second, "systemctl", "reset-failed", csfRollbackUnit+".service")
	if out, err := runFor(30*time.Second, "systemd-run", "--unit="+csfRollbackUnit, "--on-active="+strconv.Itoa(int(csfConfirmAfter.Seconds())), "--description=Otono Panel: back to firewalld unless CSF is confirmed", "/bin/sh", "-c", csfRollbackScript); err != nil {
		return notes, fmt.Errorf("schedule the safety rollback: %s", lastLines(out, 2))
	}
	_ = os.WriteFile(csfDeadlineFile, []byte(time.Now().Add(csfConfirmAfter).UTC().Format(time.RFC3339)+"\n"), 0600)
	if err := writeFileAtomic(firewallState, []byte("csf-pending\n"), 0600); err != nil {
		return notes, err
	}
	_ = os.Remove("/etc/csf/csf.error")
	_ = os.Remove("/etc/csf/csf.disable") // left by "csf -x" of an earlier rollback: CSF would load no rules
	_, _ = runFor(time.Minute, "systemctl", "stop", "firewalld")
	out, err := runFor(2*time.Minute, "systemctl", "start", "csf")
	if err == nil && !csfRulesLoaded() {
		err = errors.New("no CSF rules are loaded")
	}
	if err != nil {
		_, _ = runFor(30*time.Second, "systemctl", "stop", csfRollbackUnit+".timer")
		_, _ = runFor(2*time.Minute, "/bin/sh", "-c", csfRollbackScript)
		return notes, fmt.Errorf("CSF did not start, firewalld is back: %s", lastLines(out, 3))
	}
	return append(notes, "CSF is active. Confirm within 5 minutes or firewalld comes back by itself."), nil
}

const csfPignore = "/etc/csf/csf.pignore"

// csfServices are the programs of the panel's own services that run as a user of their own. lfd mails
// about each such process that runs long or takes much memory, and its list for a server without cPanel
// lacks these. A customer's PHP is left out on purpose.
var csfServices = []string{
	"exe:/usr/libexec/mariadbd", "exe:/usr/sbin/httpd", "exe:/usr/sbin/nginx", "exe:/usr/sbin/opendkim",
	"exe:/usr/sbin/clamd", "exe:/usr/bin/redis-server", "exe:/usr/bin/valkey-server",
	`pexe:^/usr/libexec/dovecot/[^/]+$`, `pexe:^/usr/libexec/postfix/[^/]+$`, `pexe:^/usr/local/lsws/bin/(litespeed|lshttpd|openlitespeed)(\.[0-9.]+)?$`,
}

// csfIgnoreServices adds the lines of csfServices that csf.pignore lacks.
func csfIgnoreServices(text string) string {
	have := strings.Split(text, "\n")
	for _, line := range csfServices {
		if !slices.Contains(have, line) {
			text = strings.TrimRight(text, "\n") + "\n" + line + "\n"
		}
	}
	return text
}

// csfConfirm makes the switch permanent: TESTING off, rollback timer stopped.
func csfConfirm() error {
	if firewallMode() != "csf-pending" {
		return errors.New("there is no CSF switch to confirm")
	}
	if !unitActive(csfRollbackUnit + ".timer") {
		return errors.New("the confirmation time is over; firewalld is back")
	}
	// Reload with TESTING off and check the rules before the rollback timer is stopped.
	if err := csfSetValues(map[string]string{"TESTING": "0"}); err != nil {
		return err
	}
	if err := csfReload(); err != nil {
		_ = csfSetValues(map[string]string{"TESTING": "1"})
		return fmt.Errorf("CSF reload failed, the rollback stays scheduled: %w", err)
	}
	if out, err := runFor(30*time.Second, "systemctl", "stop", csfRollbackUnit+".timer"); err != nil {
		return fmt.Errorf("stop the rollback timer: %s", lastLines(out, 2))
	}
	_ = os.Remove(csfDeadlineFile)
	if err := writeFileAtomic(firewallState, []byte("csf\n"), 0600); err != nil {
		return err
	}
	_, _ = runFor(time.Minute, "systemctl", "disable", "firewalld")
	_, _ = runFor(time.Minute, "systemctl", "enable", "csf", "lfd")
	fail2banStopForCSF() // lfd takes over; fail2ban bans through firewalld, which is now off
	return nil
}

// csfRulesLoaded checks the live ruleset, not an exit code.
func csfRulesLoaded() bool {
	out, err := runFor(30*time.Second, "iptables", "-S")
	if err != nil || !strings.Contains(out, "-N ALLOWIN") || !strings.Contains(out, "-N LOCALINPUT") {
		return false
	}
	// csf only warns about a rule that iptables refused: look for the two that keep us in.
	if raw, err := os.ReadFile(csfConf); err == nil {
		if m := csfListRE("TCP_IN").FindStringSubmatch(string(raw)); m != nil {
			for _, port := range append(sshPorts(), panelPortEnv()) {
				if csfPortOpen(m[2], port) && !csfRuleOpen(out, port) {
					return false
				}
			}
		}
	}
	return csfPanelLive(out)
}

// csfPanelLive reports whether the live rules let the panel in to a server of it. rules is what
// "iptables -S" printed.
func csfPanelLive(rules string) bool {
	rules6, asked := "", false
	for _, ip := range csfPanelAddresses() {
		list := rules
		if ip.Is6() {
			if !asked {
				asked = true
				raw, _ := os.ReadFile(csfConf)
				if m := csfListRE("IPV6").FindStringSubmatch(string(raw)); m == nil || m[2] != "1" {
					rules6 = "" // CSF leaves IPv6 alone
				} else {
					out, err := runFor(30*time.Second, "ip6tables", "-S")
					if err != nil {
						return false
					}
					rules6 = out
				}
			}
			if list = rules6; list == "" {
				continue
			}
		}
		if !csfPanelAllowed(list, ip) {
			return false
		}
	}
	return true
}

var csfRuleSourceRE = regexp.MustCompile(`source address="([^"]+)"`)

// csfIsPanelRule reports whether a firewalld rule lets this server's panel in, and nobody else.
func csfIsPanelRule(rule string) bool {
	m := csfRuleSourceRE.FindStringSubmatch(rule)
	if m == nil {
		return false
	}
	ip, err := netip.ParseAddr(m[1])
	if err != nil {
		prefix, err := netip.ParsePrefix(m[1])
		if err != nil || !prefix.IsSingleIP() {
			return false
		}
		ip = prefix.Addr()
	}
	return slices.Contains(csfPanelAddresses(), ip.Unmap())
}

// csfPanelFile holds the addresses this server's panel calls from; join.sh leaves it.
var csfPanelFile = "/etc/otono/agent-tls/panel-addresses"

// csfPanelMark ends the lines of csfAllowPanel.
const csfPanelMark = " # otono: the panel, do not remove"

// csfPanelAddresses is empty on the panel's own server.
func csfPanelAddresses() []netip.Addr {
	if !isNode() {
		return nil
	}
	raw, _ := os.ReadFile(csfPanelFile)
	var out []netip.Addr
	for _, line := range strings.Fields(string(raw)) {
		if ip, err := netip.ParseAddr(line); err == nil && ip.Zone() == "" {
			out = append(out, ip.Unmap())
		}
	}
	return out
}

// csfPanelCheck refuses CSF where it would cut this server off from its panel.
func csfPanelCheck() error {
	if isNode() && len(csfPanelAddresses()) == 0 {
		return errors.New("the address of the panel is not known here (" + csfPanelFile + "), and CSF would shut it out")
	}
	return nil
}

// csfAllowPanel keeps the agent's port open for the panel, and lfd from blocking the panel. It
// reports whether a list changed; the caller loads the rules.
func csfAllowPanel() (changed bool, err error) {
	ips := csfPanelAddresses()
	if len(ips) == 0 {
		return false, nil
	}
	for file, format := range map[string]string{"/etc/csf/csf.allow": "tcp|in|d=7443|s=%s", "/etc/csf/csf.ignore": "%s"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			return changed, err
		}
		if text := csfPanelLines(string(raw), format, ips); text != string(raw) {
			if err := writeKeepingOwner(file, []byte(text)); err != nil {
				return changed, err
			}
			changed = true
		}
	}
	return changed, nil
}

// csfPanelLines is a CSF list with the panel's lines as they must be.
func csfPanelLines(list, format string, ips []netip.Addr) string {
	want := ""
	for _, ip := range ips {
		want += fmt.Sprintf(format, ip) + csfPanelMark + "\n"
	}
	kept, had := "", ""
	for _, line := range strings.SplitAfter(list, "\n") {
		if strings.HasSuffix(strings.TrimRight(line, "\r\n"), csfPanelMark) {
			had += line
		} else {
			kept += line
		}
	}
	if had == want {
		return list
	}
	if kept != "" && !strings.HasSuffix(kept, "\n") {
		kept += "\n"
	}
	return kept + want
}

// csfPanelAllowed reports whether the live rules let ip in on the agent's port.
func csfPanelAllowed(rules string, ip netip.Addr) bool {
	for _, line := range strings.Split(rules, "\n") {
		if strings.HasPrefix(line, fmt.Sprintf("-A ALLOWIN -s %s/%d ", ip, ip.BitLen())) && strings.Contains(line, " --dport 7443 ") && strings.HasSuffix(line, " -j ACCEPT") {
			return true
		}
	}
	return false
}

var csfInputRE = regexp.MustCompile(`(?m)^-A INPUT .*-p tcp .*--dport (\d+(?::\d+)?) .*-j ACCEPT$`)

// csfRuleOpen reports whether the live rules let new connections to a TCP port in from anywhere.
func csfRuleOpen(rules string, port int) bool {
	for _, m := range csfInputRE.FindAllStringSubmatch(rules, -1) {
		if !strings.Contains(m[0], " -s ") && csfPortOpen(m[1], port) {
			return true
		}
	}
	return false
}

// csfDisable goes back to firewalld and opens there the ports that were opened under CSF.
func csfDisable() ([]string, error) {
	if !csfActive() {
		return nil, errors.New("CSF is not the firewall")
	}
	raw, _ := os.ReadFile(csfConf)
	_, _ = runFor(30*time.Second, "systemctl", "stop", csfRollbackUnit+".timer")
	if out, err := runFor(2*time.Minute, "/bin/sh", "-c", csfRollbackScript); err != nil {
		return nil, fmt.Errorf("back to firewalld: %s", lastLines(out, 3))
	}
	if !unitActive("firewalld") {
		return nil, errors.New("firewalld did not start")
	}
	// Ports opened while CSF was the firewall are opened in firewalld too.
	open, _ := firewalldOpenPorts()
	have := map[string]bool{}
	for _, p := range open {
		have[p.port+"/"+p.proto] = true
	}
	var notes []string
	for _, key := range []string{"TCP_IN", "UDP_IN"} {
		proto := strings.ToLower(strings.TrimSuffix(key, "_IN"))
		m := csfListRE(key).FindStringSubmatch(string(raw))
		if m == nil {
			continue
		}
		for _, p := range strings.Split(m[2], ",") {
			p = strings.ReplaceAll(strings.TrimSpace(p), ":", "-")
			if p == "" || have[p+"/"+proto] {
				continue
			}
			if out, err := runFor(30*time.Second, "firewall-cmd", "--permanent", "--add-port="+p+"/"+proto); err != nil {
				notes = append(notes, "could not open "+p+"/"+proto+": "+lastLines(out, 1))
				continue
			}
			notes = append(notes, "opened "+p+"/"+proto+" in firewalld")
		}
	}
	_, _ = runFor(time.Minute, "firewall-cmd", "--reload")
	go mailBansReapply()
	return append(notes, "firewalld is the firewall again; CSF stays installed but off. The CSF allow and deny lists were not carried over."), nil
}

// csfRecover runs at agent start: a switch that was never confirmed and whose timer is gone
// (for example after a reboot) goes back to firewalld.
func csfRecover() {
	csfMu.Lock()
	defer csfMu.Unlock()
	csfLabelFiles() // earlier installs left labels that crond and mandb may not read
	// The agent stopped in the middle of CSF's installer, which turns firewalld off on its way.
	_ = os.Remove(csfUndoFile + ".new")
	if fileExists(csfUndoFile) {
		if err := csfPutBack(); err != nil {
			log.Printf("csf: undo the interrupted update: %v", err)
		}
	} else if fileExists(csfWorkDir) && !csfActive() {
		if err := csfStandDown(); err != nil {
			log.Printf("csf: undo the interrupted install: %v", err)
		}
	}
	_ = os.RemoveAll(csfWorkDir)
	if firewallMode() == "csf-pending" && !unitActive(csfRollbackUnit+".timer") {
		_, _ = runFor(2*time.Minute, "/bin/sh", "-c", csfRollbackScript)
	}
}

// firewallOpen opens or closes one port ("3306/tcp") on whichever firewall is active.
func firewallOpen(spec string, open bool) error {
	port, proto, ok := strings.Cut(spec, "/")
	if !ok || (proto != "tcp" && proto != "udp") || !firewallPortRE.MatchString(spec) {
		return fmt.Errorf("invalid port %q", spec)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid port %q", spec)
	}
	if csfActive() {
		if spec == "25/tcp" && !open {
			return errors.New("port 25 stays open under CSF: without it no other server can deliver mail here")
		}
		csfMu.Lock()
		defer csfMu.Unlock()
		raw, err := os.ReadFile(csfConf)
		if err != nil {
			return err
		}
		conf := string(raw)
		for _, key := range []string{strings.ToUpper(proto) + "_IN", strings.ToUpper(proto) + "6_IN"} {
			re := csfListRE(key)
			m := re.FindStringSubmatch(conf)
			if m == nil {
				return fmt.Errorf("csf.conf has no %s line", key)
			}
			set := map[string]bool{}
			for _, p := range strings.Split(m[2], ",") {
				if p = strings.TrimSpace(p); p != "" {
					set[p] = true
				}
			}
			if open {
				set[port] = true
			} else {
				delete(set, port)
			}
			line := key + ` = "` + csfJoin(set) + `"`
			conf = re.ReplaceAllStringFunc(conf, func(string) string { return line })
		}
		if err := writeKeepingOwner(csfConf, []byte(conf)); err != nil {
			return err
		}
		if out, err := runFor(2*time.Minute, csfBin, "-r"); err != nil {
			return fmt.Errorf("csf -r: %s", lastLines(out, 2))
		}
		return nil
	}
	flag := "--add-port="
	if !open {
		flag = "--remove-port="
	}
	if out, err := exec.Command("firewall-cmd", "--permanent", flag+spec).CombinedOutput(); err != nil {
		return fmt.Errorf("firewalld: %s", strings.TrimSpace(string(out)))
	}
	_ = exec.Command("firewall-cmd", "--reload").Run()
	go mailBansReapply()
	return nil
}

// csfWatch runs csfRecover once and csfKeepSMTP from then on.
func csfWatch() {
	csfRecover()
	csfKeepSMTP()
	for range time.Tick(10 * time.Minute) {
		csfKeepSMTP()
	}
}

// csfPanelLoaded is when csfKeepSMTP last loaded the rules only for the panel's way in; csfMu guards it.
var csfPanelLoaded time.Time

// csfKeepSMTP opens port 25 again when csf.conf lost it: with it closed, mail from other servers
// stops without any error here. On a server of a panel it also puts back the panel's way in
// (csfAllowPanel). csfWatch and each request to CSF's own page call it.
func csfKeepSMTP() {
	csfMu.Lock()
	defer csfMu.Unlock()
	// Not while CSF loads its rules at boot, nor when somebody turned it off ("csf -x").
	if !csfActive() || !unitActive("csf") || fileExists("/etc/csf/csf.disable") {
		return
	}
	changed, err := csfAllowPanel()
	if err != nil {
		log.Printf("csf: keep the panel's way in: %v", err)
	}
	if !changed && len(csfPanelAddresses()) > 0 && time.Since(csfPanelLoaded) > time.Hour {
		// In the lists, but a reload that failed may have left it out of the live rules. At most once an
		// hour: a rule that iptables refuses each time must not reload the firewall all day.
		if out, err := runFor(30*time.Second, "iptables", "-S"); err == nil && !csfPanelLive(out) {
			changed, csfPanelLoaded = true, time.Now()
		}
	}
	if changed {
		log.Print("csf: the panel was missing in CSF's rules and is allowed again")
		if err := csfReload(); err != nil {
			log.Printf("csf: load the panel's way in: %v", err)
		}
	}
	raw, err := os.ReadFile(csfConf)
	if err != nil || !csfLacksSMTP(string(raw)) {
		return
	}
	if err := csfAddTCP(raw, "25"); err != nil {
		log.Printf("csf: open port 25: %v", err) // the next round tries again
		return
	}
	log.Print("csf: port 25 was missing in csf.conf and is open again")
}

// csfOpenTCP opens TCP ports and ranges ("30000:30100") for everybody, IPv4 and IPv6, with one reload.
func csfOpenTCP(ports ...string) error {
	csfMu.Lock()
	defer csfMu.Unlock()
	raw, err := os.ReadFile(csfConf)
	if err != nil {
		return err
	}
	return csfAddTCP(raw, ports...)
}

// csfAddTCP adds ports to both TCP lists of csf.conf, whose content is raw, and loads the rules.
// After an error the settings that worked are back. The caller holds csfMu.
func csfAddTCP(raw []byte, ports ...string) error {
	lists := map[string]string{}
	for _, key := range []string{"TCP_IN", "TCP6_IN"} {
		m := csfListRE(key).FindStringSubmatch(string(raw))
		if m == nil {
			return fmt.Errorf("csf.conf has no %s line", key)
		}
		lists[key] = csfAddPorts(m[2], ports...)
	}
	err := csfSetValues(lists)
	written, _ := os.ReadFile(csfConf)
	if err == nil {
		err = csfReload()
	}
	if err != nil {
		// Not over what somebody saved on CSF's own page meanwhile: the page does not take csfMu.
		if now, e := os.ReadFile(csfConf); e != nil || !bytes.Equal(now, written) {
			return err
		}
		_ = writeKeepingOwner(csfConf, raw)
		_ = csfReload()
	}
	return err
}

// csfAddPorts adds ports to a TCP_IN-style list.
func csfAddPorts(list string, ports ...string) string {
	set := map[string]bool{}
	for _, p := range ports {
		set[p] = true
	}
	for _, p := range strings.Split(list, ",") {
		if p = strings.TrimSpace(p); p != "" {
			set[p] = true
		}
	}
	return csfJoin(set)
}

// csfLacksSMTP reports whether the IPv4 or the IPv6 list of a csf.conf leaves port 25 out.
func csfLacksSMTP(conf string) bool {
	for _, key := range []string{"TCP_IN", "TCP6_IN"} {
		if m := csfListRE(key).FindStringSubmatch(conf); m != nil && !csfPortOpen(m[2], 25) {
			return true
		}
	}
	return false
}

// csfHash names a version of a file, so a change can tell whether it saw the latest one.
func csfHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// csfPortOpen reports whether a TCP_IN-style list (22,80,30000:35000) covers port.
func csfPortOpen(list string, port int) bool {
	for _, p := range strings.Split(list, ",") {
		if firewallCovers(strings.ReplaceAll(strings.TrimSpace(p), ":", "-"), []int{port}) {
			return true
		}
	}
	return false
}
