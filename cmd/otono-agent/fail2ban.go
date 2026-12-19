package main

// Brute-force blocking under firewalld (the default firewall): fail2ban from EPEL watches the
// SSH, FTP and mail logs and bans an address in firewalld after repeated login failures.
// Under CSF, lfd does this instead, so fail2ban is refused there and stopped on Keep CSF.

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const fail2banJail = "/etc/fail2ban/jail.d/otono.local"

var (
	// fail2banMu serialises changes. Status does not take it, so the Firewall page still loads
	// while an install runs.
	fail2banMu   sync.Mutex
	fail2banTask struct {
		sync.Mutex
		busy    bool
		lastErr string
	}
)

// Jails, the files rsyslog writes their failures to on EL10, and the ports a ban closes
// (numbers: the ban action loops over them as firewalld rich rules). sshd's ports come from
// `sshd -T`, so a moved SSH port is covered.
var fail2banJails = []struct{ name, log, ports string }{
	{"sshd", "/var/log/secure", ""},
	{"pure-ftpd", "/var/log/messages", "21"},
	{"dovecot", "/var/log/maillog", "110,995,143,993,587,465,4190"},
	{"postfix-sasl", "/var/log/maillog", "25,465,587,143,993,110,995"},
}

// fail2banOp: {action: status|enable|disable|unban, ignoreIp, ip}.
func fail2banOp(payload map[string]any) (map[string]any, error) {
	switch str(payload, "action") {
	case "", "status":
		return fail2banStatus(), nil
	case "enable":
		// dnf can take minutes, longer than the panel's HTTP write timeout: run it in the
		// background and report it through status.
		ignore := str(payload, "ignoreIp")
		conf, err := fail2banConfig(ignore, sshPorts())
		if err != nil {
			return nil, err
		}
		fail2banTask.Lock()
		if fail2banTask.busy {
			fail2banTask.Unlock()
			return nil, errors.New("fail2ban is already being turned on")
		}
		fail2banTask.busy, fail2banTask.lastErr = true, ""
		fail2banTask.Unlock()
		go func() {
			var err error
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("internal error: %v", r)
				}
				fail2banTask.Lock()
				fail2banTask.busy = false
				if err != nil {
					fail2banTask.lastErr = err.Error()
				}
				fail2banTask.Unlock()
			}()
			fail2banMu.Lock()
			defer fail2banMu.Unlock()
			err = fail2banEnable(conf)
		}()
		return fail2banStatus(), nil
	case "disable":
		fail2banMu.Lock()
		defer fail2banMu.Unlock()
		if out, err := runFor(time.Minute, "systemctl", "disable", "--now", "fail2ban"); err != nil {
			return nil, fmt.Errorf("stop fail2ban: %s", lastLines(out, 2))
		}
	case "unban":
		ip, err := netip.ParseAddr(str(payload, "ip"))
		if err != nil {
			return nil, errors.New("invalid IP address")
		}
		if out, err := runFor(time.Minute, "fail2ban-client", "unban", ip.String()); err != nil {
			return nil, fmt.Errorf("unban: %s", lastLines(out, 2))
		}
	default:
		return nil, errors.New("unknown action")
	}
	return fail2banStatus(), nil
}

// fail2banEnable installs fail2ban if missing (EPEL must already be enabled: the agent does
// not add repositories), writes the panel's jail file, tests it and (re)starts the service.
func fail2banEnable(conf string) error {
	if csfActive() {
		return errors.New("CSF is the firewall; its lfd already blocks login failures")
	}
	if !unitActive("firewalld") {
		return errors.New("firewalld is not running")
	}
	if !packagesInstalled([]string{"fail2ban-server", "fail2ban-firewalld"}) {
		repos, _ := runFor(time.Minute, "dnf", "-q", "repolist", "--enabled")
		if !repoEnabled(repos, "epel") {
			return errors.New("the epel repository is not enabled; enable it (dnf install epel-release) and try again")
		}
		if out, err := runFor(10*time.Minute, "dnf", "-y", "install", "fail2ban-server", "fail2ban-firewalld"); err != nil {
			return fmt.Errorf("install fail2ban: %s", lastLines(out, 3))
		}
	}
	old, readErr := os.ReadFile(fail2banJail)
	if err := writeFileAtomic(fail2banJail, []byte(conf), 0644); err != nil {
		return err
	}
	// A jail file fail2ban cannot read would stop the whole service: test before restarting.
	if out, err := runFor(time.Minute, "fail2ban-client", "-t"); err != nil {
		if readErr == nil { // put the previous file back
			_ = writeFileAtomic(fail2banJail, old, 0644)
		} else {
			_ = os.Remove(fail2banJail)
		}
		return fmt.Errorf("fail2ban rejected the jail file: %s", lastLines(out, 3))
	}
	if out, err := runFor(time.Minute, "systemctl", "enable", "fail2ban"); err != nil {
		return fmt.Errorf("enable fail2ban: %s", lastLines(out, 2))
	}
	// restart, not start: an already running fail2ban must read the new jail file.
	if out, err := runFor(2*time.Minute, "systemctl", "restart", "fail2ban"); err != nil {
		return fmt.Errorf("start fail2ban: %s", lastLines(out, 2))
	}
	return nil
}

// repoEnabled: id is a repository in `dnf repolist --enabled` output.
func repoEnabled(repolist, id string) bool {
	for _, line := range strings.Split(repolist, "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == id {
			return true
		}
	}
	return false
}

// fail2banConfig is the jail file. ignoreIP (the administrator's address when enabling) is
// never banned, so turning this on cannot lock out the person doing it. The ban action is
// the one fail2ban-firewalld sets (firewalld rich rules), which works on the nftables backend.
func fail2banConfig(ignoreIP string, ssh []int) (string, error) {
	ignore := "127.0.0.1/8 ::1"
	if ignoreIP != "" {
		ip, err := netip.ParseAddr(ignoreIP)
		if err != nil || ip.Zone() != "" { // a zone may hold any text, line breaks too
			return "", errors.New("invalid IP address to ignore")
		}
		ignore += " " + ip.Unmap().String()
	}
	sshPortList := []string{}
	for _, p := range ssh {
		sshPortList = append(sshPortList, strconv.Itoa(p))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Written by Otono Panel (Firewall page); changes here are overwritten.\n[DEFAULT]\nignoreip = %s\nbantime = 1h\nfindtime = 10m\nmaxretry = 5\n", ignore)
	for _, j := range fail2banJails {
		ports := j.ports
		if j.name == "sshd" {
			ports = strings.Join(sshPortList, ",")
		}
		// backend per jail: the stock jails set their own (systemd for some on EL), which a
		// [DEFAULT] value would not override; these services log to the rsyslog files.
		fmt.Fprintf(&b, "\n[%s]\nenabled = true\nbackend = auto\nlogpath = %s\nport = %s\n", j.name, j.log, ports)
	}
	return b.String(), nil
}

var (
	f2bBannedRE = regexp.MustCompile(`Currently banned:\s*(\d+)`)
	f2bFailedRE = regexp.MustCompile(`Currently failed:\s*(\d+)`)
	f2bListRE   = regexp.MustCompile(`Banned IP list:[ \t]*(.*)`)
)

// fail2banStatus: installed, running, the background turn-on, and per jail the banned
// addresses. missing lists jails that did not load (running yet not watching that service).
func fail2banStatus() map[string]any {
	fail2banTask.Lock()
	busy, lastErr := fail2banTask.busy, fail2banTask.lastErr
	fail2banTask.Unlock()
	installed := packagesInstalled([]string{"fail2ban-server"})
	running := installed && unitActive("fail2ban")
	jails, missing := []map[string]any{}, []string{}
	if running {
		for _, j := range fail2banJails {
			text, err := runFor(20*time.Second, "fail2ban-client", "status", j.name)
			if err != nil {
				missing = append(missing, j.name)
				continue
			}
			jails = append(jails, fail2banParseJail(j.name, text))
		}
	}
	return map[string]any{"installed": installed, "running": running, "csf": csfActive(), "configured": fileExists(fail2banJail),
		"busy": busy, "error": lastErr, "jails": jails, "missing": missing}
}

// fail2banParseJail reads `fail2ban-client status <jail>` output.
func fail2banParseJail(name, text string) map[string]any {
	jail := map[string]any{"name": name, "banned": 0, "failed": 0, "ips": []string{}}
	if m := f2bBannedRE.FindStringSubmatch(text); m != nil {
		jail["banned"], _ = strconv.Atoi(m[1])
	}
	if m := f2bFailedRE.FindStringSubmatch(text); m != nil {
		jail["failed"], _ = strconv.Atoi(m[1])
	}
	if m := f2bListRE.FindStringSubmatch(text); m != nil {
		ips := []string{}
		for _, f := range strings.Fields(m[1]) {
			if _, err := netip.ParseAddr(f); err == nil {
				ips = append(ips, f)
			}
		}
		jail["ips"] = ips
	}
	return jail
}

// fail2banStopForCSF: CSF stops firewalld, so fail2ban's firewalld bans would only fail.
func fail2banStopForCSF() {
	if packagesInstalled([]string{"fail2ban-server"}) {
		_, _ = runFor(time.Minute, "systemctl", "disable", "--now", "fail2ban")
	}
}
