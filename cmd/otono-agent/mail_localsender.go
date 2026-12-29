package main

// Which program on this server sent a mail over SMTP without signing in (127.0.0.1:25). Such a mail can
// name any sender, so its address proves nothing. Postfix asks this policy service at DATA, while the
// program's connection is still open: the kernel knows whose socket that is. The answer writes a
// line into the mail log, which delivery tracking reads (mail_tracking.go). Mail of a panel account also
// counts against its hourly limit, and over it is refused (mail_sendlimit.go); a sender that cannot be
// told is let through.

import (
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Five tries two seconds apart: Postfix waits out a restart of the agent (an update) instead of
// letting the mail through unasked after one second.
// shortcut: with the agent down for longer the mail still passes unasked (default_action); a
// refusal there would turn away all mail, also from other servers, for as long as it is down.
const localSenderPolicy = "check_policy_service { inet:" + sendLimitAddr + ", policy_context=local, timeout=5s, try_limit=5, retry_delay=2s, default_action=DUNNO }"

// localPolicyRE finds the question as an earlier version wrote it.
var localPolicyRE = regexp.MustCompile(`check_policy_service \{[^{}]*policy_context=local[^{}]*\}`)

// withLocalPolicy puts the question before the checks in cur, or brings an earlier form of it up to date.
func withLocalPolicy(cur string) string {
	if old := localPolicyRE.FindString(cur); old != "" {
		return strings.Replace(cur, old, localSenderPolicy, 1)
	}
	return strings.TrimRight(localSenderPolicy+", "+cur, ", ")
}

// localSenderRE reads the line Postfix writes for the answer:
// "warn: DATA from localhost[127.0.0.1]: otono-uid=1001; from=<a@b> ...".
var localSenderRE = regexp.MustCompile(`^warn: (?:DATA|BDAT) from \S+: otono-uid=(\d{1,10});`)

func localSenderAction(f map[string]string) string {
	if f["protocol_state"] != "DATA" && f["protocol_state"] != "BDAT" {
		return "DUNNO"
	}
	sender := strings.ToLower(f["sender"])
	if login := f["sasl_username"]; login != "" {
		// A signed-in mailbox, from anywhere: only its sender address is checked here.
		if refusal := senderPolicy(login, "", sender); refusal != "" {
			return refusal
		}
		return "DUNNO"
	}
	client := net.ParseIP(f["client_address"])
	if client == nil || !ownAddress(client) {
		return "DUNNO"
	}
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} { // tcp6 also holds IPv4 of a dual-stack program
		raw, _ := os.ReadFile(table)
		if uid, ok := socketUser(string(raw), client, atoiOr(f["client_port"]), net.ParseIP(f["server_address"]), atoiOr(f["server_port"])); ok {
			account := panelAccountOf(uid)
			if account != "" {
				if refusal := senderPolicy("", account, sender); refusal != "" {
					return refusal
				}
				if refusal := localSMTPLimit(account, f, sendLimitConfig(), time.Now()); refusal != "" {
					return refusal
				}
			}
			// For the mail filter, which sees the headers but not the program (otherSenderKeep).
			noteLocalSender(f["queue_id"], client.String(), f["client_port"], uid, account, time.Now())
			return fmt.Sprintf("WARN otono-uid=%d", uid)
		}
	}
	return "DUNNO"
}

// ownAddress: the client is this server itself.
func ownAddress(ip net.IP) bool {
	if ip.IsLoopback() {
		return true
	}
	list, _ := net.InterfaceAddrs()
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// socketUser finds the owner of the open connection ip:port -> server:to in /proc/net/tcp(6).
func socketUser(table string, ip net.IP, port int, server net.IP, to int) (uid int, ok bool) {
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}
		// ESTABLISHED, or FIN_WAIT1/2 of a program that sent everything and shut only its sending side.
		// Once it closed the socket the kernel shows user 0, which must not pass for root.
		established := f[3] == "01"
		halfClosed := (f[3] == "04" || f[3] == "05") && f[7] != "0"
		if !established && !halfClosed {
			continue
		}
		local, localPort := procAddress(f[1])
		if remote, remotePort := procAddress(f[2]); port == 0 || localPort != port || remotePort != to || !local.Equal(ip) || !remote.Equal(server) {
			continue
		}
		uid, err := strconv.Atoi(f[7])
		return uid, err == nil
	}
	return 0, false
}

// procAddress reads "0100007F:0019": 32-bit groups in the machine's (little-endian) order, and the port.
func procAddress(s string) (net.IP, int) {
	addr, port, _ := strings.Cut(s, ":")
	raw, err := hex.DecodeString(addr)
	n, perr := strconv.ParseUint(port, 16, 16)
	if err != nil || perr != nil || len(raw)%4 != 0 {
		return nil, 0
	}
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	return net.IP(raw), int(n)
}

// ensureLocalSenderPolicy adds the question to Postfix, before the administrator's own checks.
// shortcut: no smtpChecksMu here, as in smtpRestrictionsEnsured; no save writes this parameter.
func ensureLocalSenderPolicy() (changed bool, err error) {
	// A program that sends its whole session at once and closes would be gone before the question.
	const pipelining = "smtpd_forbid_unauth_pipelining"
	value, err := postconfValue(pipelining)
	if err != nil {
		return false, err
	}
	set, err := exec.Command("postconf", "-n", pipelining).Output()
	if err != nil {
		return false, fmt.Errorf("postconf -n %s: %w", pipelining, err)
	}
	if forbidPipelining(value, string(set)) {
		if out, err := exec.Command("postconf", "-e", pipelining+"=yes").CombinedOutput(); err != nil {
			return false, fmt.Errorf("%s: %s", pipelining, lastLines(string(out), 2))
		}
		changed = true
	}
	cur, err := postconfValue("smtpd_data_restrictions")
	if err != nil || strings.Contains(cur, localSenderPolicy) {
		return changed, err
	}
	if out, err := exec.Command("postconf", "-e", "smtpd_data_restrictions="+withLocalPolicy(cur)).CombinedOutput(); err != nil {
		return changed, fmt.Errorf("smtpd_data_restrictions: %s", lastLines(string(out), 2))
	}
	return true, nil
}

// forbidPipelining: value is what holds, "" on a Postfix without the option; set is its line in main.cf.
// An administrator's own choice there stays.
func forbidPipelining(value, set string) bool {
	return value == "no" && strings.TrimSpace(set) == ""
}

// upgradeLocalSenderPolicy (agent start) adds it on servers set up before it existed.
func upgradeLocalSenderPolicy() {
	if cur, err := postconfValue("content_filter"); err != nil || !strings.Contains(cur, "otono-boxtrapper") {
		return // no mail server of the panel
	}
	changed, err := ensureLocalSenderPolicy()
	// The filter's line of a version before the sender check lacks the queue id and the port.
	masterCfMu.Lock()
	if master, rerr := os.ReadFile("/etc/postfix/master.cf"); rerr == nil && !strings.Contains(string(master), "port=${client_port}") {
		rewritten, werr := writeFileIfChanged("/etc/postfix/master.cf", []byte(masterWithFilter(string(master), reinjectOverrides())), 0644)
		changed = changed || rewritten
		if err == nil {
			err = werr
		}
	}
	masterCfMu.Unlock()
	if changed { // also when only the first of the two was set
		if rerr := reloadPostfix(); err == nil {
			err = rerr
		}
	}
	if err != nil {
		log.Printf("mail: sender of local mail: %v", err)
	}
}
