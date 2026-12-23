package main

// Host access control: per-service allow/deny of client addresses, evaluated in order
// (first match wins, no match allows). It runs in its own nftables table beside the
// firewall: "allow" only ends this table's check, so the firewall still applies.

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	hostAccessTable    = "otono_hostaccess"
	hostAccessRuleFile = "/etc/otono/hostaccess.nft"
	hostAccessUnit     = "otono-hostaccess.service"
	hostAccessUnitFile = "/etc/systemd/system/" + hostAccessUnit
)

// hostAccessPorts maps a service to its TCP ports. ssh is read from sshd.
var hostAccessPorts = map[string][]int{
	"ftp":   {21},
	"smtp":  {25, 465, 587},
	"pop3":  {110, 995},
	"imap":  {143, 993},
	"panel": nil, // the admin port (OTONO_ADDR) and webmail (2090): see servicePorts
}

// hostAccessRule is one validated rule: a service, allow or deny, and a client prefix.
type hostAccessRule struct {
	service, action string
	prefix          netip.Prefix
}

// sshPorts returns the ports sshd listens on (22 when sshd -T cannot tell).
func sshPorts() []int {
	ports := []int{}
	if out, err := runFor(10*time.Second, "sshd", "-T"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == "port" {
				if port, err := strconv.Atoi(fields[1]); err == nil && port > 0 && port < 65536 {
					ports = append(ports, port)
				}
			}
		}
	}
	if len(ports) == 0 {
		ports = []int{22}
	}
	return ports
}

// servicePorts returns the TCP ports of a service; all means every known service.
func servicePorts(service string) []int {
	if service == "ssh" {
		return sshPorts()
	}
	if service == "all" {
		seen := map[int]bool{}
		all := []int{}
		for _, name := range []string{"ftp", "smtp", "pop3", "imap", "panel"} {
			for _, port := range servicePorts(name) {
				if !seen[port] {
					seen[port] = true
					all = append(all, port)
				}
			}
		}
		for _, port := range sshPorts() {
			if !seen[port] {
				seen[port] = true
				all = append(all, port)
			}
		}
		sort.Ints(all)
		return all
	}
	if service == "panel" {
		return []int{panelPortEnv(), 2090}
	}
	return hostAccessPorts[service]
}

// parseHostAccessRules validates the rule list from the panel. IPv4-mapped IPv6
// addresses become plain IPv4, so they match IPv4 packets.
func parseHostAccessRules(raw any) ([]hostAccessRule, error) {
	list, _ := raw.([]any)
	if len(list) > 500 {
		return nil, errors.New("too many host access rules")
	}
	rules := []hostAccessRule{}
	for _, item := range list {
		entry, _ := item.(map[string]any)
		service, action, address := str(entry, "service"), str(entry, "action"), str(entry, "address")
		if _, known := hostAccessPorts[service]; service != "ssh" && service != "all" && !known {
			return nil, fmt.Errorf("unknown service %q", service)
		}
		if action != "allow" && action != "deny" {
			return nil, fmt.Errorf("unknown action %q", action)
		}
		prefix, err := netip.ParsePrefix(address)
		if err != nil {
			addr, aerr := netip.ParseAddr(address)
			if aerr != nil || addr.Zone() != "" {
				return nil, fmt.Errorf("invalid address %q", address)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		prefix = prefix.Masked()
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return nil, fmt.Errorf("invalid address %q: an IPv4-mapped prefix needs /96 or longer", address)
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96).Masked()
		}
		rules = append(rules, hostAccessRule{service: service, action: action, prefix: prefix})
	}
	return rules, nil
}

// hostAccessRuleset renders the nftables file. Loading it replaces the whole table in one transaction.
func hostAccessRuleset(rules []hostAccessRule) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %[1]s {}\ndelete table inet %[1]s\ntable inet %[1]s {\n  chain input {\n    type filter hook input priority -5; policy accept;\n    iifname \"lo\" accept\n    ct state established,related accept\n", hostAccessTable)
	for _, rule := range rules {
		family := "ip"
		if rule.prefix.Addr().Is6() {
			family = "ip6"
		}
		ports := []string{}
		for _, port := range servicePorts(rule.service) {
			ports = append(ports, strconv.Itoa(port))
		}
		verdict := "accept"
		if rule.action == "deny" {
			verdict = "drop"
		}
		fmt.Fprintf(&b, "    %s saddr %s tcp dport { %s } %s\n", family, rule.prefix, strings.Join(ports, ", "), verdict)
	}
	b.WriteString("  }\n}\n")
	return b.String()
}

// securityHostAccess installs the rules (persisted through a oneshot unit), or removes
// the table when there are none.
func securityHostAccess(payload map[string]any) (map[string]any, error) {
	rules, err := parseHostAccessRules(payload["rules"])
	if err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		_, _ = runFor(30*time.Second, "systemctl", "disable", "--now", hostAccessUnit)
		if _, err := runFor(10*time.Second, "nft", "list", "table", "inet", hostAccessTable); err == nil {
			if out, err := runFor(10*time.Second, "nft", "delete", "table", "inet", hostAccessTable); err != nil {
				return nil, fmt.Errorf("nft delete: %s", lastLines(out, 3))
			}
		}
		for _, path := range []string{hostAccessUnitFile, hostAccessRuleFile} {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return nil, err
			}
		}
		_, _ = runFor(30*time.Second, "systemctl", "daemon-reload")
		return map[string]any{"enabled": false, "rules": 0}, nil
	}
	ruleset := hostAccessRuleset(rules)
	if err := os.MkdirAll(filepath.Dir(hostAccessRuleFile), 0750); err != nil {
		return nil, err
	}
	temp := hostAccessRuleFile + ".new"
	if err := os.WriteFile(temp, []byte(ruleset), 0600); err != nil {
		return nil, err
	}
	defer os.Remove(temp)
	if out, err := runFor(10*time.Second, "nft", "-c", "-f", temp); err != nil {
		return nil, fmt.Errorf("nft check: %s", lastLines(out, 3))
	}
	if err := renameSynced(temp, hostAccessRuleFile); err != nil {
		return nil, err
	}
	// The file replaces the table in one nft transaction: no window without rules, which
	// a restart of the unit (stop deletes the table) would open.
	if out, err := runFor(30*time.Second, "nft", "-f", hostAccessRuleFile); err != nil {
		return nil, fmt.Errorf("nft: %s", lastLines(out, 3))
	}
	// At boot the rules load before the network comes up.
	unit := `[Unit]
Description=Otono Panel host access control
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target shutdown.target
After=local-fs.target firewalld.service
Conflicts=shutdown.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f ` + hostAccessRuleFile + `
ExecStop=/usr/sbin/nft delete table inet ` + hostAccessTable + `
[Install]
WantedBy=multi-user.target
`
	if err := os.WriteFile(hostAccessUnitFile, []byte(unit), 0644); err != nil {
		return nil, err
	}
	_, _ = runFor(30*time.Second, "systemctl", "daemon-reload")
	if out, err := runFor(30*time.Second, "systemctl", "enable", hostAccessUnit); err != nil {
		return nil, fmt.Errorf("enable: %s", lastLines(out, 3))
	}
	// Mark the unit active without running ExecStart again (the rules are loaded).
	if _, err := runFor(10*time.Second, "systemctl", "is-active", "--quiet", hostAccessUnit); err != nil {
		if out, err := runFor(30*time.Second, "systemctl", "start", hostAccessUnit); err != nil {
			return nil, fmt.Errorf("start: %s", lastLines(out, 3))
		}
	}
	return map[string]any{"enabled": true, "rules": len(rules)}, nil
}
