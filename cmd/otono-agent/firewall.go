package main

// Firewall operations (firewall.* ops). They act on firewalld, or on CSF when the
// administrator switched to it (csf.go).

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

var firewallPortRE = regexp.MustCompile(`^\d{1,5}(/(tcp|udp))?$`)

// firewallBackend names the active firewall: csf, firewalld or none.
func firewallBackend() string {
	if csfActive() {
		return "csf"
	}
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		return "firewalld"
	}
	return "none"
}

// firewallStatus reports open ports, services and rich rules (firewalld) or the raw rule list (CSF).
func firewallStatus(payload map[string]any) (map[string]any, error) {
	backend := firewallBackend()
	result := map[string]any{"backend": backend, "active": false, "ports": []string{}, "services": []string{}, "richRules": []string{}}
	if backend == "none" {
		return result, nil
	}
	if backend == "csf" {
		out, _ := exec.Command("/usr/sbin/csf", "-l").CombinedOutput()
		result["active"] = true
		result["raw"] = strings.TrimSpace(string(out))
		return result, nil
	}
	if err := exec.Command("firewall-cmd", "--state").Run(); err != nil {
		return result, nil
	}
	result["active"] = true
	if out, err := exec.Command("firewall-cmd", "--list-ports").Output(); err == nil {
		result["ports"] = strings.Fields(string(out))
	}
	if out, err := exec.Command("firewall-cmd", "--list-services").Output(); err == nil {
		result["services"] = strings.Fields(string(out))
	}
	if out, err := exec.Command("firewall-cmd", "--list-rich-rules").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.TrimSpace(line) != "" {
				result["richRules"] = append(result["richRules"].([]string), strings.TrimSpace(line))
			}
		}
	}
	return result, nil
}

// firewallReload reloads the active firewall.
func firewallReload(payload map[string]any) (map[string]any, error) {
	switch firewallBackend() {
	case "csf":
		if out, err := exec.Command("/usr/sbin/csf", "-r").CombinedOutput(); err != nil {
			return nil, fmt.Errorf("csf: %s", strings.TrimSpace(string(out)))
		}
	case "firewalld":
		if out, err := exec.Command("firewall-cmd", "--reload").CombinedOutput(); err != nil {
			return nil, fmt.Errorf("firewalld: %s", strings.TrimSpace(string(out)))
		}
		go mailBansReapply()
	default:
		return nil, errors.New("no firewall backend")
	}
	return map[string]any{"reloaded": true}, nil
}

// firewallPort opens a port, or closes it when action is close. A bare number means TCP.
func firewallPort(payload map[string]any) (map[string]any, error) {
	port := strings.TrimSpace(str(payload, "port"))
	action := str(payload, "action")
	if !firewallPortRE.MatchString(port) {
		return nil, errors.New("invalid port")
	}
	if !strings.Contains(port, "/") {
		port += "/tcp"
	}
	// Closing the SSH or the panel port locks the administrator out, and nothing opens it again.
	if action == "close" && strings.HasSuffix(port, "/tcp") && firewallCovers(strings.TrimSuffix(port, "/tcp"), append(sshPorts(), panelPortEnv())) {
		return nil, errors.New("this port carries SSH or the panel: closing it would lock you out")
	}
	if err := firewallOpen(port, action != "close"); err != nil {
		return nil, err
	}
	return map[string]any{"port": port, "action": action}, nil
}

// firewallCovers reports whether spec, one port or a range "from-to", holds one of ports.
func firewallCovers(spec string, ports []int) bool {
	from, to, isRange := strings.Cut(spec, "-")
	low, err := strconv.Atoi(from)
	if err != nil {
		return false
	}
	high := low
	if isRange {
		if high, err = strconv.Atoi(to); err != nil {
			return false
		}
	}
	for _, port := range ports {
		if port >= low && port <= high {
			return true
		}
	}
	return false
}

// firewallIP allows an address, or drops it when action is deny.
func firewallIP(payload map[string]any) (map[string]any, error) {
	ip := strings.TrimSpace(str(payload, "ip"))
	action := str(payload, "action")
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" { // a zone may hold any text
		return nil, errors.New("invalid IP")
	}
	ip = addr.String()
	switch firewallBackend() {
	case "csf":
		command := "-a"
		if action == "deny" {
			command = "-d"
		}
		if out, err := exec.Command("/usr/sbin/csf", command, ip).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("csf: %s", strings.TrimSpace(string(out)))
		}
	case "firewalld":
		rule := fmt.Sprintf("rule family=%q source address=%q accept", "ipv4", ip)
		if addr.Is6() {
			rule = fmt.Sprintf("rule family=%q source address=%q accept", "ipv6", ip)
		}
		if action == "deny" {
			rule = strings.Replace(rule, "accept", "drop", 1)
		}
		if out, err := exec.Command("firewall-cmd", "--permanent", "--add-rich-rule="+rule).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("firewalld: %s", strings.TrimSpace(string(out)))
		}
		_ = exec.Command("firewall-cmd", "--reload").Run()
		go mailBansReapply()
	default:
		return nil, errors.New("no firewall backend")
	}
	return map[string]any{"ip": ip, "action": action}, nil
}
