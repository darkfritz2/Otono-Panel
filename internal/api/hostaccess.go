package api

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"otonopanel/v3/internal/worker"
)

// Host access control: an ordered list of per-service allow/deny rules for client
// addresses (first match wins; no match allows). The agent turns it into nftables rules.

const settingHostAccess = "security.hostaccess.rules"

var hostAccessServices = map[string]bool{"all": true, "ssh": true, "ftp": true, "smtp": true, "pop3": true, "imap": true, "panel": true}

// hostAccessRule is one rule. Address is an IP address or a CIDR.
type hostAccessRule struct {
	Service string `json:"service"`
	Address string `json:"address"`
	Action  string `json:"action"`
	Comment string `json:"comment"`
}

// hostAccessRules reads the saved rules.
func (s *Server) hostAccessRules() []hostAccessRule {
	raw, _ := s.Store.Setting(settingHostAccess, []any{}).([]any)
	return readHostRules(raw)
}

func readHostRules(raw []any) []hostAccessRule {
	rules := []hostAccessRule{}
	for _, item := range raw {
		entry, _ := item.(map[string]any)
		rule := hostAccessRule{}
		rule.Service, _ = entry["service"].(string)
		rule.Address, _ = entry["address"].(string)
		rule.Action, _ = entry["action"].(string)
		rule.Comment, _ = entry["comment"].(string)
		rules = append(rules, rule)
	}
	return rules
}

// parseHostPrefix parses an address or CIDR. IPv4 written inside IPv6 becomes plain IPv4.
func parseHostPrefix(address string) (netip.Prefix, bool) {
	if prefix, err := netip.ParsePrefix(address); err == nil {
		if prefix.Addr().Is4In6() {
			// Shorter than /96 is not an IPv4 range: it would collapse to 0.0.0.0/0.
			if prefix.Bits() < 96 {
				return netip.Prefix{}, false
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		return prefix.Masked(), true
	}
	addr, err := netip.ParseAddr(address)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

// hostAccessDenies reports whether the rules refuse addr for service (first match wins).
func hostAccessDenies(rules []hostAccessRule, service string, addr netip.Addr) bool {
	for _, rule := range rules {
		if rule.Service != service && rule.Service != "all" {
			continue
		}
		prefix, ok := parseHostPrefix(rule.Address)
		if ok && prefix.Contains(addr) {
			return rule.Action == "deny"
		}
	}
	return false
}

// hostAccess: GET or PUT /api/security/host-access. The agent applies the rules first;
// they are saved only when that worked. With ?node= the rules are that server's own.
func (s *Server) hostAccess(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		rules := s.hostAccessRules()
		if s.ownValue(r) {
			c, ok := s.chosenServer(w, r)
			if !ok {
				return
			}
			own, has, err := worker.OwnValue(s.Store, c.id, "security.hostaccess")
			if err != nil {
				writeError(w, 500, "internal_error", err.Error())
				return
			}
			if has {
				raw, _ := own["rules"].([]any)
				rules = readHostRules(raw)
			}
		}
		writeJSON(w, 200, map[string]any{"rules": rules, "services": []string{"all", "ssh", "ftp", "smtp", "pop3", "imap", "panel"}})
		return
	}
	var body struct {
		Rules []hostAccessRule `json:"rules"`
		Force bool             `json:"force"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.Rules) > 500 {
		writeError(w, 400, "invalid_rules", "At most 500 rules")
		return
	}
	rules := []hostAccessRule{}
	for i, rule := range body.Rules {
		n := strconv.Itoa(i + 1)
		rule.Service, rule.Action, rule.Address = strings.TrimSpace(rule.Service), strings.TrimSpace(rule.Action), strings.TrimSpace(rule.Address)
		if !hostAccessServices[rule.Service] {
			writeError(w, 400, "invalid_rules", "Unknown service in rule "+n)
			return
		}
		if rule.Action != "allow" && rule.Action != "deny" {
			writeError(w, 400, "invalid_rules", "Action must be allow or deny in rule "+n)
			return
		}
		prefix, ok := parseHostPrefix(rule.Address)
		if !ok {
			writeError(w, 400, "invalid_rules", "Invalid address in rule "+n)
			return
		}
		rule.Address = prefix.String()
		if len(rule.Comment) > 100 || strings.ContainsAny(rule.Comment, "\r\n") {
			writeError(w, 400, "invalid_rules", "Comment too long in rule "+n)
			return
		}
		rules = append(rules, rule)
	}
	// Refuse rules that would cut off the admin making the change from the panel or SSH.
	if addr, err := netip.ParseAddr(clientIP(r)); err == nil && !body.Force {
		addr = addr.Unmap()
		if !addr.IsLoopback() {
			for _, service := range []string{"panel", "ssh"} {
				if hostAccessDenies(rules, service, addr) {
					writeError(w, 409, "lockout", "These rules would deny your own address ("+addr.String()+") for "+service+"; add an allow rule first, or send force")
					return
				}
			}
		}
	}
	payload := []any{}
	for _, rule := range rules {
		payload = append(payload, map[string]any{"service": rule.Service, "address": rule.Address, "action": rule.Action, "comment": rule.Comment}) // the agent does not use the comment
	}
	result, ok := s.setting(w, r, "security.hostaccess", "security.hostaccess", map[string]any{"rules": payload}, true)
	if !ok {
		return
	}
	if !s.ownValue(r) {
		if err := s.Store.SetSetting(settingHostAccess, rules); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "security.hostaccess", "server", "", onNode(r, map[string]any{"rules": len(rules), "force": body.Force}))
	result["rules"] = rules
	writeJSON(w, 200, result)
}
