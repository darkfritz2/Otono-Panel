package api

// The records a new DNS zone starts with.

import (
	"strings"
)

// zoneNameservers are the name servers of a new zone: the reseller's own (reseller nil for an
// administrator's account), else the server's (Server > Hostname & resolvers), else ns1 and ns2
// of the domain itself.
func (s *Server) zoneNameservers(domain, resellerNS1, resellerNS2 string) []string {
	if resellerNS1 != "" || resellerNS2 != "" {
		if resellerNS1 == "" {
			resellerNS1 = "ns1." + domain
		}
		if resellerNS2 == "" {
			resellerNS2 = "ns2." + domain
		}
		return []string{resellerNS1, resellerNS2}
	}
	if servers := s.serverNameservers(); len(servers) > 0 {
		return servers
	}
	return []string{"ns1." + domain, "ns2." + domain}
}

// serverNameservers reads the saved list. Before the panel kept it in its settings, only the
// agent had it (/etc/otono/nameservers): that list is taken over once.
func (s *Server) serverNameservers() []string {
	raw, saved := s.Store.Setting(nameserversKey, nil).([]any)
	if !saved {
		endpoint, err := s.localEndpoint()
		if err != nil {
			return nil
		}
		info, err := s.Agent.Call(endpoint, "network.info", map[string]any{})
		if err != nil {
			return nil // asked again for the next zone
		}
		raw, _ = info["nameservers"].([]any)
		if raw == nil {
			raw = []any{}
		}
		_ = s.Store.SetSetting(nameserversKey, raw)
	}
	out := []string{}
	for _, v := range raw {
		// Written into zone files: checked again, whatever stored it.
		if host, ok := v.(string); ok && dnsDomainRE.MatchString(host) {
			out = append(out, host)
		}
	}
	return out
}

const nameserversKey = "dns.nameservers"

// starterRecords are {name, type, content, priority} of a new zone, without those Tweak settings
// turned off (newZoneRecords). A name server inside the domain gets its address here: without it
// named-checkzone refuses the zone.
func starterRecords(domain, ip string, nameservers []string) [][4]any {
	address := addressType(ip)
	records := [][4]any{}
	for _, ns := range nameservers {
		records = append(records, [4]any{"@", "NS", ns, 0})
	}
	for _, ns := range nameservers {
		if name, inside := strings.CutSuffix(ns, "."+domain); inside && name != "mail" {
			records = append(records, [4]any{name, address, ip, 0})
		}
	}
	return append(records, [][4]any{
		{"@", address, ip, 0},
		{"www", "CNAME", domain, 0},
		{"mail", address, ip, 0},
		{"@", "MX", "mail." + domain, 10},
		{"autoconfig", "CNAME", "mail." + domain, 0},
		{"autodiscover", "CNAME", "mail." + domain, 0},
		{"@", "TXT", "v=spf1 a mx ~all", 0},
	}...)
}
