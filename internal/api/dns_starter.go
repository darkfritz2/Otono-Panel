package api

// The name servers of a new DNS zone. Its records come from the template (dns_template.go).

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
