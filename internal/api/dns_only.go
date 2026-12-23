package api

// Servers that only answer DNS (docs/REMOTE_NODES.md). The zones stay on the server of their account;
// these servers copy them (shareZones) and new zones name them as their name servers. The installer
// can be told their addresses beforehand: each then waits on the Servers page for its command.

import (
	"log"
	"net/http"
	"net/netip"
	"slices"

	"otonopanel/v3/internal/store"
	"otonopanel/v3/internal/worker"
)

// plannedDNS are the DNS servers the installer was told of, joined or not.
func (s *Server) plannedDNS() []string {
	raw, _ := s.Store.Setting(store.PlannedDNSKey, nil).([]any)
	out := []string{}
	for _, v := range raw {
		// Written into zone files: checked again, whatever stored it.
		if text, ok := v.(string); ok && worker.PublicAddress(text) != "" {
			out = append(out, text)
		}
	}
	return out
}

// waitingDNS are the planned servers that have no entry yet, for the Servers page.
func (s *Server) waitingDNS() []string {
	planned := s.plannedDNS()
	if len(planned) == 0 {
		return planned
	}
	rows, err := s.Store.DB.Query("SELECT address FROM nodes WHERE address<>''")
	if err != nil {
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var address string
		if rows.Scan(&address) == nil {
			planned = slices.DeleteFunc(planned, func(p string) bool { return p == address })
		}
	}
	return planned
}

// dropPlannedDNS takes a server off the list: new zones no longer name it.
func (s *Server) dropPlannedDNS(address string) error {
	planned := s.plannedDNS()
	left := slices.DeleteFunc(slices.Clone(planned), func(p string) bool { return p == address })
	if len(left) == len(planned) {
		return nil
	}
	return s.Store.SetSetting(store.PlannedDNSKey, left)
}

// replacePlannedDNS is for a planned server that joined from another address than the one entered: its
// place in the list, and so its name, stays.
func (s *Server) replacePlannedDNS(old, address string) error {
	planned := s.plannedDNS()
	at := slices.Index(planned, old)
	if old == address || at < 0 || worker.PublicAddress(address) == "" {
		return nil
	}
	if slices.Contains(planned, address) {
		return s.dropPlannedDNS(old)
	}
	planned[at] = address
	return s.Store.SetSetting(store.PlannedDNSKey, planned)
}

// forgetPlannedDNS: DELETE /api/nodes/planned-dns?address=. The administrator does not want that server, for
// DNS or for accounts.
func (s *Server) forgetPlannedDNS(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	addr, err := netip.ParseAddr(r.URL.Query().Get("address"))
	if err != nil {
		writeError(w, 400, "validation_failed", "An IP address is needed")
		return
	}
	err = s.dropPlannedDNS(addr.String())
	if err == nil {
		err = s.dropPlannedAccounts(addr.String())
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "node.planned.remove", "node", addr.String(), nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// openNameServers opens port 53 on every server that is online. The zones of a server's accounts are
// on it, and servers that only answer DNS copy them from there.
// shortcut: with separate DNS servers the others still answer lookups as well; a transfer-only opening
// (firewall and allow-query for those servers alone) when somebody needs port 53 closed there.
func (s *Server) openNameServers() {
	var first string
	if err := s.Store.SettingEndpoint("dns.public", nil, &first); err != nil {
		return // no server with zones yet: done when the first one joins (nodeDNS)
	}
	if _, err := s.Agent.Call(first, "dns.public", map[string]any{}); err != nil {
		log.Printf("open the name server: %v", err)
		return
	}
	s.openOtherNameServers(first)
}

func (s *Server) openOtherNameServers(first string) {
	for _, n := range s.otherNodes() {
		if !n.online || n.endpoint == first {
			continue
		}
		if _, err := s.Agent.Call(n.endpoint, "dns.public", map[string]any{}); err != nil {
			log.Printf("open the name server on the server %s: %v", n.name, err)
		}
	}
}
