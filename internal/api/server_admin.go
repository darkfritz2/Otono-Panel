package api

// Server administration (admin): services, processes, network, extra IP addresses, DNS
// cluster peers and bandwidth limits. serverCall is the shared path to the local agent.

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// serverCall runs an agent operation on the panel's own node. On failure it writes the
// error response and returns false.
func (s *Server) serverCall(w http.ResponseWriter, op string, payload map[string]any) (map[string]any, bool) {
	var endpoint string
	err := s.Store.SettingEndpoint(op, payload, &endpoint)
	if errors.Is(err, store.ErrNoHosting) {
		writeError(w, 409, "no_server", err.Error())
		return nil, false
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return nil, false
	}
	result, err := s.Agent.Call(endpoint, op, payload)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return nil, false
	}
	return result, true
}

// adminServices lists system services (GET) or runs an action on one.
func (s *Server) adminServices(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		result, ok := s.chosenCall(w, r, "system.services", map[string]any{})
		if ok {
			writeJSON(w, 200, result)
		}
		return
	}
	var body struct{ Unit, Action string }
	if !decode(w, r, &body) {
		return
	}
	result, ok := s.chosenCall(w, r, "system.service", map[string]any{"unit": body.Unit, "action": body.Action})
	if ok {
		writeJSON(w, 200, result)
	}
}

// adminProcesses lists the top processes (GET) or sends a signal to one.
func (s *Server) adminProcesses(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		result, ok := s.chosenCall(w, r, "system.processes", map[string]any{"limit": 100})
		if ok {
			writeJSON(w, 200, result)
		}
		return
	}
	var body struct {
		PID    int
		Signal string
	}
	if !decode(w, r, &body) {
		return
	}
	result, ok := s.chosenCall(w, r, "system.kill", map[string]any{"pid": body.PID, "signal": body.Signal})
	if ok {
		writeJSON(w, 200, result)
	}
}

// adminNetwork shows the network settings (GET) or changes host name, resolvers or name servers.
func (s *Server) adminNetwork(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		result, ok := s.serverCall(w, "network.info", map[string]any{})
		if ok {
			writeJSON(w, 200, result)
		}
		return
	}
	var body struct {
		Action, Hostname       string
		Resolvers, Nameservers []string
	}
	if !decode(w, r, &body) {
		return
	}
	var result map[string]any
	var ok bool
	switch body.Action {
	case "hostname":
		result, ok = s.serverCall(w, "network.hostname", map[string]any{"hostname": body.Hostname})
	case "resolvers":
		result, ok = s.serverCall(w, "network.resolvers", map[string]any{"resolvers": body.Resolvers})
	case "nameservers":
		result, ok = s.serverCall(w, "network.nameservers", map[string]any{"nameservers": body.Nameservers})
		if ok { // the agent checked and cleaned the names; new zones read them from here
			if err := s.Store.SetSetting(nameserversKey, result["nameservers"]); err != nil {
				writeError(w, 500, "internal_error", err.Error())
				return
			}
		}
	default:
		writeError(w, 400, "validation_failed", "Unknown network action")
		return
	}
	if ok {
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "server.network."+body.Action, "server", "network", map[string]any{"ip": clientIP(r)})
		writeJSON(w, 200, result)
	}
}

// adminServerIPs lists, adds or removes extra IP addresses of the server.
func (s *Server) adminServerIPs(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		rows, err := s.Store.DB.Query("SELECT id,address,interface,label,status,created_at FROM server_ips ORDER BY address")
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		items := []map[string]any{}
		for rows.Next() {
			var id int64
			var address, iface, label, status string
			var created any
			if rows.Scan(&id, &address, &iface, &label, &status, &created) == nil {
				items = append(items, map[string]any{"id": id, "address": address, "interface": iface, "label": label, "status": status, "createdAt": created})
			}
		}
		rows.Close()
		network, ok := s.serverCall(w, "network.info", map[string]any{})
		if ok {
			writeJSON(w, 200, map[string]any{"items": items, "addresses": network["addresses"], "interfaces": network["interfaces"]})
		}
	case http.MethodPost:
		var body struct{ Address, Interface, Label string } // label: kept for old callers, not asked
		if !decode(w, r, &body) {
			return
		}
		addresses, err := expandIPRange(body.Address)
		if err != nil {
			writeError(w, 400, "validation_failed", err.Error())
			return
		}
		// One address at a time: the agent checks each again. A range stops at the first
		// failure; the addresses added before it stay, and the reply names them.
		endpoint, err := s.localEndpoint()
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		added := []string{}
		var id int64
		for _, address := range addresses {
			result, err := s.Agent.Call(endpoint, "network.ip", map[string]any{"action": "add", "address": address, "interface": body.Interface})
			if err != nil {
				writeError(w, 502, "agent_error", fmt.Sprintf("%s: %v (added: %s)", address, err, strings.Join(added, ", ")))
				return
			}
			res, err := s.Store.DB.Exec("INSERT INTO server_ips(address,interface,label) VALUES (?,?,?)", fmt.Sprint(result["address"]), body.Interface, body.Label)
			if err != nil {
				// Not left on the interface without a row: nobody could remove it in the panel.
				_, _ = s.Agent.Call(endpoint, "network.ip", map[string]any{"action": "remove", "address": result["address"], "interface": result["interface"]})
				writeError(w, 409, "conflict", fmt.Sprintf("%s could not be recorded (%v) and was taken off again (added: %s)", address, err, strings.Join(added, ", ")))
				return
			}
			id, _ = res.LastInsertId()
			added = append(added, address)
		}
		writeJSON(w, 201, map[string]any{"id": id, "added": added})
	case http.MethodDelete:
		id, ok := parseID(r)
		if !ok {
			writeError(w, 400, "invalid_id", "Invalid IP")
			return
		}
		var address, iface string
		if err := s.Store.DB.QueryRow("SELECT address,interface FROM server_ips WHERE id=?", id).Scan(&address, &iface); err != nil {
			writeError(w, 404, "not_found", "IP not found")
			return
		}
		if _, ok := s.serverCall(w, "network.ip", map[string]any{"action": "remove", "address": address, "interface": iface}); !ok {
			return
		}
		_, _ = s.Store.DB.Exec("DELETE FROM server_ips WHERE id=?", id)
		writeJSON(w, 200, map[string]any{"ok": true})
	}
}

var ipRangeRE = regexp.MustCompile(`^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})(/\d{1,2})?$`)

// expandIPRange turns "172.0.0.1-5" (last part of an IPv4 address, optional /prefix after
// it) into 172.0.0.1 ... 172.0.0.5; any other value is returned as given, for the agent to check.
func expandIPRange(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	m := ipRangeRE.FindStringSubmatch(raw)
	if m == nil {
		if strings.Contains(raw, "-") {
			return nil, fmt.Errorf("invalid range: use 172.0.0.1-5")
		}
		return []string{raw}, nil
	}
	from, _ := strconv.Atoi(m[2])
	to, _ := strconv.Atoi(m[3])
	if from > to || to > 255 {
		return nil, fmt.Errorf("invalid range: the first number must not be above the last, and neither above 255")
	}
	list := []string{}
	for n := from; n <= to; n++ {
		address := m[1] + strconv.Itoa(n)
		if _, err := netip.ParseAddr(address); err != nil {
			return nil, fmt.Errorf("invalid IP address %s", address)
		}
		list = append(list, address+m[4])
	}
	return list, nil
}

// serverAddress reads or sets server.ip: the public IPv4 address new DNS zones (accounts,
// migrations) point their A records to. GET also lists the server's own addresses.
func (s *Server) serverAddress(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodPut {
		var body struct{ ServerIP string }
		if !decode(w, r, &body) {
			return
		}
		// An address behind NAT need not be on an interface, so any IPv4 is accepted
		// (a private one for a LAN-only server); loopback and special addresses are not.
		addr, err := netip.ParseAddr(strings.TrimSpace(body.ServerIP))
		if err != nil || !addr.Is4() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
			writeError(w, 400, "validation_failed", "Enter the server's public IPv4 address, such as 203.0.113.10")
			return
		}
		if denied := s.reservedIP(addr.String()); denied != nil { // every new account gets this address
			denied.write(w)
			return
		}
		if err := s.Store.SetSetting("server.ip", addr.String()); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "server.ip", "server", addr.String(), map[string]any{"ip": clientIP(r)})
	}
	current, _ := s.Store.Setting("server.ip", "").(string)
	reserved := []string{} // the form does not offer these
	if err := s.eachPair("SELECT address,note FROM reserved_ips", func(ip, _ string) { reserved = append(reserved, ip) }); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	result := map[string]any{"serverIp": current, "addresses": []any{}, "reserved": reserved}
	if endpoint, err := s.localEndpoint(); err == nil {
		if network, err := s.Agent.Call(endpoint, "network.info", map[string]any{}); err == nil {
			result["addresses"] = network["addresses"]
		}
	}
	writeJSON(w, 200, result)
}

// adminDNSClusters lists, adds or removes DNS cluster peers.
func (s *Server) adminDNSClusters(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		rows, err := s.Store.DB.Query("SELECT id,name,peer,status,last_check,last_error FROM dns_clusters ORDER BY id")
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		items := []map[string]any{}
		for rows.Next() {
			var id int64
			var name, peer, status, lastError string
			var last any
			if rows.Scan(&id, &name, &peer, &status, &last, &lastError) == nil {
				items = append(items, map[string]any{"id": id, "name": name, "peer": peer, "status": status, "lastCheck": last, "lastError": lastError})
			}
		}
		rows.Close()
		// Without the agent the list still opens; setup holds the key, so only administrators see it.
		var info map[string]any
		var endpoint string
		if s.Store.SettingEndpoint("dns.cluster.info", nil, &endpoint) == nil {
			info, _ = s.Agent.Call(endpoint, "dns.cluster.info", map[string]any{})
		}
		// Each further server sends its own zones, with a key of its own: a peer needs the
		// lines of every server.
		servers := []map[string]any{}
		for _, n := range s.otherNodes() {
			if info != nil && n.endpoint == endpoint { // it answered above, for a panel without DNS of its own
				continue
			}
			var other map[string]any
			err := errors.New("offline")
			if n.online {
				other, err = s.Agent.Call(n.endpoint, "dns.cluster.info", map[string]any{})
			}
			server := map[string]any{"name": n.name, "public": other["public"], "setup": other["setup"]}
			if err != nil {
				server["error"] = "This server did not answer"
			}
			servers = append(servers, server)
		}
		writeJSON(w, 200, map[string]any{"items": items, "public": info["public"], "setup": info["setup"], "servers": servers})
	case http.MethodPost:
		var body struct{ Name, Peer string }
		if !decode(w, r, &body) {
			return
		}
		if body.Name == "" || body.Peer == "" {
			writeError(w, 400, "validation_failed", "Name and peer are required")
			return
		}
		body.Peer = strings.TrimSpace(body.Peer)
		if !dnsPeerOK(body.Peer) {
			writeError(w, 400, "validation_failed", dnsPeerFormat)
			return
		}
		dnsClusterMu.Lock()
		defer dnsClusterMu.Unlock()
		res, err := s.Store.DB.Exec("INSERT INTO dns_clusters(name,peer) VALUES (?,?)", body.Name, body.Peer)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		id, _ := res.LastInsertId()
		if !s.applyDNSCluster(w, 0) {
			_, _ = s.Store.DB.Exec("DELETE FROM dns_clusters WHERE id=?", id)
			return
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "dns.cluster.add", "dns_cluster", security.Itoa(id), map[string]any{"peer": body.Peer})
		writeJSON(w, 201, map[string]any{"id": id})
	case http.MethodDelete:
		id, ok := parseID(r)
		if !ok {
			writeError(w, 400, "invalid_id", "Invalid cluster")
			return
		}
		dnsClusterMu.Lock()
		defer dnsClusterMu.Unlock()
		if !s.applyDNSCluster(w, id) {
			return
		}
		_, _ = s.Store.DB.Exec("DELETE FROM dns_clusters WHERE id=?", id)
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "dns.cluster.remove", "dns_cluster", security.Itoa(id), nil)
		writeJSON(w, 200, map[string]any{"ok": true})
	}
}

// dnsClusterMu: the agent gets the whole list, so two changes at once could lose a peer.
var dnsClusterMu sync.Mutex

const dnsPeerFormat = "The peer must be an IP address, or address:port"

func dnsPeerOK(peer string) bool {
	_, err := netip.ParseAddr(peer)
	if err != nil {
		_, err = netip.ParseAddrPort(peer)
	}
	return err == nil
}

// dnsPeers is the whole list of peers, without the one being removed (except).
func (s *Server) dnsPeers(except int64) ([]string, error) {
	rows, err := s.Store.DB.Query("SELECT peer FROM dns_clusters WHERE id<>? ORDER BY id", except)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	peers := []string{}
	for rows.Next() {
		var peer string
		if err := rows.Scan(&peer); err != nil {
			return nil, err
		}
		if dnsPeerOK(peer) {
			peers = append(peers, peer)
		} // else a host name an older version saved: it copies nothing and must not block the others
	}
	return peers, rows.Err()
}

type otherNode struct {
	name, endpoint string
	online         bool
}

// otherNodes are the servers besides the panel's own that have joined.
func (s *Server) otherNodes() []otherNode {
	rows, err := s.Store.DB.Query("SELECT name,endpoint,status='online' FROM nodes WHERE is_local=0 AND status<>'joining' ORDER BY id")
	if err != nil {
		return nil
	}
	defer rows.Close()
	var nodes []otherNode
	for rows.Next() {
		var n otherNode
		if rows.Scan(&n.name, &n.endpoint, &n.online) == nil {
			nodes = append(nodes, n)
		}
	}
	return nodes
}

// applyDNSCluster gives the agents the whole list of peers, without the one being removed
// (except). It writes the error of a list the panel's own server refused.
// shortcut: another server that does not take the list now gets it when it answers again
// after having been away (nodeOnline), not before; a retry per server when that is too late.
func (s *Server) applyDNSCluster(w http.ResponseWriter, except int64) bool {
	peers, err := s.dnsPeers(except)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return false
	}
	if _, ok := s.serverCall(w, "dns.cluster.apply", map[string]any{"peers": peers}); !ok {
		return false
	}
	for _, n := range s.otherNodes() {
		if !n.online { // gets them when it answers again (nodeOnline)
			continue
		}
		if _, err := s.Agent.Call(n.endpoint, "dns.cluster.apply", map[string]any{"peers": peers}); err != nil {
			log.Printf("DNS peers on the server %s: %v", n.name, err)
		}
	}
	return true
}

// nodeDNS gives another server the DNS peers, and opens its name server to the internet
// when the panel's own is open: the zones of its accounts must be answered like the others.
func (s *Server) nodeDNS(endpoint string) {
	peers, err := s.dnsPeers(0)
	if err == nil {
		_, err = s.Agent.Call(endpoint, "dns.cluster.apply", map[string]any{"peers": peers})
	}
	if err != nil {
		log.Printf("DNS peers on %s: %v", endpoint, err)
		return
	}
	var own string
	if s.Store.SettingEndpoint("dns.cluster.info", nil, &own) != nil {
		return
	}
	if info, err := s.Agent.Call(own, "dns.cluster.info", map[string]any{}); err == nil && info["public"] == true {
		if _, err := s.Agent.Call(endpoint, "dns.public", map[string]any{}); err != nil {
			log.Printf("open the name server on %s: %v", endpoint, err)
		}
	}
}

// openDNS: POST /api/server/dns-public. The name server answers the internet for the panel's zones.
func (s *Server) openDNS(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	result, ok := s.serverCall(w, "dns.public", map[string]any{})
	if !ok {
		return
	}
	for _, n := range s.otherNodes() { // the zones of their accounts are answered there
		if !n.online {
			continue
		}
		if _, err := s.Agent.Call(n.endpoint, "dns.public", map[string]any{}); err != nil {
			log.Printf("open the name server on the server %s: %v", n.name, err)
		}
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "dns.public", "server", "dns", map[string]any{"ip": clientIP(r)})
	writeJSON(w, 200, result)
}

// recountUsage: POST /api/server/bandwidth. Every account's disk and bandwidth use is counted
// again, starting within a minute (metricssched usage.go).
func (s *Server) recountUsage(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if _, err := s.Store.DB.Exec("UPDATE accounts SET usage_at=NULL"); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 202, map[string]any{"status": "queued"})
}

// testDNSCluster lets the agent reach a peer and stores the result.
func (s *Server) testDNSCluster(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid cluster")
		return
	}
	var peer string
	if err := s.Store.DB.QueryRow("SELECT peer FROM dns_clusters WHERE id=?", id).Scan(&peer); err != nil {
		writeError(w, 404, "not_found", "Cluster not found")
		return
	}
	result, ok := s.serverCall(w, "dns.cluster.test", map[string]any{"peer": peer})
	if !ok {
		return
	}
	status := "ok"
	lastError := ""
	if okValue, _ := result["ok"].(bool); !okValue {
		status = "failed"
		lastError = fmt.Sprint(result["error"])
	}
	_, _ = s.Store.DB.Exec("UPDATE dns_clusters SET status=?,last_error=?,last_check=UTC_TIMESTAMP(3) WHERE id=?", status, lastError, id)
	writeJSON(w, 200, result)
}

// adminBandwidth lists bandwidth use and limits of every account, highest use first.
func (s *Server) adminBandwidth(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT a.id,a.domain,a.disk_used_mb,a.bandwidth_used_mb,` + store.AccountLimitsSQL + `,a.bandwidth_limit_mb,a.usage_at FROM accounts a JOIN packages p ON p.id=a.package_id ORDER BY a.bandwidth_used_mb DESC`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	items := []map[string]any{}
	for rows.Next() {
		var id, disk, used, diskLimit, limit, override int64
		var domain string
		var counted sql.NullTime
		if rows.Scan(&id, &domain, &disk, &used, &diskLimit, &limit, &override, &counted) == nil {
			pct := 0
			if limit > 0 {
				pct = int(used * 100 / limit)
			}
			item := map[string]any{"id": id, "domain": domain, "diskMb": disk, "diskLimitMb": diskLimit, "usedMb": used, "limitMb": limit, "overrideMb": override, "percent": pct}
			if counted.Valid {
				item["countedAt"] = counted.Time
			}
			items = append(items, item)
		}
	}
	rows.Close()
	writeJSON(w, 200, map[string]any{"items": items})
}

// setBandwidthLimit overrides the package bandwidth of one account (0 = package value).
func (s *Server) setBandwidthLimit(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var body struct {
		LimitMB int64 `json:"limitMb"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.LimitMB < 0 {
		writeError(w, 400, "validation_failed", "Limit must be >= 0")
		return
	}
	if _, err := s.Store.DB.Exec("UPDATE accounts SET bandwidth_limit_mb=? WHERE id=?", body.LimitMB, id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "limitMb": body.LimitMB})
}
