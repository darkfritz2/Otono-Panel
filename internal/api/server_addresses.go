package api

// Adding and removing addresses on the network card of the chosen server (docs/IP_ADDRESSES.md).
// The card is the only list: nothing about it is kept in the database.

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/worker"
)

// mainAddress is the address new accounts on a server get: server.ip on the panel's own, else the
// one the server joined from. "" when that is an internal one.
func (s *Server) mainAddress(c chosenServer) (string, error) {
	if c.local {
		addr, err := netip.ParseAddr(s.serverIP())
		if err != nil || addr.IsLoopback() {
			return "", nil
		}
		return addr.String(), nil
	}
	var address string
	err := s.Store.DB.QueryRow("SELECT address FROM nodes WHERE id=?", c.id).Scan(&address)
	return worker.PublicAddress(address), err
}

// addressSession: a change on a network card can cut a server off, more than an API token's scope.
func addressSession(w http.ResponseWriter, r *http.Request) bool {
	if sessionFrom(r) == nil {
		writeError(w, 403, "forbidden", "Sign in to the panel to add or remove addresses")
		return false
	}
	return true
}

// addServerAddresses: POST /api/server/addresses?node= {address, interface, force}. address may be
// a range (192.0.2.10-20). The agent saves each one, so it stays after a reboot; for one that is on
// the card already that is all it does.
func (s *Server) addServerAddresses(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if !addressSession(w, r) {
		return
	}
	var body struct {
		Address   string `json:"address"`
		Interface string `json:"interface"`
		Force     bool   `json:"force"` // confirmed: add it although another machine answers for it, or that is not known
	}
	if !decode(w, r, &body) {
		return
	}
	list, err := expandIPRange(body.Address)
	if err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	if len(list) > 64 {
		writeError(w, 400, "validation_failed", "Up to 64 addresses at once")
		return
	}
	c, ok := s.chosenServer(w, r)
	if !ok {
		return
	}
	for i, text := range list {
		addr, err := netip.ParseAddr(text)
		if err != nil || addr.Zone() != "" || addr.Is4In6() || !addr.IsGlobalUnicast() {
			writeError(w, 400, "validation_failed", "Enter an address without a network length, such as 192.0.2.10 or 2001:db8::10, or a range such as 192.0.2.10-20")
			return
		}
		list[i] = addr.String()
		if denied := s.addressElsewhere(c, list[i]); denied != nil {
			denied.write(w)
			return
		}
	}
	extendWriteDeadline(w, 6*time.Minute)
	if denied := s.addressOnServer(c, list); denied != nil {
		denied.write(w)
		return
	}
	var result struct {
		Added     []string `json:"added"`
		InUse     []string `json:"inUse"`
		Unchecked []string `json:"unchecked"`
	}
	if err := s.networkCall(c.endpoint, map[string]any{"action": "attach", "addresses": list, "interface": strings.TrimSpace(body.Interface), "force": body.Force}, &result); err != nil {
		// Some of a range may be on the card already: the message names them.
		s.addressesChanged()
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "server.ip.add", "server", body.Address, onNode(r, map[string]any{"ip": clientIP(r), "force": body.Force, "error": err.Error()}))
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	if len(result.InUse) > 0 {
		writeError(w, 409, "address_in_use", "Another machine in the network answers for "+strings.Join(result.InUse, ", ")+". Nothing was added")
		return
	}
	if len(result.Unchecked) > 0 {
		writeError(w, 409, "address_in_use", "The server could not find out whether another machine already has "+strings.Join(result.Unchecked, ", ")+". Nothing was added")
		return
	}
	s.addressesChanged()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "server.ip.add", "server", body.Address, onNode(r, map[string]any{"ip": clientIP(r), "addresses": result.Added, "force": body.Force}))
	writeJSON(w, 201, map[string]any{"added": result.Added})
}

// addressElsewhere refuses an address that belongs to another server of the panel: with it on two
// machines, neither can be reached any more.
func (s *Server) addressElsewhere(c chosenServer, ip string) *actionError {
	// With join_reach the endpoint is a router's address, which may be this server's public one too.
	use := ""
	if !c.local && ip == s.serverIP() {
		use = "it is the main address of the panel's own server"
	}
	err := s.eachPair("SELECT name,address FROM nodes WHERE id<>? UNION ALL SELECT name,endpoint FROM nodes WHERE id<>? AND join_reach=''", func(name, where string) {
		if where == ip || endpointIP(where) == ip {
			use = "it is the address of the server " + name
		}
	}, c.id, c.id)
	if err == nil && use == "" {
		err = s.eachPair("SELECT a.domain,n.name FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.ip_address=? AND a.node_id<>? AND a.status<>'terminated'", func(domain, server string) {
			use = "the account " + domain + " on the server " + server + " has it. Give that account another address first"
		}, ip, c.id)
	}
	if err != nil {
		return internalError(err)
	}
	if use != "" {
		return &actionError{409, "conflict", ip + " was not saved: " + use}
	}
	return nil
}

// addressOnServer refuses an address that is on the card of another server of the panel. One that
// does not answer now is left out: in the same network, the agent's own check finds its addresses.
func (s *Server) addressOnServer(c chosenServer, list []string) *actionError {
	servers := map[string]string{}
	if err := s.eachPair("SELECT name,endpoint FROM nodes WHERE id<>? AND status NOT IN ('joining','offline')", func(name, endpoint string) {
		servers[name] = endpoint
	}, c.id); err != nil {
		return internalError(err)
	}
	var wait sync.WaitGroup
	var mu sync.Mutex
	found := ""
	for name, endpoint := range servers {
		wait.Add(1)
		go func() {
			defer wait.Done()
			state, err := s.networkState(endpoint)
			if err != nil {
				return
			}
			for _, ip := range list {
				if worker.PublicAddress(ip) != "" && state.has(ip) { // internal ones may repeat in other networks
					mu.Lock()
					found = ip + " was not saved: it is on the server " + name + ". Remove it there first"
					mu.Unlock()
				}
			}
		}()
	}
	wait.Wait()
	if found != "" {
		return &actionError{409, "conflict", found}
	}
	return nil
}

// networkState reads the cards of a server, and gives up after 15 seconds: it only helps a request
// that has to answer, whatever the state of that server.
func (s *Server) networkState(endpoint string) (networkState, error) {
	type answer struct {
		state networkState
		err   error
	}
	done := make(chan answer, 1)
	go func() {
		var a answer
		a.err = s.networkCall(endpoint, map[string]any{"action": "status"}, &a.state)
		done <- a
	}()
	select {
	case a := <-done:
		return a.state, a.err
	case <-time.After(15 * time.Second):
		return networkState{}, errors.New("no answer in 15 seconds")
	}
}

// removeServerAddress: DELETE /api/server/addresses?node=&address=&force=1. force: also with DNS
// records that still name it.
func (s *Server) removeServerAddress(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if !addressSession(w, r) {
		return
	}
	addr, err := netip.ParseAddr(r.URL.Query().Get("address"))
	if err != nil || addr.Zone() != "" {
		writeError(w, 400, "validation_failed", "Invalid address")
		return
	}
	c, ok := s.chosenServer(w, r)
	if !ok {
		return
	}
	if c.local && sessionAddress(r) == addr.Unmap() {
		writeError(w, 409, "session_address", "You are using the panel over "+addr.String()+" now. Open it at another address, sign in there and try again")
		return
	}
	extendWriteDeadline(w, 5*time.Minute) // it may wait for an addition on the same server
	// Not while a move takes its steps, nor may one start meanwhile.
	ipMoveMu.Lock()
	defer ipMoveMu.Unlock()
	if denied := s.addressNeeded(c, addr.String(), r.URL.Query().Get("force") == "1"); denied != nil {
		denied.write(w)
		return
	}
	if err := s.networkCall(c.endpoint, map[string]any{"action": "detach", "addresses": []string{addr.String()}}, nil); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	s.addressesChanged()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "server.ip.remove", "server", addr.String(), onNode(r, map[string]any{"ip": clientIP(r)}))
	writeJSON(w, 200, map[string]any{"ok": true})
}

// addressNeeded refuses to remove an address that something in the panel still uses.
func (s *Server) addressNeeded(c chosenServer, ip string, force bool) *actionError {
	refuse := func(text string) *actionError { return &actionError{409, "in_use", ip + " stays: " + text} }
	main, err := s.mainAddress(c)
	if err != nil {
		return internalError(err)
	}
	var address string
	if err := s.Store.DB.QueryRow("SELECT address FROM nodes WHERE id=?", c.id).Scan(&address); err != nil {
		return internalError(err)
	}
	if ip == main || ip == address || ip == endpointIP(c.endpoint) {
		return refuse("it is the main address of this server")
	}
	if c.local {
		var open int
		if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM ip_moves WHERE status NOT IN ('undone','finished')").Scan(&open); err != nil {
			return internalError(err)
		}
		if open > 0 {
			return refuse("a move to new addresses is open. Finish it or undo it first")
		}
	}
	use, count := "", 0
	err = s.eachPair(`SELECT 'the account',domain FROM accounts WHERE ip_address=? AND node_id=? AND status<>'terminated'
		UNION ALL SELECT 'the reseller',u.username FROM reseller_ips i JOIN resellers r ON r.id=i.reseller_id JOIN users u ON u.id=r.user_id WHERE i.ip_address=?
		UNION ALL SELECT 'a waiting address change of the account',a.domain FROM jobs j JOIN accounts a ON a.id=JSON_VALUE(j.payload,'$.accountId')
			WHERE j.type='account.ip' AND j.status IN ('queued','running') AND JSON_VALUE(j.payload,'$.ipAddress')=? AND a.node_id=?`,
		func(kind, name string) {
			if count++; use == "" {
				use = kind + " " + name
			}
		}, ip, c.id, ip, ip, c.id)
	if err != nil {
		return internalError(err)
	}
	if count > 1 {
		use = fmt.Sprintf("%s and %d more", use, count-1)
	}
	if use != "" {
		return refuse("used by " + use)
	}
	if force {
		return nil
	}
	records := []string{}
	if err := s.eachPair("SELECT r.name,z.domain FROM dns_records r JOIN dns_zones z ON z.id=r.zone_id WHERE r.type IN ('A','AAAA') AND r.content=? ORDER BY z.domain,r.name", func(name, zone string) {
		if name != "@" && name != "" {
			zone = name + "." + zone
		}
		records = append(records, zone)
	}, ip); err != nil {
		return internalError(err)
	}
	if n := len(records); n > 0 {
		names := strings.Join(records[:min(n, 5)], ", ")
		if n > 5 {
			names += fmt.Sprintf(" and %d more", n-5)
		}
		return &actionError{409, "dns_records", "DNS records still point to " + ip + ": " + names}
	}
	return nil
}

// addressesChanged: mail leaves from an account's own address only when it is on the server, so
// that is worked out again.
func (s *Server) addressesChanged() {
	if s.Store.TweakBool("mail.send_from_account_ip") {
		worker.QueueSenderIPs(s.Store.DB, true)
	}
}

// addressNotOn returns a check that warns about an address the account's server does not have. It
// asks each server once. Silent when the server does not answer, or has internal addresses only:
// then a router in front of it has the public ones.
func (s *Server) addressNotOn(admin bool) func(nodeID int64, ip string) string {
	type server struct {
		name  string
		state networkState
		skip  bool
	}
	seen := map[int64]*server{}
	return func(nodeID int64, ip string) string {
		n := seen[nodeID]
		if n == nil {
			n = &server{}
			seen[nodeID] = n
			var endpoint, status string
			err := s.Store.DB.QueryRow("SELECT name,endpoint,status FROM nodes WHERE id=?", nodeID).Scan(&n.name, &endpoint, &status)
			if err == nil && status != "offline" {
				n.state, err = s.networkState(endpoint)
			}
			n.skip = true
			for _, card := range n.state.Cards {
				if err == nil && worker.PublicAddress(card.Address) != "" {
					n.skip = false
				}
			}
		}
		if n.skip || n.state.has(ip) {
			return ""
		}
		text := ip + " is not on the server of this account, so its sites are not reached there until "
		if !admin { // a reseller neither knows the servers nor can add an address
			return text + "the administrator adds it"
		}
		return text + "you add it on " + n.name + " (Networking > IP addresses)"
	}
}
