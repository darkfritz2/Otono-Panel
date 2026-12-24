package api

// The addresses of the server (docs/IP_ADDRESSES.md): reserved ones, which no new account gets, and
// the steps that move the server to new addresses. The steps themselves run as a job
// (worker/job_network.go) and, on the network card, in the agent (network_move.go).

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/worker"
)

// reservedIP refuses an address that is reserved. A failed read refuses too.
func (s *Server) reservedIP(ip string) *actionError {
	var n int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM reserved_ips WHERE address=?", ip).Scan(&n); err != nil {
		return internalError(err)
	}
	if n > 0 {
		return &actionError{409, "reserved_ip", ip + " is reserved. Choose another address, or end the reservation under Networking > IP addresses"}
	}
	return nil
}

// cardIP is one address on a network card, as the agent reports it.
type cardIP struct {
	Address   string `json:"address"`
	Interface string `json:"interface"`
	Dynamic   bool   `json:"dynamic"`
	Saved     bool   `json:"saved"` // comes back after a reboot
}

// networkState is the agent's network.move status.
type networkState struct {
	Cards    []cardIP `json:"cards"`
	Sources  []string `json:"sources"` // where the server's own connections leave from
	Mentions []struct {
		File    string `json:"file"`
		Line    int    `json:"line"`
		Address string `json:"address"`
	} `json:"mentions"`
	Pending *struct {
		Until time.Time `json:"until"`
		Items []struct {
			Address   string `json:"address"`
			Interface string `json:"interface"`
		} `json:"items"`
	} `json:"pending"`
}

func (n networkState) has(ip string) bool {
	return slices.ContainsFunc(n.Cards, func(c cardIP) bool { return c.Address == ip })
}

// networkMove calls the panel's own server: only that one moves to new addresses.
func (s *Server) networkMove(payload map[string]any, into any) error {
	endpoint, err := s.localEndpoint()
	if err != nil {
		return err
	}
	return s.networkCall(endpoint, payload, into)
}

func (s *Server) networkCall(endpoint string, payload map[string]any, into any) error {
	result, err := s.Agent.Call(endpoint, "network.move", payload)
	if err != nil || into == nil {
		return err
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

// serverAddresses: GET /api/server/addresses?node= lists the addresses of one server, with who
// uses them, and those of resellers and reservations, which belong to no server. PUT {address,
// reserved, note} reserves one or ends that. addServerAddresses and removeServerAddress are in
// server_addresses.go.
func (s *Server) serverAddresses(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodPut {
		var body struct {
			Address  string `json:"address"`
			Reserved bool   `json:"reserved"`
			Note     string `json:"note"`
		}
		if !decode(w, r, &body) {
			return
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(body.Address))
		addr = addr.Unmap()
		if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
			writeError(w, 400, "validation_failed", "Enter an IPv4 or IPv6 address")
			return
		}
		body.Note = strings.TrimSpace(body.Note)
		if len(body.Note) > 255 {
			writeError(w, 400, "validation_failed", "The note can have up to 255 characters")
			return
		}
		if body.Reserved && addr.String() == s.serverIP() {
			writeError(w, 409, "main_address", addr.String()+" is the main address: every new account gets it unless another is chosen, so it cannot be reserved. Set another main address first (Server configuration > Server IP address)")
			return
		}
		var server string
		if err := s.Store.DB.QueryRow("SELECT COALESCE(MIN(name),'') FROM nodes WHERE is_local=0 AND address=?", addr.String()).Scan(&server); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if body.Reserved && server != "" {
			writeError(w, 409, "main_address", addr.String()+" is the main address of the server "+server+": every new account there gets it unless another is chosen, so it cannot be reserved")
			return
		}
		if body.Reserved {
			_, err = s.Store.DB.Exec("INSERT INTO reserved_ips(address,note) VALUES (?,?) ON DUPLICATE KEY UPDATE note=VALUES(note)", addr.String(), body.Note)
		} else {
			_, err = s.Store.DB.Exec("DELETE FROM reserved_ips WHERE address=?", addr.String())
		}
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "server.ip.reserve", "server", addr.String(), map[string]any{"ip": clientIP(r), "reserved": body.Reserved, "note": body.Note})
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	c, ok := s.chosenServer(w, r)
	if !ok {
		return
	}
	type address struct {
		Address      string   `json:"address"`
		Interface    string   `json:"interface"`
		Saved        bool     `json:"saved"`   // comes back after a reboot
		Dynamic      bool     `json:"dynamic"` // from DHCP or router announcements
		Main         bool     `json:"main"`
		Reserved     bool     `json:"reserved"`
		Note         string   `json:"note"`
		Accounts     []string `json:"accounts"` // the first 20
		AccountCount int      `json:"accountCount"`
		Resellers    []string `json:"resellers"`
	}
	list := map[string]*address{}
	at := func(ip string) *address {
		if list[ip] == nil {
			list[ip] = &address{Address: ip, Accounts: []string{}, Resellers: []string{}}
		}
		return list[ip]
	}
	var network networkState
	problem := ""
	if err := s.networkCall(c.endpoint, map[string]any{"action": "status"}, &network); err != nil { // the list still opens
		problem = err.Error()
	}
	for _, card := range network.Cards {
		a := at(card.Address)
		a.Interface, a.Saved, a.Dynamic = card.Interface, card.Saved, card.Dynamic
	}
	main, err := s.mainAddress(c)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if main != "" {
		at(main).Main = true
	}
	for _, q := range []struct {
		query string
		use   func(a *address, text string)
		args  []any
	}{
		{"SELECT address,note FROM reserved_ips", func(a *address, note string) { a.Reserved, a.Note = true, note }, nil},
		{"SELECT ip_address,domain FROM accounts WHERE status<>'terminated' AND ip_address<>'' AND node_id=? ORDER BY domain", func(a *address, domain string) {
			if a.AccountCount++; a.AccountCount <= 20 {
				a.Accounts = append(a.Accounts, domain)
			}
		}, []any{c.id}},
		{"SELECT i.ip_address,u.username FROM reseller_ips i JOIN resellers r ON r.id=i.reseller_id JOIN users u ON u.id=r.user_id ORDER BY u.username", func(a *address, name string) { a.Resellers = append(a.Resellers, name) }, nil},
	} {
		if err := s.eachPair(q.query, func(ip, text string) { q.use(at(ip), text) }, q.args...); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
	}
	items := []*address{}
	for _, a := range list {
		items = append(items, a)
	}
	sort.Slice(items, func(i, j int) bool {
		a, _ := netip.ParseAddr(items[i].Address)
		b, _ := netip.ParseAddr(items[j].Address)
		return a.Less(b)
	})
	writeJSON(w, 200, map[string]any{"items": items, "networkError": problem})
}

// eachPair reads the rows of a query with two text columns.
func (s *Server) eachPair(query string, use func(a, b string), args ...any) error {
	rows, err := s.Store.DB.Query(query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var a, b string
		if err := rows.Scan(&a, &b); err != nil {
			return err
		}
		use(a, b)
	}
	return rows.Err()
}

// ---- the move ----

// ipMoveMu makes "is there another move" and the start of a step one thing.
var ipMoveMu sync.Mutex

type ipMoveRow struct {
	ID        int64           `json:"id"`
	Pairs     []worker.IPPair `json:"pairs"`
	Status    string          `json:"status"`
	Step      string          `json:"step"`
	Message   string          `json:"message"`
	WaitUntil *time.Time      `json:"waitUntil"`
	CreatedAt time.Time       `json:"createdAt"`
	Changes   int             `json:"changes"` // values that can be put back
	Progress  int             `json:"progress"`
	jobID     sql.NullInt64
}

func (m ipMoveRow) over() bool { return m.Status == "undone" || m.Status == "finished" }

// old lists the old addresses of the move.
func (m ipMoveRow) old() []string {
	out := []string{}
	for _, p := range m.Pairs {
		out = append(out, p.From)
	}
	return out
}

// ipMove reads one move: the newest (id 0) or the one named.
func (s *Server) ipMove(id int64) (ipMoveRow, error) {
	var m ipMoveRow
	var raw []byte
	var wait sql.NullTime
	err := s.Store.DB.QueryRow(`SELECT id,pairs,status,step,COALESCE(message,''),wait_until,created_at,job_id,(SELECT COUNT(*) FROM ip_move_changes c WHERE c.move_id=ip_moves.id AND c.undone=0)
		FROM ip_moves WHERE ?=0 OR id=? ORDER BY id DESC LIMIT 1`, id, id).Scan(&m.ID, &raw, &m.Status, &m.Step, &m.Message, &wait, &m.CreatedAt, &m.jobID, &m.Changes)
	if err != nil {
		return m, err
	}
	if wait.Valid {
		m.WaitUntil = &wait.Time
	}
	if m.Status == "running" {
		_ = s.Store.DB.QueryRow("SELECT progress FROM jobs WHERE id=?", m.jobID).Scan(&m.Progress)
	}
	return m, json.Unmarshal(raw, &m.Pairs)
}

// sessionAddress is the server's own address this request came in on.
func sessionAddress(r *http.Request) netip.Addr {
	if local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if ap, err := netip.ParseAddrPort(local.String()); err == nil {
			return ap.Addr().Unmap().WithZone("")
		}
	}
	return netip.Addr{}
}

// getIPMove: GET /api/server/ip-moves: the newest move, what it would still change, and what only
// people can change.
func (s *Server) getIPMove(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	out := map[string]any{"move": nil, "sessionAddress": sessionAddress(r).String()}
	m, err := s.ipMove(0)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if err == nil {
		out["move"] = m
	}
	if err != nil || m.over() {
		writeJSON(w, 200, out)
		return
	}
	var network networkState
	if err := s.networkMove(map[string]any{"action": "status", "addresses": m.old()}, &network); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	plan, err := worker.LoadIPMovePlan(s.Store.DB, m.Pairs, network.Sources)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	out["network"], out["plan"] = network, plan
	// What the panel cannot change.
	external, reverse, peers, nodes := []string{}, []string{}, []string{}, []string{}
	seen := map[string]bool{}
	for _, p := range m.Pairs {
		for _, ip := range []string{p.From, p.To} { // before and after the records changed
			if err = s.eachPair(`SELECT st.domain,'' FROM sites st JOIN accounts a ON a.id=st.account_id WHERE a.ip_address=? AND a.status<>'terminated'
				AND NOT EXISTS (SELECT 1 FROM dns_zones z WHERE st.domain=z.domain OR st.domain LIKE CONCAT('%.',z.domain)) ORDER BY st.domain LIMIT 200`, func(domain, _ string) {
				if !seen[domain] {
					seen[domain] = true
					external = append(external, domain)
				}
			}, ip); err != nil {
				break
			}
		}
		if err == nil {
			err = s.eachPair("SELECT address,ptr FROM reverse_records WHERE address=?", func(address, ptr string) { reverse = append(reverse, address+" "+ptr) }, p.From)
		}
	}
	if err == nil {
		err = s.eachPair("SELECT name,peer FROM dns_clusters ORDER BY name", func(name, peer string) { peers = append(peers, name+" ("+peer+")") })
	}
	if err == nil {
		err = s.eachPair("SELECT name,hostname FROM nodes WHERE is_local=0 ORDER BY name", func(name, _ string) { nodes = append(nodes, name) })
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	out["manual"] = map[string]any{"externalDns": external, "reverse": reverse, "dnsPeers": peers, "nodes": nodes}
	writeJSON(w, 200, out)
}

// createIPMove: POST /api/server/ip-moves {pairs:[{from,to}]}. It only writes the pairs down.
func (s *Server) createIPMove(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		Pairs []worker.IPPair `json:"pairs"`
	}
	if !decode(w, r, &body) {
		return
	}
	pairs, err := worker.CheckIPPairs(body.Pairs)
	if err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	ipMoveMu.Lock()
	defer ipMoveMu.Unlock()
	if last, err := s.ipMove(0); err == nil && !last.over() {
		writeError(w, 409, "conflict", "A move is open already: finish it or undo it first")
		return
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	var network networkState
	if err := s.networkMove(map[string]any{"action": "status"}, &network); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	for _, p := range pairs {
		if denied := s.newAddressTaken(p.To); denied != nil {
			denied.write(w)
			return
		}
		if !network.has(p.From) { // behind NAT the address is only in the records
			plan, err := worker.LoadIPMovePlan(s.Store.DB, []worker.IPPair{p}, nil)
			if err != nil {
				writeError(w, 500, "internal_error", err.Error())
				return
			}
			if len(plan.Changes) == 0 {
				writeError(w, 400, "validation_failed", p.From+" is not on this server, and nothing in the panel uses it: check the old address")
				return
			}
		}
	}
	raw, _ := json.Marshal(pairs)
	res, err := s.Store.DB.Exec("INSERT INTO ip_moves(pairs) VALUES (?)", raw)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	id, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "server.ip.move.create", "ip_move", fmt.Sprint(id), map[string]any{"ip": clientIP(r), "pairs": pairs})
	writeJSON(w, 201, map[string]any{"id": id})
}

// newAddressTaken refuses a new address that already has a use in the panel: after the move nobody
// could tell which account belongs to it, and an undo would move the others too.
func (s *Server) newAddressTaken(ip string) *actionError {
	if denied := s.reservedIP(ip); denied != nil {
		return denied
	}
	if ip == s.serverIP() {
		return &actionError{409, "conflict", ip + " is already the server's main address"}
	}
	use := ""
	err := s.eachPair(`SELECT 'the account',domain FROM accounts WHERE ip_address=? AND status<>'terminated'
		UNION ALL SELECT 'the reseller',u.username FROM reseller_ips i JOIN resellers r ON r.id=i.reseller_id JOIN users u ON u.id=r.user_id WHERE i.ip_address=?`,
		func(kind, name string) { use = kind + " " + name }, ip, ip)
	if err == nil {
		err = s.eachPair("SELECT name,endpoint FROM nodes WHERE status<>'joining'", func(name, endpoint string) {
			if endpointIP(endpoint) == ip {
				use = "the server " + name
			}
		})
	}
	if err == nil {
		err = s.eachPair("SELECT name,peer FROM dns_clusters", func(name, peer string) {
			if peer == ip || strings.HasPrefix(peer, net.JoinHostPort(ip, "")) {
				use = "the DNS cluster peer " + name
			}
		})
	}
	if err != nil {
		return internalError(err)
	}
	if use != "" {
		return &actionError{409, "conflict", ip + " is already used by " + use + ": a new address must be free"}
	}
	return nil
}

// endpointIP is the address in an agent endpoint, or "" for a name or a Unix socket.
func endpointIP(endpoint string) string {
	if u, err := url.Parse(endpoint); err == nil {
		if addr, err := netip.ParseAddr(u.Hostname()); err == nil {
			return addr.Unmap().String()
		}
	}
	return ""
}

// ipMoveSteps names the states of a move in which each step may start.
var ipMoveSteps = map[string][]string{
	"add":     {"open", "failed", "applied"},
	"ttl":     {"open", "failed"},
	"apply":   {"open", "failed", "applied"}, // again: what was restored with an old address since
	"undo":    {"open", "failed", "applied"},
	"finish":  {"applied", "failed"}, // failed: only when Finish itself stopped
	"remove":  {"applied"},
	"confirm": {"applied"},
	"restore": {"open", "failed", "applied"},
}

// stepIPMove: POST /api/server/ip-moves/{id} {action, notOnServer}. ttl, apply, undo and finish run
// as a job. add, remove, confirm and restore change the network card and answer at once.
func (s *Server) stepIPMove(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	// It can cut the server off: more than an API token's scope.
	if sessionFrom(r) == nil {
		writeError(w, 403, "forbidden", "Sign in to the panel to move the server to other addresses")
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid move")
		return
	}
	var body struct {
		Action      string `json:"action"`
		NotOnServer bool   `json:"notOnServer"` // confirmed: the address is right although no card has it (NAT)
	}
	if !decode(w, r, &body) {
		return
	}
	states, ok := ipMoveSteps[body.Action]
	if !ok {
		writeError(w, 400, "validation_failed", "Unknown step")
		return
	}
	ipMoveMu.Lock()
	defer ipMoveMu.Unlock()
	m, err := s.ipMove(id)
	if err != nil {
		writeError(w, 404, "not_found", "Move not found")
		return
	}
	// After a stopped apply, Finish would end the undo with records still on the old addresses.
	if !slices.Contains(states, m.Status) || body.Action == "finish" && m.Status == "failed" && m.Step != "finish" {
		writeError(w, 409, "conflict", "This step is not possible now. Load the page again to see where the move is")
		return
	}
	result := map[string]any{"ok": true}
	switch body.Action {
	case "add":
		err = s.networkMove(map[string]any{"action": "add", "pairs": m.Pairs}, &result)
	case "confirm", "restore":
		err = s.networkMove(map[string]any{"action": body.Action}, &result)
	default:
		if denied := s.ipMoveReady(r, m, body.Action, body.NotOnServer, &result); denied != nil {
			denied.write(w)
			return
		}
	}
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "server.ip.move."+body.Action, "ip_move", fmt.Sprint(m.ID), map[string]any{"ip": clientIP(r), "pairs": m.Pairs})
	writeJSON(w, 200, result)
}

// ipMoveReady checks what a step needs and starts it.
func (s *Server) ipMoveReady(r *http.Request, m ipMoveRow, action string, notOnServer bool, result *map[string]any) *actionError {
	var network networkState
	if err := s.networkMove(map[string]any{"action": "status", "addresses": m.old()}, &network); err != nil {
		return &actionError{502, "agent_error", err.Error()}
	}
	if network.Pending != nil {
		return &actionError{409, "conflict", "The old addresses were just taken off: keep that or put them back first"}
	}
	if action == "remove" {
		return s.removeOldIPs(r, m, network, result)
	}
	// Records that lead to an address the server does not have would take every site offline.
	missing := []string{}
	for _, p := range m.Pairs {
		if action == "apply" && !network.has(p.To) {
			missing = append(missing, p.To)
		}
		if action == "undo" && m.Changes > 0 && !network.has(p.From) {
			missing = append(missing, p.From)
		}
	}
	if len(missing) > 0 && !notOnServer {
		return &actionError{409, "not_on_server", strings.Join(missing, ", ") + " is not on a network card of this server. Add it first; go on without it only when the server is behind NAT and the router has the address"}
	}
	tx, err := s.Store.DB.Begin()
	if err != nil {
		return internalError(err)
	}
	defer tx.Rollback()
	payload, _ := json.Marshal(map[string]any{"moveId": m.ID, "action": action})
	res, err := tx.Exec("INSERT INTO jobs(type,status,payload) VALUES ('network.move','queued',?)", payload)
	if err != nil {
		return internalError(err)
	}
	jobID, _ := res.LastInsertId()
	if _, err := tx.Exec("UPDATE ip_moves SET status='running',step=?,message='',job_id=? WHERE id=?", action, jobID, m.ID); err != nil {
		return internalError(err)
	}
	if err := tx.Commit(); err != nil {
		return internalError(err)
	}
	(*result)["jobId"] = jobID
	return nil
}

// removeOldIPs takes the old addresses off the card, for now: the agent puts them back after 5
// minutes unless that is confirmed. Everything that could still need one refuses it.
func (s *Server) removeOldIPs(r *http.Request, m ipMoveRow, network networkState, result *map[string]any) *actionError {
	old := []string{}
	for _, ip := range m.old() {
		if network.has(ip) {
			old = append(old, ip)
		}
	}
	if len(old) == 0 {
		return &actionError{409, "conflict", "The old addresses are not on a network card of this server any more"}
	}
	// The answer must arrive, and the question after it: that shows that the new address works.
	session := sessionAddress(r)
	if !session.IsValid() || session.IsLoopback() {
		return &actionError{409, "session_address", "This session comes in through a tunnel or a proxy, so the panel cannot see which address it needs. Open the panel at a new address and try again"}
	}
	if slices.Contains(old, session.String()) {
		return &actionError{409, "session_address", "You are using the panel over " + session.String() + " now. Open it at a new address, sign in there and try again"}
	}
	plan, err := worker.LoadIPMovePlan(s.Store.DB, m.Pairs, nil)
	if err != nil {
		return internalError(err)
	}
	for _, c := range plan.Changes {
		if c.Kind != "record" || !strings.HasSuffix(c.Label, " TXT") { // SPF only names who may send
			return &actionError{409, "in_use", strings.TrimSpace(fmt.Sprintf("%s %s", c.Zone, c.Label)) + " still uses " + strings.Trim(c.Old, `"`) + ". Run the step Change the panel again"}
		}
	}
	use := ""
	if err := s.eachPair("SELECT name,endpoint FROM nodes WHERE status<>'joining'", func(name, endpoint string) {
		if slices.Contains(old, endpointIP(endpoint)) {
			use = name
		}
	}); err != nil {
		return internalError(err)
	}
	if use != "" {
		return &actionError{409, "in_use", "The panel reaches the server " + use + " over an old address: change it under Servers first"}
	}
	var busy int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type IN ('mail.senderips','account.ip','dns.apply') AND status IN ('queued','running')").Scan(&busy); err != nil {
		return internalError(err)
	}
	if busy > 0 {
		return &actionError{409, "conflict", "Mail or DNS changes are still running: try again in a minute"}
	}
	if err := s.networkMove(map[string]any{"action": "remove", "addresses": old}, result); err != nil {
		return &actionError{502, "agent_error", err.Error()}
	}
	return nil
}
