// Moving the server to new addresses (docs/IP_ADDRESSES.md): what names an old address, and the
// records that change. The job is in job_network.go, the network cards are the agent's part.

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// IPPair is one old address and the one that takes its place.
type IPPair struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// IPMoveChange is one value a move changes. Ref is the row's id or key.
type IPMoveChange struct {
	Kind   string `json:"kind"` // account, record, ttl, reseller_ip, reserved_ip, setting, hosts, env
	Ref    string `json:"-"`
	ZoneID int64  `json:"-"`
	Zone   string `json:"zone,omitempty"`
	Label  string `json:"label"`
	Old    string `json:"old"`
	New    string `json:"new"`
	ttl    int
}

// IPMovePlan is everything in the panel's database that names an old address.
type IPMovePlan struct {
	Changes []IPMoveChange `json:"changes"`
	Glue    []IPMoveChange `json:"glue"`   // name servers whose address is also kept at the registrar
	Ranges  []IPMoveChange `json:"ranges"` // SPF records with a network that holds an old address: left alone
	MaxTTL  int            `json:"maxTtl"` // the longest TTL of the DNS records that change
}

// CheckIPPairs validates the pairs on their own and returns them in their usual form.
func CheckIPPairs(pairs []IPPair) ([]IPPair, error) {
	if len(pairs) == 0 || len(pairs) > 64 {
		return nil, errors.New("give 1 to 64 pairs of addresses")
	}
	out := []IPPair{}
	from, to := map[netip.Addr]bool{}, map[netip.Addr]bool{}
	for _, p := range pairs {
		var pair [2]netip.Addr
		for i, text := range []string{p.From, p.To} {
			addr, err := netip.ParseAddr(strings.TrimSpace(text))
			addr = addr.Unmap()
			if err != nil || addr.Zone() != "" || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
				return nil, fmt.Errorf("%q is not an address a server can have", text)
			}
			pair[i] = addr
		}
		switch {
		case pair[0] == pair[1]:
			return nil, fmt.Errorf("%s: the old and the new address are the same", pair[0])
		case pair[0].Is4() != pair[1].Is4():
			return nil, fmt.Errorf("%s and %s: an IPv4 address needs a new IPv4 address, an IPv6 address a new IPv6 address", pair[0], pair[1])
		case from[pair[0]]:
			return nil, fmt.Errorf("%s is in the list twice", pair[0])
		case to[pair[1]]:
			return nil, fmt.Errorf("%s is the new address of two old ones", pair[1])
		}
		from[pair[0]], to[pair[1]] = true, true
		out = append(out, IPPair{pair[0].String(), pair[1].String()})
	}
	for addr := range to {
		if from[addr] { // a chain or a loop: what one pair moved, the next would move again
			return nil, fmt.Errorf("%s is both an old and a new address: do this in two moves", addr)
		}
	}
	return out, nil
}

// ipMap leads from each old address to its new one.
type ipMap map[netip.Addr]netip.Addr

func ipPairMap(pairs []IPPair) ipMap {
	m := ipMap{}
	for _, p := range pairs {
		from, err1 := netip.ParseAddr(p.From)
		to, err2 := netip.ParseAddr(p.To)
		if err1 == nil && err2 == nil {
			m[from] = to
		}
	}
	return m
}

// move returns the new address for text, when text is one of the old ones in any spelling.
func (m ipMap) move(text string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(text))
	if err != nil {
		return "", false
	}
	to, ok := m[addr.Unmap()]
	return to.String(), ok
}

// spfNetwork reads an ip4: or ip6: term (without its qualifier); a single address is a /32 or /128.
func spfNetwork(term string) (netip.Prefix, bool) {
	if len(term) < 5 || !strings.EqualFold(term[:4], "ip4:") && !strings.EqualFold(term[:4], "ip6:") {
		return netip.Prefix{}, false
	}
	if addr, err := netip.ParseAddr(term[4:]); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	prefix, err := netip.ParsePrefix(term[4:])
	return prefix, err == nil
}

func spfTerm(qualifier string, addr netip.Addr) string {
	if addr.Is4() {
		return qualifier + "ip4:" + addr.String()
	}
	return qualifier + "ip6:" + addr.String()
}

// A TXT value typed as a zone file has it: one or more quoted strings.
var txtStringsRE = regexp.MustCompile(`^\s*("[^"\\]*"\s*)+$`)

// moveSPF changes the old addresses inside an SPF record. Every other mechanism stays, and so does
// a network that holds an old address (named in ranges). A value written as quoted strings, also
// one split in several, comes back quoted. keep lists old addresses that mail still leaves from:
// they stay next to the new ones, and are added when only "a" or "mx" covered them and the zone's
// addresses move (hostMoved), or receivers would distrust the mail sent in the meantime.
func moveSPF(content string, m ipMap, keep []netip.Addr, hostMoved bool) (next string, ranges []string) {
	text, quoted := content, txtStringsRE.MatchString(content)
	if quoted {
		text = ""
		for i, part := range strings.Split(content, `"`) {
			if i%2 == 1 { // the strings of one value join without a space (RFC 7208, 3.3)
				text += part
			}
		}
	}
	fields := strings.Fields(text)
	if len(fields) == 0 || !strings.EqualFold(fields[0], "v=spf1") {
		return content, nil
	}
	split := func(field string) (qualifier, term string) {
		term = strings.TrimLeft(field, "+-~?")
		return field[:len(field)-len(term)], term
	}
	names := func(list []string, qualifier string, addr netip.Addr) bool {
		return slices.ContainsFunc(list, func(f string) bool {
			q, term := split(f)
			p, ok := spfNetwork(term)
			return ok && q == qualifier && p.IsSingleIP() && p.Addr() == addr
		})
	}
	out, covered, usesHost, changed := fields[:1:1], map[netip.Addr]bool{}, false, false
	for _, field := range fields[1:] {
		qualifier, term := split(field)
		if qualifier == "" || qualifier == "+" {
			usesHost = usesHost || strings.EqualFold(term, "a") || strings.EqualFold(term, "mx")
		}
		network, ok := spfNetwork(term)
		if !ok {
			out = append(out, field)
			continue
		}
		for _, k := range keep {
			covered[k] = covered[k] || network.Contains(k)
		}
		to, old := m[network.Addr()]
		if !old || !network.IsSingleIP() {
			for from := range m {
				if !network.IsSingleIP() && network.Contains(from) {
					ranges = append(ranges, term)
					break
				}
			}
			out = append(out, field)
			continue
		}
		if !names(fields, qualifier, to) && !names(out, qualifier, to) {
			out, changed = append(out, spfTerm(qualifier, to)), true
		}
		if slices.Contains(keep, network.Addr()) {
			out = append(out, field)
		} else {
			changed = true
		}
	}
	if usesHost && hostMoved {
		for _, k := range keep {
			if covered[k] {
				continue
			}
			terms := []string{spfTerm("", m[k]), spfTerm("", k)} // both, or the next run would add the new one
			if names(out, "", m[k]) {
				terms = terms[1:]
			}
			out, changed = slices.Insert(out, 1, terms...), true
		}
	}
	if !changed {
		return content, ranges
	}
	next = strings.Join(out, " ")
	if quoted {
		parts := []string{}
		for len(next) > 255 {
			parts, next = append(parts, `"`+next[:255]+`"`), next[255:]
		}
		next = strings.Join(append(parts, `"`+next+`"`), " ")
	}
	return next, ranges
}

// LoadIPMovePlan finds what names an old address. sources are the addresses the server's own
// connections leave from (agent network.move, status): an old one of them stays in SPF records.
func LoadIPMovePlan(db *sql.DB, pairs []IPPair, sources []string) (*IPMovePlan, error) {
	m := ipPairMap(pairs)
	keep := []netip.Addr{}
	for _, s := range sources {
		if addr, err := netip.ParseAddr(s); err == nil {
			if _, old := m[addr]; old {
				keep = append(keep, addr)
			}
		}
	}
	plan := &IPMovePlan{Changes: []IPMoveChange{}, Glue: []IPMoveChange{}, Ranges: []IPMoveChange{}}
	// Settings first: an account made while the move runs then gets the new address.
	for _, setting := range []struct{ key, label string }{{"server.ip", "Address of new accounts and zones"}, {"dns.zone_template", "DNS zone template"}} {
		var raw string
		err := db.QueryRow("SELECT setting_value FROM settings WHERE setting_key=?", setting.key).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if next := moveSetting(raw, m, keep); next != raw {
			plan.Changes = append(plan.Changes, IPMoveChange{Kind: "setting", Ref: setting.key, Label: setting.label, Old: raw, New: next})
		}
	}
	for _, list := range []struct{ kind, query string }{
		{"reseller_ip", "SELECT i.id,i.ip_address,u.username FROM reseller_ips i JOIN resellers r ON r.id=i.reseller_id JOIN users u ON u.id=r.user_id ORDER BY i.id"},
		{"reserved_ip", "SELECT address,address,note FROM reserved_ips ORDER BY address"},
		{"account", "SELECT id,ip_address,domain FROM accounts WHERE status<>'terminated' ORDER BY id"},
	} {
		if err := eachRow(db, list.query, func(rows *sql.Rows) error {
			c := IPMoveChange{Kind: list.kind}
			if err := rows.Scan(&c.Ref, &c.Old, &c.Label); err != nil {
				return err
			}
			if to, ok := m.move(c.Old); ok {
				c.New = to
				plan.Changes = append(plan.Changes, c)
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	names, err := nameserverNames(db)
	if err != nil {
		return nil, err
	}
	moved := map[int64]bool{}
	// A and AAAA before TXT (by type): the "a" of an SPF record follows the addresses of its zone.
	err = eachRow(db, `SELECT r.id,r.zone_id,z.domain,r.name,r.type,r.content,r.ttl FROM dns_records r JOIN dns_zones z ON z.id=r.zone_id
		WHERE r.status='active' AND (r.type IN ('A','AAAA') OR r.type='TXT' AND r.content LIKE '%v=spf1%') ORDER BY z.domain,r.zone_id,r.type,r.id`, func(rows *sql.Rows) error {
		c := IPMoveChange{Kind: "record"}
		var name, typ string
		if err := rows.Scan(&c.Ref, &c.ZoneID, &c.Zone, &name, &typ, &c.Old, &c.ttl); err != nil {
			return err
		}
		c.Label = name + " " + typ
		if typ == "TXT" {
			var ranges []string
			c.New, ranges = moveSPF(c.Old, m, keep, moved[c.ZoneID])
			if len(ranges) > 0 {
				plan.Ranges = append(plan.Ranges, IPMoveChange{Kind: "range", Zone: c.Zone, Label: c.Label, Old: strings.Join(ranges, " ")})
			}
			if c.New == c.Old {
				return nil
			}
		} else {
			to, ok := m.move(c.Old)
			if !ok {
				return nil
			}
			c.New = to
			moved[c.ZoneID] = true
			full := strings.ToLower(strings.TrimSuffix(name, "."))
			if full == "@" {
				full = c.Zone
			} else if !strings.HasSuffix(name, ".") {
				full += "." + c.Zone
			}
			if names[full] {
				plan.Glue = append(plan.Glue, IPMoveChange{Kind: "glue", Zone: c.Zone, Label: full, Old: c.Old, New: c.New})
			}
		}
		plan.MaxTTL = max(plan.MaxTTL, c.ttl)
		plan.Changes = append(plan.Changes, c)
		return nil
	})
	return plan, err
}

func eachRow(db *sql.DB, query string, use func(*sql.Rows) error, args ...any) error {
	rows, err := db.Query(query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := use(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// moveSetting changes the old addresses in a setting's JSON: an address, or the records of the zone
// template. Anything else comes back as it was.
func moveSetting(raw string, m ipMap, keep []netip.Addr) string {
	var ip string
	if json.Unmarshal([]byte(raw), &ip) == nil {
		if to, ok := m.move(ip); ok {
			return `"` + to + `"`
		}
		return raw
	}
	var records []map[string]any
	if json.Unmarshal([]byte(raw), &records) != nil {
		return raw
	}
	changed := false
	for _, r := range records {
		for name, value := range r {
			text, _ := value.(string)
			if !strings.EqualFold(name, "content") {
				continue
			}
			next, ok := m.move(text)
			if !ok {
				next, _ = moveSPF(text, m, keep, false)
			}
			if next != text {
				r[name], changed = next, true
			}
		}
	}
	out, err := json.Marshal(records)
	if !changed || err != nil {
		return raw
	}
	return string(out)
}

// nameserverNames are the host names that zones of this panel use as name servers.
func nameserverNames(db *sql.DB) (map[string]bool, error) {
	names := map[string]bool{}
	add := func(name string) { names[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))] = true }
	err := eachRow(db, `SELECT content FROM dns_records WHERE type='NS' UNION SELECT primary_ns FROM dns_zones
		UNION SELECT nameserver1 FROM resellers UNION SELECT nameserver2 FROM resellers`, func(rows *sql.Rows) error {
		var name string
		err := rows.Scan(&name)
		add(name)
		return err
	})
	if err != nil {
		return nil, err
	}
	var raw []byte
	var list []string
	if db.QueryRow("SELECT setting_value FROM settings WHERE setting_key='dns.nameservers'").Scan(&raw) == nil && json.Unmarshal(raw, &list) == nil {
		for _, name := range list {
			add(name)
		}
	}
	delete(names, "")
	return names, nil
}
