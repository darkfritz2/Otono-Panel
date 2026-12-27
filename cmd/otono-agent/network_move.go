package main

// Addresses on the network cards (docs/IP_ADDRESSES.md): adding and removing one, and moving the
// server to new ones, the part that touches the network.
// Losing the network is the worst case, so:
//   - a new address is only ever added, next to the old ones; no connection is started again and
//     no default route changes;
//   - an old address is first taken off the running card only. The NetworkManager profile still has
//     it, so a timer and a reboot both bring it back, until the administrator confirms over
//     another address. Only then it leaves the profile.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/layout"
)

const (
	ipRemoveUnit         = "otono-ip-restore"
	ipRemoveConfirmAfter = 5 * time.Minute
)

var (
	networkMoveMu sync.Mutex
	ipRemoveState = "/var/lib/otono/ip-remove.json" // a variable for the tests
	ifaceRE       = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	nmUUIDRE      = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
)

// ipLink and ipRoute are what "ip -j addr" and "ip -j route" print.
type ipLink struct {
	Name  string `json:"ifname"`
	Addrs []struct {
		Local   string `json:"local"`
		Bits    int    `json:"prefixlen"`
		Scope   string `json:"scope"`
		Dynamic bool   `json:"dynamic"`
	} `json:"addr_info"`
}

type ipRoute struct {
	Type     string `json:"type"`
	Dst      string `json:"dst"`
	Gateway  string `json:"gateway"`
	Dev      string `json:"dev"`
	Protocol string `json:"protocol"`
	Source   string `json:"prefsrc"`
}

// cardAddress is one global address on a network card.
type cardAddress struct {
	prefix  netip.Prefix // the address itself with its length, not masked
	iface   string
	dynamic bool
}

func cardAddresses(links []ipLink) []cardAddress {
	out := []cardAddress{}
	for _, l := range links {
		if l.Name == "lo" {
			continue
		}
		for _, a := range l.Addrs {
			addr, err := netip.ParseAddr(a.Local)
			if err != nil || a.Scope != "global" {
				continue
			}
			out = append(out, cardAddress{netip.PrefixFrom(addr, a.Bits), l.Name, a.Dynamic})
		}
	}
	return out
}

// networkNow reads the cards, the routes and the addresses outgoing connections leave from.
func networkNow() (cards []cardAddress, routes []ipRoute, sources []netip.Addr, dev map[bool]string, err error) {
	read := func(into any, args ...string) error {
		out, err := runFor(20*time.Second, "ip", append([]string{"-j"}, args...)...)
		if err != nil {
			return fmt.Errorf("ip %s: %s", strings.Join(args, " "), lastLines(out, 2))
		}
		if strings.TrimSpace(out) == "" {
			return nil
		}
		return json.Unmarshal([]byte(out), into)
	}
	var links []ipLink
	if err = read(&links, "addr", "show"); err != nil {
		return
	}
	dev = map[bool]string{}
	for _, family := range []struct{ flag, outside string }{{"-4", "1.1.1.1"}, {"-6", "2606:4700::1111"}} {
		var list, way []ipRoute
		if err = read(&list, family.flag, "route", "show", "table", "all"); err != nil {
			return
		}
		routes = append(routes, list...)
		// A lookup only, nothing is sent. An error is a server without a route out in this family.
		if read(&way, family.flag, "route", "get", family.outside) == nil && len(way) > 0 {
			if a, perr := netip.ParseAddr(way[0].Source); perr == nil {
				sources = append(sources, a)
				dev[a.Is4()] = way[0].Dev
			}
		}
	}
	return cardAddresses(links), routes, sources, dev, nil
}

// removeProblem says why these addresses may not be taken off the cards, or "". promote reports
// whether the kernel keeps the other addresses of a network when its first one goes.
func removeProblem(cards []cardAddress, routes []ipRoute, sources, remove []netip.Addr, promote func(iface string) bool) string {
	if len(remove) == 0 {
		return "no address to remove"
	}
	for _, addr := range remove {
		i := slices.IndexFunc(cards, func(c cardAddress) bool { return c.prefix.Addr() == addr })
		if i < 0 {
			return fmt.Sprintf("%s is not on a network card of this server", addr)
		}
		own := cards[i]
		if own.dynamic {
			return fmt.Sprintf("%s comes from DHCP or router announcements: it would return by itself, change it there", addr)
		}
		if slices.Contains(sources, addr) {
			return fmt.Sprintf("%s is the address this server's own connections leave from (the source of the default route). Make another address the first one, or change the gateway, at the provider and in NetworkManager; then try again", addr)
		}
		rest := []cardAddress{} // what stays on this card in this family
		for _, c := range cards {
			if c.iface == own.iface && c.prefix.Addr().Is4() == addr.Is4() && !slices.Contains(remove, c.prefix.Addr()) {
				rest = append(rest, c)
			}
		}
		if len(rest) == 0 {
			return fmt.Sprintf("%s is the last address of its kind on %s", addr, own.iface)
		}
		inNet := func(a netip.Addr) bool { return own.prefix.Contains(a) }
		for _, r := range routes {
			if r.Type != "" && r.Type != "unicast" { // the kernel's own local and broadcast entries
				continue
			}
			if source, err := netip.ParseAddr(r.Source); err == nil && source == addr {
				dst, err := netip.ParsePrefix(r.Dst)
				connected := r.Protocol == "kernel" && err == nil && dst == own.prefix.Masked()
				if !connected || slices.ContainsFunc(rest, func(c cardAddress) bool { return inNet(c.prefix.Addr()) }) {
					return fmt.Sprintf("the route to %s uses %s as its source: change that route first", r.Dst, addr)
				}
			}
			// Without an address in the gateway's network the gateway cannot be reached.
			if gw, err := netip.ParseAddr(r.Gateway); err == nil && !gw.IsLinkLocalUnicast() && inNet(gw) &&
				!slices.ContainsFunc(rest, func(c cardAddress) bool { return c.prefix.Contains(gw) }) {
				return fmt.Sprintf("the gateway %s is reached through the network of %s, and no other address is in it", r.Gateway, addr)
			}
		}
		if addr.Is4() && !promote(own.iface) && slices.ContainsFunc(rest, func(c cardAddress) bool { return c.prefix.Masked() == own.prefix.Masked() }) {
			return fmt.Sprintf("the kernel would drop the other addresses of %s too: set net.ipv4.conf.%s.promote_secondaries=1 first", own.prefix.Masked(), own.iface)
		}
	}
	return ""
}

func promotesSecondaries(iface string) bool {
	for _, name := range []string{"all", iface} {
		if raw, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + name + "/promote_secondaries"); err == nil && strings.TrimSpace(string(raw)) == "1" {
			return true
		}
	}
	return false
}

// networkMove is the op network.move: {action: status|attach|detach|add|files|layout|remove|confirm|restore}.
func networkMove(payload map[string]any) (map[string]any, error) {
	networkMoveMu.Lock()
	defer networkMoveMu.Unlock()
	switch str(payload, "action") {
	case "status":
		addrs, err := payloadAddrs(payload["addresses"])
		if err != nil {
			return nil, err
		}
		return networkMoveStatus(addrs)
	case "attach", "detach":
		addrs, err := payloadAddrs(payload["addresses"])
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, errors.New("no address given")
		}
		if str(payload, "action") == "detach" {
			return networkDetach(addrs[0])
		}
		return networkAttach(addrs, str(payload, "interface"), payload["force"] == true)
	case "add":
		pairs, err := payloadPairs(payload)
		if err != nil {
			return nil, err
		}
		return networkMoveAdd(pairs)
	case "files":
		pairs, err := payloadPairs(payload)
		if err != nil {
			return nil, err
		}
		return networkMoveFiles("/etc/hosts", panelEnvFile, pairs)
	case "layout":
		// Sites listen on every address (docs/WEB_SERVER.md): only the account's record changes.
		username := str(payload, "username")
		addr, err := netip.ParseAddr(str(payload, "ipAddress"))
		if err != nil || addr.Zone() != "" || !usernameRE.MatchString(username) {
			return nil, errors.New("invalid account or address")
		}
		return map[string]any{"username": username}, layout.Default().UpdateIP(username, addr.String())
	case "remove":
		addrs, err := payloadAddrs(payload["addresses"])
		if err != nil {
			return nil, err
		}
		return networkMoveRemove(addrs)
	case "confirm":
		return networkMoveConfirm()
	case "restore":
		return map[string]any{"restored": true}, ipRemoveRestore()
	}
	return nil, errors.New("unknown action")
}

// payloadAddrs reads a list of plain addresses that may stand on a network card.
func payloadAddrs(value any) ([]netip.Addr, error) {
	raw, _ := value.([]any)
	if len(raw) > 64 {
		return nil, errors.New("too many addresses")
	}
	out := []netip.Addr{}
	for _, v := range raw {
		text, _ := v.(string)
		addr, err := netip.ParseAddr(text)
		if err != nil || addr.Zone() != "" || addr.Is4In6() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
			return nil, fmt.Errorf("invalid address %q", text)
		}
		out = append(out, addr)
	}
	return out, nil
}

func payloadPairs(payload map[string]any) ([][2]netip.Addr, error) {
	raw, _ := payload["pairs"].([]any)
	out := [][2]netip.Addr{}
	for _, v := range raw {
		m, _ := v.(map[string]any)
		pair, err := payloadAddrs([]any{m["from"], m["to"]})
		if err != nil {
			return nil, err
		}
		if pair[0] == pair[1] || pair[0].Is4() != pair[1].Is4() {
			return nil, errors.New("invalid address pair")
		}
		out = append(out, [2]netip.Addr{pair[0], pair[1]})
	}
	if len(out) == 0 || len(out) > 64 {
		return nil, errors.New("give 1 to 64 address pairs")
	}
	return out, nil
}

// ---- NetworkManager ----

// nmProfile returns the saved connection of a card and its addresses. A connection that exists only
// in memory (made for a card NetworkManager does not manage) would not survive a reboot.
func nmProfile(iface string) (uuid string, addresses []string, err error) {
	if !ifaceRE.MatchString(iface) {
		return "", nil, errors.New("invalid interface")
	}
	out, err := runFor(20*time.Second, "nmcli", "-g", "GENERAL.CON-UUID", "device", "show", iface)
	uuid = strings.TrimSpace(out)
	if err != nil || !nmUUIDRE.MatchString(uuid) {
		return "", nil, fmt.Errorf("NetworkManager has no connection for %s. Add the address yourself, so that it stays after a reboot, then go on", iface)
	}
	list, err := runFor(20*time.Second, "nmcli", "-t", "-e", "no", "-f", "UUID,FILENAME", "connection", "show")
	if err != nil || !strings.Contains("\n"+list, "\n"+uuid+":/etc/") {
		return "", nil, fmt.Errorf("the NetworkManager connection of %s is not saved in /etc, so a change would be lost at a reboot", iface)
	}
	out, err = runFor(20*time.Second, "nmcli", "-e", "no", "-g", "ipv4.addresses,ipv6.addresses", "connection", "show", "uuid", uuid)
	if err != nil {
		return "", nil, fmt.Errorf("read the NetworkManager connection: %s", lastLines(out, 2))
	}
	return uuid, nmAddresses(out), nil
}

// nmAddresses splits what nmcli prints: one line per property, "a/24, b/32".
func nmAddresses(out string) []string {
	list := []string{}
	for _, word := range strings.FieldsFunc(out, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		if p, err := netip.ParsePrefix(word); err == nil {
			list = append(list, p.String())
		}
	}
	return list
}

// nmModifyArgs adds (+) or takes out (-) one address. "connection modify" writes the profile only:
// the running card is not touched until the connection starts again.
func nmModifyArgs(uuid, sign string, p netip.Prefix) []string {
	family := "ipv4"
	if p.Addr().Is6() {
		family = "ipv6"
	}
	return []string{"connection", "modify", "uuid", uuid, sign + family + ".addresses", p.String()}
}

func nmModify(uuid, sign string, p netip.Prefix) error {
	if out, err := runFor(30*time.Second, "nmcli", nmModifyArgs(uuid, sign, p)...); err != nil {
		return fmt.Errorf("NetworkManager: %s", lastLines(out, 2))
	}
	return nil
}

// ---- steps ----

func networkMoveStatus(addrs []netip.Addr) (map[string]any, error) {
	cards, _, sources, _, err := networkNow()
	if err != nil {
		return nil, err
	}
	saved := map[string][]string{}
	list := []map[string]any{}
	for _, c := range cards {
		if _, ok := saved[c.iface]; !ok {
			_, saved[c.iface], _ = nmProfile(c.iface) // without NetworkManager: shown as not saved
		}
		list = append(list, map[string]any{"address": c.prefix.Addr().String(), "bits": c.prefix.Bits(), "interface": c.iface,
			"dynamic": c.dynamic, "saved": c.dynamic || slices.Contains(saved[c.iface], c.prefix.String())})
	}
	from := []string{}
	for _, s := range sources {
		from = append(from, s.String())
	}
	out := map[string]any{"cards": list, "sources": from, "mentions": addressMentions(mentionFiles(), addrs)}
	if state, err := readIPRemove(); err == nil {
		out["pending"] = state
	}
	return out, nil
}

// networkMoveAdd puts each new address on the card of its old one, as a host address (/32, /128):
// that adds no route, and the address connections leave from stays the same.
func networkMoveAdd(pairs [][2]netip.Addr) (map[string]any, error) {
	added := []string{}
	for _, pair := range pairs {
		cards, routes, _, dev, err := networkNow()
		if err == nil {
			err = gatewayAmong(routes, []netip.Addr{pair[1]})
		}
		if err != nil {
			return nil, err
		}
		iface := dev[pair[0].Is4()]
		for _, c := range cards {
			if c.prefix.Addr() == pair[0] {
				iface = c.iface
			}
		}
		if err := putAddress(cards, pair[1], iface); err != nil {
			return nil, fmt.Errorf("%s: %w (added: %s)", pair[1], err, strings.Join(added, ", "))
		}
		added = append(added, pair[1].String())
	}
	return map[string]any{"added": added}, nil
}

// putAddress saves an address in the NetworkManager profile of a card and puts it on the running
// card. One that is on a card already is only saved, as it is there.
func putAddress(cards []cardAddress, addr netip.Addr, iface string) error {
	host, live := netip.PrefixFrom(addr, addr.BitLen()), false
	for _, c := range cards {
		if c.prefix.Addr() == addr {
			iface, host, live = c.iface, c.prefix, true
		}
	}
	if iface == "" {
		return errors.New("no network card found for it")
	}
	uuid, saved, err := nmProfile(iface)
	if err != nil {
		return err
	}
	// The profile first: when it refuses, the running card was not touched.
	inProfile := slices.Contains(saved, host.String())
	if !inProfile {
		if err := nmModify(uuid, "+", host); err != nil {
			return err
		}
	}
	if !live {
		if _, err := networkIP(map[string]any{"action": "add", "address": host.String(), "interface": iface, "keepSource": true}); err != nil {
			if !inProfile {
				err = errors.Join(err, nmModify(uuid, "-", host))
			}
			return err
		}
	}
	return nil
}

// networkAttach adds addresses to a card (iface "": the one connections leave from). An address
// that another machine in the network answers for (inUse), or for which that could not be found out
// (unchecked), is not added unless force is set: both machines would lose connections. The answer
// then lists them and nothing was changed.
func networkAttach(addrs []netip.Addr, iface string, force bool) (map[string]any, error) {
	cards, routes, _, dev, err := networkNow()
	if err != nil {
		return nil, err
	}
	if err := gatewayAmong(routes, addrs); err != nil { // also with force
		return nil, err
	}
	if iface != "" && !slices.ContainsFunc(cards, func(c cardAddress) bool { return c.iface == iface }) {
		return nil, fmt.Errorf("this server has no network card %q with an address", iface)
	}
	card := func(addr netip.Addr) string {
		if iface != "" {
			return iface
		}
		return dev[addr.Is4()]
	}
	fresh := []netip.Addr{}
	for _, addr := range addrs {
		i := slices.IndexFunc(cards, func(c cardAddress) bool { return c.prefix.Addr() == addr })
		if i < 0 {
			fresh = append(fresh, addr)
		} else if cards[i].dynamic {
			return nil, fmt.Errorf("%s comes from DHCP or router announcements: it cannot be saved here", addr)
		}
	}
	if !force {
		inUse, unchecked := []string{}, []string{}
		out, errs := arpingAll(fresh, card, "-D", "-c", "2", "-w", "2")
		for i := range fresh {
			if strings.Contains(strings.ToLower(out[i]), "reply from") { // it also exits with 1 then
				inUse = append(inUse, fresh[i].String())
			} else if errs[i] != nil {
				unchecked = append(unchecked, fresh[i].String())
			}
		}
		if len(inUse)+len(unchecked) > 0 {
			return map[string]any{"added": []string{}, "inUse": inUse, "unchecked": unchecked}, nil
		}
	}
	added := []string{}
	for _, addr := range addrs {
		if err := putAddress(cards, addr, card(addr)); err != nil {
			return nil, fmt.Errorf("%s: %w (added: %s)", addr, err, strings.Join(added, ", "))
		}
		added = append(added, addr.String())
	}
	// The router may still send an address that moved here to the machine that had it before.
	arpingAll(fresh, card, "-U", "-c", "1", "-w", "1")
	return map[string]any{"added": added, "inUse": []string{}}, nil
}

// gatewayAmong refuses the gateway as an address of the server: it would take itself for the router
// and reach nothing outside.
func gatewayAmong(routes []ipRoute, addrs []netip.Addr) error {
	for _, r := range routes {
		if gw, err := netip.ParseAddr(r.Gateway); err == nil && slices.Contains(addrs, gw) {
			return fmt.Errorf("%s is the gateway of this server: it can never be an address of the server itself", gw)
		}
	}
	return nil
}

// arpingAll runs arping for each address at once and returns what each printed and its error.
// shortcut: IPv4 only and best effort; add ndisc6 when IPv6 addresses move between servers.
func arpingAll(addrs []netip.Addr, card func(netip.Addr) string, args ...string) ([]string, []error) {
	out, errs := make([]string, len(addrs)), make([]error, len(addrs))
	var wait sync.WaitGroup
	for i, addr := range addrs {
		if !addr.Is4() || card(addr) == "" {
			continue
		}
		wait.Add(1)
		go func() {
			defer wait.Done()
			out[i], errs[i] = runFor(10*time.Second, "arping", append(slices.Clone(args), "-I", card(addr), addr.String())...)
		}()
	}
	wait.Wait()
	return out, errs
}

// networkDetach takes one address off its card and out of the saved profile. Everything the server
// itself needs refuses it (removeProblem); who uses it in the panel is checked there.
func networkDetach(addr netip.Addr) (map[string]any, error) {
	cards, routes, sources, _, err := networkNow()
	if err != nil {
		return nil, err
	}
	if problem := removeProblem(cards, routes, sources, []netip.Addr{addr}, promotesSecondaries); problem != "" {
		return nil, errors.New(problem)
	}
	// A service told to listen on it would not start again, sshd among them.
	if m := addressMentions(mentionFiles(), []netip.Addr{addr}); len(m) > 0 {
		return nil, fmt.Errorf("%s still names %s (line %v): change it first", m[0]["file"], addr, m[0]["line"])
	}
	own := cards[slices.IndexFunc(cards, func(c cardAddress) bool { return c.prefix.Addr() == addr })]
	uuid, saved, err := nmProfile(own.iface)
	if err != nil {
		return nil, fmt.Errorf("%s was not removed, because it could return after a reboot: %w", addr, err)
	}
	gone := []netip.Prefix{}
	back := func(err error) (map[string]any, error) {
		for _, p := range gone {
			err = errors.Join(err, nmModify(uuid, "+", p))
		}
		return nil, err
	}
	for _, text := range saved {
		p, err := netip.ParsePrefix(text)
		if err != nil || p.Addr() != addr {
			continue
		}
		if err := nmModify(uuid, "-", p); err != nil {
			return back(err)
		}
		gone = append(gone, p)
	}
	if _, err := networkIP(map[string]any{"action": "remove", "address": own.prefix.String(), "interface": own.iface}); err != nil {
		return back(err)
	}
	return map[string]any{"removed": []string{addr.String()}}, nil
}

// ipRemovePending is an address removal that waits to be confirmed.
type ipRemovePending struct {
	Until time.Time `json:"until"`
	Items []struct {
		Address   string `json:"address"`
		Interface string `json:"interface"`
	} `json:"items"`
}

func readIPRemove() (ipRemovePending, error) {
	var p ipRemovePending
	raw, err := os.ReadFile(ipRemoveState)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, err
	}
	for _, item := range p.Items { // goes into a shell script
		if _, err := netip.ParsePrefix(item.Address); err != nil || !ifaceRE.MatchString(item.Interface) {
			return p, errors.New("invalid " + ipRemoveState)
		}
	}
	return p, nil
}

// ipRestoreScript puts the addresses back on the running card. It runs from a systemd timer, so it
// works even when neither the panel nor the agent can be reached.
func ipRestoreScript(p ipRemovePending) string {
	script := ""
	for _, item := range p.Items {
		nodad := "" // and for IPv6 not the new source of outgoing connections (networkIP, keepSource)
		if strings.Contains(item.Address, ":") {
			nodad = " nodad preferred_lft 0"
		}
		script += "ip addr add " + item.Address + " dev " + item.Interface + nodad + " 2>/dev/null; "
	}
	return script + "rm -f " + ipRemoveState
}

func networkMoveRemove(addrs []netip.Addr) (map[string]any, error) {
	if fileExists(ipRemoveState) {
		return nil, errors.New("addresses were taken off already and wait for your answer")
	}
	cards, routes, sources, _, err := networkNow()
	if err != nil {
		return nil, err
	}
	if problem := removeProblem(cards, routes, sources, addrs, promotesSecondaries); problem != "" {
		return nil, errors.New(problem)
	}
	if m := addressMentions(mentionFiles(), addrs); len(m) > 0 {
		return nil, fmt.Errorf("%s still names %s (line %v): change it first", m[0]["file"], m[0]["address"], m[0]["line"])
	}
	pending := ipRemovePending{Until: time.Now().Add(ipRemoveConfirmAfter).UTC().Truncate(time.Second)}
	for _, c := range cards {
		if slices.Contains(addrs, c.prefix.Addr()) {
			if !ifaceRE.MatchString(c.iface) {
				return nil, errors.New("invalid interface")
			}
			pending.Items = append(pending.Items, struct {
				Address   string `json:"address"`
				Interface string `json:"interface"`
			}{c.prefix.String(), c.iface})
		}
	}
	raw, _ := json.Marshal(pending)
	if err := writeFileAtomic(ipRemoveState, raw, 0600); err != nil {
		return nil, err
	}
	// The way back first: if the removal cuts the administrator off, the addresses return.
	_, _ = runFor(30*time.Second, "systemctl", "stop", ipRemoveUnit+".timer")
	_, _ = runFor(30*time.Second, "systemctl", "reset-failed", ipRemoveUnit+".service")
	if out, err := runFor(30*time.Second, "systemd-run", "--unit="+ipRemoveUnit, "--on-active="+strconv.Itoa(int(ipRemoveConfirmAfter.Seconds())), "--timer-property=AccuracySec=1s", "--description=Otono Panel: put the old addresses back unless confirmed", "/bin/sh", "-c", ipRestoreScript(pending)); err != nil {
		_ = os.Remove(ipRemoveState)
		return nil, fmt.Errorf("schedule the way back: %s", lastLines(out, 2))
	}
	for _, item := range pending.Items {
		if out, err := runFor(20*time.Second, "ip", "addr", "del", item.Address, "dev", item.Interface); err != nil {
			return nil, errors.Join(fmt.Errorf("remove %s: %s; nothing changed", item.Address, lastLines(out, 2)), ipRemoveRestore())
		}
	}
	// Nothing else may have gone with them.
	after, _, sourcesAfter, _, err := networkNow()
	if err == nil && (len(after) != len(cards)-len(pending.Items) || !slices.Equal(sources, sourcesAfter)) {
		err = errors.New("the kernel changed more than these addresses")
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("%w; the addresses are back", err), ipRemoveRestore())
	}
	return map[string]any{"pending": pending}, nil
}

// ipRemoveRestore puts the removed addresses back now.
func ipRemoveRestore() error {
	pending, err := readIPRemove()
	if err != nil {
		return fmt.Errorf("no removal waits for an answer: %w", err)
	}
	_, err = runFor(time.Minute, "/bin/sh", "-c", ipRestoreScript(pending))
	_, _ = runFor(30*time.Second, "systemctl", "stop", ipRemoveUnit+".timer") // after the restore: the timer is the safety net
	return err
}

// networkMoveConfirm makes the removal permanent: the timer stops, then the addresses leave the
// NetworkManager profile.
func networkMoveConfirm() (map[string]any, error) {
	pending, err := readIPRemove()
	if err != nil || !unitActive(ipRemoveUnit+".timer") {
		return nil, errors.New("the time to confirm is over: the old addresses are back")
	}
	if out, err := runFor(30*time.Second, "systemctl", "stop", ipRemoveUnit+".timer"); err != nil {
		return nil, fmt.Errorf("stop the timer: %s", lastLines(out, 2))
	}
	if !fileExists(ipRemoveState) { // the timer ran in the moment before it was stopped
		return nil, errors.New("the time to confirm is over: the old addresses are back")
	}
	removed, notes := []string{}, []string{}
	undo := []func(){}
	for _, item := range pending.Items {
		prefix := netip.MustParsePrefix(item.Address) // checked by readIPRemove
		removed = append(removed, prefix.Addr().String())
		uuid, saved, err := nmProfile(item.Interface)
		if err != nil || !slices.Contains(saved, prefix.String()) {
			notes = append(notes, fmt.Sprintf("%s is not in the NetworkManager connection of %s. If something else adds it at boot, take it out there", prefix.Addr(), item.Interface))
			continue
		}
		if err := nmModify(uuid, "-", prefix); err != nil {
			for _, f := range undo {
				f()
			}
			return nil, errors.Join(fmt.Errorf("%w; the old addresses are back", err), ipRemoveRestore())
		}
		undo = append(undo, func() { _ = nmModify(uuid, "+", prefix) })
	}
	_ = os.Remove(ipRemoveState)
	return map[string]any{"removed": removed, "notes": notes}, nil
}

// ipRemoveRecover runs at agent start: a removal nobody confirmed and whose timer is gone (a
// reboot) is taken back.
func ipRemoveRecover() {
	networkMoveMu.Lock() // a confirm may arrive right after the start
	defer networkMoveMu.Unlock()
	if fileExists(ipRemoveState) && !unitActive(ipRemoveUnit+".timer") {
		_ = ipRemoveRestore()
	}
}

// ---- files that name an address ----

// networkMoveFiles changes the old address to the new one in the two places the panel itself wrote:
// the host name's line in /etc/hosts and OTONO_PUBLIC_URL. The answer names what changed.
func networkMoveFiles(hosts, env string, pairs [][2]netip.Addr) (map[string]any, error) {
	changes := []map[string]any{}
	swap := func(text string) (string, bool) {
		addr, err := netip.ParseAddr(strings.Trim(text, "[]"))
		if err != nil {
			return "", false
		}
		for _, p := range pairs {
			if p[0] == addr {
				return p[1].String(), true
			}
		}
		return "", false
	}
	edit := func(path, kind string, line func(string) (string, bool)) error {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lines := strings.Split(string(raw), "\n")
		changed := false
		for i, l := range lines {
			if next, ok := line(l); ok {
				changes = append(changes, map[string]any{"kind": kind, "old": l, "new": next})
				lines[i], changed = next, true
			}
		}
		if !changed {
			return nil
		}
		if err := writeKeepingOwner(path, []byte(strings.Join(lines, "\n"))); err != nil {
			return err
		}
		_, _ = runFor(20*time.Second, "restorecon", path) // the new file has the folder's label; /etc/hosts has its own
		return nil
	}
	if err := edit(hosts, "hosts", func(l string) (string, bool) {
		f := strings.Fields(l)
		if !strings.HasSuffix(l, "# otono-hostname") || len(f) == 0 {
			return "", false
		}
		next, ok := swap(f[0])
		return next + strings.TrimPrefix(strings.TrimLeft(l, " \t"), f[0]), ok
	}); err != nil {
		return nil, fmt.Errorf("%s: %w", hosts, err)
	}
	if err := edit(env, "env", func(l string) (string, bool) {
		value, found := strings.CutPrefix(l, "OTONO_PUBLIC_URL=")
		u, err := url.Parse(strings.Trim(value, `"'`))
		if !found || err != nil {
			return "", false
		}
		next, ok := swap(u.Hostname())
		if !ok {
			return "", false
		}
		if strings.Contains(next, ":") {
			next = "[" + next + "]"
		}
		if u.Port() != "" {
			next += ":" + u.Port()
		}
		return strings.Replace(l, u.Host, next, 1), true
	}); err != nil {
		return nil, fmt.Errorf("%s: %w", env, err)
	}
	return map[string]any{"changes": changes}, nil
}

// mentionFiles are the configurations of services that could be bound to one address.
func mentionFiles() []string {
	files := []string{}
	for _, glob := range []string{"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf", "/etc/postfix/main.cf", "/etc/postfix/master.cf", "/etc/dovecot/dovecot.conf", "/etc/dovecot/conf.d/*.conf",
		"/etc/named.conf", "/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d/*.conf", "/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/my.cnf", "/etc/my.cnf.d/*.cnf",
		"/etc/pure-ftpd/pure-ftpd.conf", "/etc/proftpd.conf", "/etc/vsftpd/vsftpd.conf", "/usr/local/lsws/conf/httpd_config.conf", "/usr/local/lsws/conf/httpd_config.xml"} {
		found, _ := filepath.Glob(glob)
		files = append(files, found...)
	}
	return files
}

// addressMentions lists the lines, comments left out, that name one of the addresses.
func addressMentions(files []string, addrs []netip.Addr) []map[string]any {
	out := []map[string]any{}
	if len(addrs) == 0 {
		return out
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		for n, line := range strings.Split(string(raw), "\n") {
			if t := strings.TrimSpace(line); t == "" || t[0] == '#' || t[0] == ';' {
				continue
			}
			for _, word := range strings.FieldsFunc(line, func(r rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF:.", r) }) {
				addr, err := netip.ParseAddr(word)
				if err != nil {
					withPort, perr := netip.ParseAddrPort(word)
					if perr != nil {
						continue
					}
					addr = withPort.Addr()
				}
				if slices.Contains(addrs, addr) && len(out) < 50 {
					out = append(out, map[string]any{"file": file, "line": n + 1, "address": addr.String()})
				}
			}
		}
	}
	return out
}
