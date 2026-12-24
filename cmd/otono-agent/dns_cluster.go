// DNS cluster: the other name servers (peers) that copy this server's zones.
//
// Every zone answers transfers signed with the cluster key and tells the peers about a change. The
// list of zones is a zone itself (a catalog zone, RFC 9432), which the peers copy too, so a zone
// made or removed here appears or goes there without a change on the peer. A peer is set up once,
// with the lines of dnsClusterInfo; any server that knows catalog zones works (BIND 9.18, Knot 3,
// PowerDNS 4.7).

package main

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	dnsClusterState = "/etc/otono/dns-cluster.json" // holds the key: root only
	// Not *.zone: drift.facts lists those as customer zones.
	catalogZoneFile = zoneDir + "/otono-cluster.catalog"
	namedConf       = "/etc/named.conf"
)

// dnsCluster is the saved state. Catalog names the catalog zone and the key; it stays when the
// hostname changes, as the peers have it in their configuration.
type dnsCluster struct {
	Catalog string   `json:"catalog"`
	Secret  string   `json:"secret"`
	Peers   []string `json:"peers"`  // "ip port"
	Public  bool     `json:"public"` // named answers everybody for the panel's zones
	// OwnTransfers: named.conf has an allow-transfer of the administrator. It stays in force while
	// there are no peers; with peers, the zones allow the key only.
	OwnTransfers bool `json:"-"`
}

// readDNSCluster returns the state; a server without a cluster has none. An unreadable one is an
// error: going on would take the peers out of every zone.
func readDNSCluster() (dnsCluster, error) {
	var c dnsCluster
	conf, _ := os.ReadFile(namedConf)
	c.OwnTransfers = ownTransferRE.Match(conf)
	raw, err := os.ReadFile(dnsClusterState)
	if os.IsNotExist(err) {
		return c, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &c)
	}
	return c, err
}

var ownTransferRE = regexp.MustCompile(`(?m)^[ \t]*allow-transfer\b`)

func writeDNSCluster(c dnsCluster) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dnsClusterState), 0750); err != nil {
		return err
	}
	temp := dnsClusterState + ".tmp"
	_ = os.Remove(temp)
	if err := os.WriteFile(temp, raw, 0600); err != nil {
		return err
	}
	return renameSynced(temp, dnsClusterState)
}

// clusterPeer reads "address" or "address:port" (port 53). Only an address: the name server
// configuration takes no host names.
func clusterPeer(raw string) (netip.AddrPort, error) {
	raw = strings.TrimSpace(raw)
	if addr, err := netip.ParseAddr(raw); err == nil {
		raw = netip.AddrPortFrom(addr, 53).String()
	}
	peer, err := netip.ParseAddrPort(raw)
	if err != nil || peer.Port() == 0 || peer.Addr().Zone() != "" || peer.Addr().IsUnspecified() || peer.Addr().IsMulticast() {
		return netip.AddrPort{}, errors.New("the peer must be an IP address, or address:port")
	}
	return netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port()), nil
}

// The panel's part of a zone line, between two comments so it can be replaced as a whole.
var clusterClauseRE = regexp.MustCompile(`\s*/\*otono-access\*/.*?/\*end\*/`)

// clusterClause says who may ask for and copy a zone.
func clusterClause(c dnsCluster) string {
	query := ""
	if c.Public {
		query = " allow-query { any; };"
	}
	return " /*otono-access*/" + query + transferClause(c) + " /*end*/"
}

// transferClause lets the peers copy a zone and tells them about changes. Without peers nobody
// copies it: BIND 9.18 lets everybody do so unless it is told not to.
func transferClause(c dnsCluster) string {
	if len(c.Peers) == 0 && c.OwnTransfers {
		return ""
	}
	if len(c.Peers) == 0 {
		return " allow-transfer { none; };"
	}
	out := fmt.Sprintf(" allow-transfer { key \"%s\"; }; also-notify {", c.Catalog)
	for _, peer := range c.Peers {
		addr, port, _ := strings.Cut(peer, " ")
		out += fmt.Sprintf(" %s port %s key \"%s\";", addr, port, c.Catalog)
	}
	return out + " };"
}

// clusterKeyRE matches the key line of any catalog: a renamed one leaves no old key behind.
var clusterKeyRE = regexp.MustCompile(`^key "[^"]*\.otono-cluster" `)

// clusterZonesConf gives every zone line of the include the clause, and adds or removes the
// cluster's key and catalog zone. It returns the zones too, sorted.
func clusterZonesConf(conf string, c dnsCluster) (string, []string) {
	keyStart := fmt.Sprintf("key \"%s\" ", c.Catalog)
	lines, zones := []string{}, []string{}
	for _, line := range strings.Split(conf, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || clusterKeyRE.MatchString(t) || strings.Contains(t, `"`+catalogZoneFile+`"`) {
			continue
		}
		// A hand-wrapped zone of several lines is left as it is.
		if m := zoneLineRE.FindStringSubmatch(t); m != nil && strings.HasSuffix(t, "};") {
			zones = append(zones, strings.ToLower(m[1]))
			// First in the braces: rewriteZoneUpdate (acme_dns.go) works at the end of the line.
			t = clusterClauseRE.ReplaceAllString(t, "")
			start := len(zoneLineRE.FindString(t))
			line = t[:start] + clusterClause(c) + t[start:]
		}
		lines = append(lines, line)
	}
	sort.Strings(zones)
	if len(c.Peers) > 0 {
		lines = append([]string{fmt.Sprintf("%s{ algorithm hmac-sha256; secret \"%s\"; };", keyStart, c.Secret)}, lines...)
		// The catalog names every customer: only the peers may read it.
		lines = append(lines, fmt.Sprintf("zone \"%[1]s\" { type master; file \"%[2]s\"; allow-query { key \"%[1]s\"; };%[3]s };", c.Catalog, catalogZoneFile, transferClause(c)))
	}
	return strings.Join(lines, "\n") + "\n", zones
}

// catalogZone renders the catalog: one PTR per zone under a label made from its name. The two ext
// lines are for BIND, others leave them out: a copy answers everybody, whatever the options of its
// name server say, and nobody copies it from there, which BIND allows by default.
func catalogZone(zones []string, serial int64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "$TTL 300\n@ IN SOA invalid. invalid. ( %d 600 120 604800 300 )\n@ IN NS invalid.\nversion IN TXT \"2\"\nallow-query.ext IN APL 1:0.0.0.0/0 2:::/0\nallow-transfer.ext IN APL !1:0.0.0.0/0 !2:::/0\n", serial)
	for _, zone := range zones {
		sum := sha1.Sum([]byte(zone))
		fmt.Fprintf(&b, "%s.zones IN PTR %s.\n", hex.EncodeToString(sum[:]), zone)
	}
	return b.String()
}

var catalogSerialRE = regexp.MustCompile(`SOA invalid\. invalid\. \( (\d+) `)

// writeCatalogZone writes the catalog when its zones changed, with a higher serial.
func writeCatalogZone(zones []string) error {
	old, _ := os.ReadFile(catalogZoneFile)
	serial := int64(0)
	if m := catalogSerialRE.FindSubmatch(old); m != nil {
		serial, _ = strconv.ParseInt(string(m[1]), 10, 64)
	}
	if serial > 0 && string(old) == catalogZone(zones, serial) {
		return nil
	}
	serial = max(serial+1, time.Now().Unix())
	temp := catalogZoneFile + ".tmp"
	if err := os.WriteFile(temp, []byte(catalogZone(zones, serial)), 0640); err != nil {
		return err
	}
	if out, err := exec.Command("chown", "root:named", temp).CombinedOutput(); err != nil {
		return fmt.Errorf("chown %s: %s", temp, strings.TrimSpace(string(out)))
	}
	if err := os.Chmod(temp, 0640); err != nil { // the agent's umask takes the group's right away
		return err
	}
	_ = exec.Command("chcon", "-t", "named_zone_t", temp).Run()
	return renameSynced(temp, catalogZoneFile)
}

// applyDNSCluster saves the state and writes it to the zone include. When named refuses it, the
// state goes back. Caller holds zonesConfMu.
func applyDNSCluster(c dnsCluster) error {
	before, err := readDNSCluster()
	if err != nil {
		return err
	}
	if err := writeDNSCluster(c); err != nil {
		return err
	}
	raw, err := os.ReadFile(zonesConfPath)
	if os.IsNotExist(err) {
		return nil // no zone yet: the first one gets the clause
	}
	if err == nil {
		err = commitZonesConf(raw, raw)
	}
	if err != nil {
		_ = writeDNSCluster(before)
		return err
	}
	if out, err := exec.Command("systemctl", "reload", "named").CombinedOutput(); err != nil {
		_ = writeDNSCluster(before)
		_ = commitZonesConf(raw, raw)
		return fmt.Errorf("reload named: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// catalogName is the name of a new catalog zone and its key. Servers that copy several catalogs need
// different names, also when the servers have the same host name.
func catalogName(host string, secret []byte) string {
	sum := sha1.Sum(secret)
	return hex.EncodeToString(sum[:4]) + "." + host + ".otono-cluster"
}

// dnsClusterApply is the op dns.cluster.apply: it makes peers the whole list of peers.
func dnsClusterApply(payload map[string]any) (map[string]any, error) {
	peers := []string{}
	for _, raw := range stringList(payload["peers"]) {
		peer, err := clusterPeer(raw)
		if err != nil {
			return nil, err
		}
		peers = append(peers, fmt.Sprintf("%s %d", peer.Addr(), peer.Port()))
	}
	if len(peers) > 20 {
		return nil, errors.New("at most 20 peers")
	}
	zonesConfMu.Lock()
	defer zonesConfMu.Unlock()
	c, err := readDNSCluster()
	if err != nil {
		return nil, err
	}
	c.Peers = peers
	// Until 2026-12-24 the name was the host name alone, the same on every freshly installed server.
	if c.Secret == "" || strings.HasPrefix(c.Catalog, "localhost.") {
		host, _ := os.Hostname()
		host = strings.ToLower(host)
		if !domainRE.MatchString(host) {
			return nil, errors.New("set a full hostname first (Hostname & resolvers)")
		}
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, err
		}
		c.Catalog, c.Secret = catalogName(host, secret), base64.StdEncoding.EncodeToString(secret)
	}
	if err := applyDNSCluster(c); err != nil {
		return nil, err
	}
	// For the panel, which gives them to its other servers (dnsClusterFollow).
	return map[string]any{"peers": len(peers), "catalog": c.Catalog, "secret": c.Secret}, nil
}

// dnsClusterInfo is the op dns.cluster.info: whether others can reach named, and the
// configuration of a peer. It holds the cluster key.
func dnsClusterInfo(map[string]any) (map[string]any, error) {
	c, err := readDNSCluster()
	if err != nil {
		return nil, err
	}
	raw, _ := os.ReadFile(namedConf)
	info := map[string]any{"public": c.Public && !namedLocalOnly(string(raw)), "setup": ""}
	if len(c.Peers) > 0 {
		address := "ADDRESS-OF-THIS-SERVER"
		if out, err := exec.Command("ip", "-4", "route", "get", "192.0.2.1").Output(); err == nil {
			if _, after, ok := strings.Cut(string(out), " src "); ok && len(strings.Fields(after)) > 0 {
				address = strings.Fields(after)[0]
			}
		}
		info["setup"] = clusterPeerSetup(c, address)
	}
	return info, nil
}

// clusterPeerSetup is what a BIND 9.18 peer needs in its named.conf.
func clusterPeerSetup(c dnsCluster, address string) string {
	return fmt.Sprintf(`key "%[1]s" { algorithm hmac-sha256; secret "%[2]s"; };

zone "%[1]s" {
    type secondary;
    primaries { %[3]s key "%[1]s"; };
    file "slaves/%[1]s";
    allow-query { none; };
};

// Inside the options { } block (instead of lines of the same name):
catalog-zones {
    zone "%[1]s" default-primaries { %[3]s key "%[1]s"; } zone-directory "slaves";
};
allow-query { any; };
allow-recursion { localhost; };
`, c.Catalog, c.Secret, address)
}

// The address lists of "listen-on port 53" and "listen-on-v6 port 53" in named.conf.
var namedListenRE = regexp.MustCompile(`(?m)^([ \t]*listen-on(?:-v6)?(?:[ \t]+port[ \t]+53)?[ \t]*)\{[^{}]*\};`)

// namedLocalOnly reports whether named.conf, as the distribution ships it, answers this server only.
func namedLocalOnly(conf string) bool {
	for _, m := range namedListenRE.FindAllString(conf, -1) {
		list := m[strings.Index(m, "{"):]
		for _, word := range strings.FieldsFunc(list, func(r rune) bool { return strings.ContainsRune("{}; \t\n", r) }) {
			if addr, err := netip.ParseAddr(word); err != nil || !addr.IsLoopback() {
				return false
			}
		}
	}
	return namedListenRE.MatchString(conf)
}

// openResolver reports whether named.conf lets everybody resolve any name. BIND takes the first of
// these lists that is set; with none, only the server and its own network may.
func openResolver(conf string) bool {
	if m := regexp.MustCompile(`(?ms)^options \{\n.*?^\};`).FindString(conf); m != "" {
		conf = m // not the lists of a zone
	}
	if regexp.MustCompile(`(?m)^[ \t]*recursion[ \t]+(no|false)[ \t]*;`).MatchString(conf) {
		return false
	}
	for _, option := range []string{"allow-recursion", "allow-query-cache", "allow-query"} {
		if m := regexp.MustCompile(`(?m)^[ \t]*` + option + `\s*\{([^{}]*)\}`).FindStringSubmatch(conf); m != nil {
			return regexp.MustCompile(`(^|[\s;"])(any|0\.0\.0\.0/0|::/0)"?\s*;`).MatchString(m[1])
		}
	}
	return false
}

// dnsPublic is the op dns.public: named listens on every address and answers everybody for the
// panel's zones, and the firewall lets port 53 in. allow-query of the options block stays, so
// strangers get no recursion: an open resolver would be used for attacks.
func dnsPublic(map[string]any) (map[string]any, error) {
	zonesConfMu.Lock()
	defer zonesConfMu.Unlock()
	c, err := readDNSCluster()
	if err != nil {
		return nil, err
	}
	previous, err := os.ReadFile(namedConf)
	if err != nil {
		return nil, err
	}
	conf := string(previous)
	// As named reads it: included files and options on one line too. -x hides the keys.
	parsed, err := exec.Command("named-checkconf", "-px").Output()
	if err != nil {
		return nil, errors.New("named-checkconf does not accept named.conf")
	}
	if openResolver(string(parsed)) {
		return nil, errors.New("named.conf lets everybody use this server as a resolver: set allow-recursion { localhost; } or recursion no first")
	}
	// The zones first: until named listens outside, nobody new can ask for them.
	c.Public = true
	if err := applyDNSCluster(c); err != nil {
		return nil, err
	}
	if namedLocalOnly(conf) {
		conf = namedListenRE.ReplaceAllString(conf, "$1{ any; };")
		if err := writeNamedConf([]byte(conf)); err != nil {
			return nil, err
		}
		if out, err := exec.Command("named-checkconf").CombinedOutput(); err != nil {
			_ = writeNamedConf(previous)
			return nil, fmt.Errorf("named-checkconf: %s", strings.TrimSpace(string(out)))
		}
		if out, err := exec.Command("systemctl", "reload", "named").CombinedOutput(); err != nil {
			_ = writeNamedConf(previous)
			_ = exec.Command("systemctl", "reload", "named").Run()
			return nil, fmt.Errorf("reload named: %s", strings.TrimSpace(string(out)))
		}
	}
	for _, port := range []string{"53/tcp", "53/udp"} {
		if err := firewallOpen(port, true); err != nil {
			return nil, fmt.Errorf("named answers now, but the firewall did not open %s: %w", port, err)
		}
	}
	return map[string]any{"public": true}, nil
}

// writeNamedConf replaces the content in place: the file keeps its owner, mode and label.
func writeNamedConf(data []byte) error {
	file, err := os.OpenFile(namedConf, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}

// dnsClusterTest asks a peer for the serial of this server's zones and compares it with ours.
func dnsClusterTest(payload map[string]any) (map[string]any, error) {
	peer, err := clusterPeer(str(payload, "peer"))
	if err != nil {
		return nil, err
	}
	failed := func(format string, args ...any) (map[string]any, error) {
		return map[string]any{"ok": false, "error": fmt.Sprintf(format, args...)}, nil
	}
	conn, err := net.DialTimeout("tcp", peer.String(), 5*time.Second)
	if err != nil {
		return failed("%v", err)
	}
	conn.Close()
	c, err := readDNSCluster()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(zonesConfPath)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	_, zones := clusterZonesConf(string(raw), c)
	total := len(zones)
	// shortcut: the first 50 zones; a peer that has those has the catalog. Raise it if one does not.
	zones = zones[:min(total, 50)]
	missing := []string{}
	for _, zone := range zones {
		ours := zoneSerial("127.0.0.1", 53, zone)
		if theirs := zoneSerial(peer.Addr().String(), peer.Port(), zone); ours == "" || theirs != ours {
			missing = append(missing, zone)
			if len(missing) == 5 {
				break // each one that does not answer takes seconds
			}
		}
	}
	if len(missing) > 0 {
		return failed("answers, but has no current copy of: %s", strings.Join(missing, ", "))
	}
	return map[string]any{"ok": true, "zones": total}, nil
}

// zoneSerial asks a name server for the serial of a zone; "" when it does not serve the zone.
func zoneSerial(server string, port uint16, zone string) string {
	out, err := outFor(8*time.Second, "dig", "+short", "+norecurse", "+time=2", "+tries=2", "-p", strconv.Itoa(int(port)), "@"+server, zone, "SOA")
	if f := strings.Fields(string(out)); err == nil && len(f) == 7 {
		return f[2]
	}
	return ""
}
