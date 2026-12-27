// The other half of the DNS cluster between the panel's own servers: this server copies the zones of
// the others, so each of them answers for every domain. What a peer elsewhere gets as lines to paste
// (clusterPeerSetup), a server of the panel gets here.

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
)

// Two files, as BIND wants the list of catalogs inside its options block and the zones outside.
const (
	followOptions = "/etc/named/otono-follow-options.conf"
	followZones   = "/etc/named/otono-follow-zones.conf"
)

var (
	catalogNameRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,240}[a-z0-9])?\.otono-cluster$`)
	clusterSecretRE = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
	optionsStartRE  = regexp.MustCompile(`(?m)^options[ \t]*\{`)
)

// followSource is one server whose zones are copied.
type followSource struct{ catalog, secret, address string }

// followSources reads and checks them; own is the catalog of this server, which it never follows.
func followSources(list []any, own string) ([]followSource, error) {
	if len(list) > 20 {
		return nil, errors.New("at most 20 servers")
	}
	out := []followSource{}
	for _, item := range list {
		m, _ := item.(map[string]any)
		s := followSource{str(m, "catalog"), str(m, "secret"), str(m, "address")}
		addr, err := netip.ParseAddr(s.address)
		if err != nil || addr.Zone() != "" || !catalogNameRE.MatchString(s.catalog) || !clusterSecretRE.MatchString(s.secret) {
			return nil, errors.New("invalid DNS server")
		}
		s.address = addr.Unmap().String()
		if s.catalog != own {
			out = append(out, s)
		}
	}
	return out, nil
}

// followedRE reads back what followConf wrote.
var followedRE = regexp.MustCompile(`key "([^"]+)" \{ algorithm hmac-sha256; secret "([^"]+)"; \};\nzone "[^"]+" \{ type secondary; primaries \{ (\S+) key`)

// keepFollowed adds the servers followed so far that a partial list does not name. One at the same
// address was installed again: its old list is gone.
func keepFollowed(sources []followSource, zones string) []followSource {
	for _, m := range followedRE.FindAllStringSubmatch(zones, -1) {
		old := followSource{m[1], m[2], m[3]}
		if !slices.ContainsFunc(sources, func(s followSource) bool { return s.catalog == old.catalog || s.address == old.address }) {
			sources = append(sources, old)
		}
	}
	return sources
}

// followAction is how named takes the new list. BIND 9.18.33 ends with a failed assertion (view.c,
// zonetable) seconds after a reload that takes a catalog away; a restart is over in a second.
func followAction(before, after string) string {
	for _, m := range followedRE.FindAllStringSubmatch(before, -1) {
		if !strings.Contains(after, `zone "`+m[1]+`" `) {
			return "restart"
		}
	}
	return "reload"
}

// followConf renders the two files.
func followConf(sources []followSource) (options, zones string) {
	if len(sources) == 0 {
		return "", ""
	}
	options = "catalog-zones {\n"
	for _, s := range sources {
		options += fmt.Sprintf("    zone \"%[1]s\" default-primaries { %[2]s key \"%[1]s\"; } zone-directory \"slaves\";\n", s.catalog, s.address)
		zones += fmt.Sprintf(`key "%[1]s" { algorithm hmac-sha256; secret "%[2]s"; };
zone "%[1]s" { type secondary; primaries { %[3]s key "%[1]s"; }; file "slaves/%[1]s"; allow-query { none; }; allow-transfer { none; }; };
`, s.catalog, s.secret, s.address)
	}
	return options + "};\n", zones
}

// followRates lets named fetch many zones at once: its default asks for 20 a second, and a server that
// takes over hundreds would not answer for the last ones for a quarter of a minute. What the
// administrator set in named.conf stays.
func followRates(ours, conf string) string {
	out := ""
	for _, line := range []string{"serial-query-rate 100;", "transfers-per-ns 5;"} {
		if strings.Contains(ours, line) || !strings.Contains(conf, strings.Fields(line)[0]) {
			out += line + "\n"
		}
	}
	return out
}

// followIncludes adds the two files to named.conf.
func followIncludes(conf string) (string, error) {
	if !strings.Contains(conf, followOptions) {
		at := optionsStartRE.FindStringIndex(conf)
		if at == nil {
			return "", errors.New("named.conf has no options block")
		}
		conf = conf[:at[1]] + "\n\tinclude \"" + followOptions + "\";" + conf[at[1]:]
	}
	if !strings.Contains(conf, followZones) {
		conf = strings.TrimRight(conf, "\n") + "\ninclude \"" + followZones + "\";\n"
	}
	return conf, nil
}

// dnsClusterFollow is the op dns.cluster.follow: sources is the whole list of servers whose zones
// this one copies; with partial, one did not answer the panel and what is followed already stays. A zone that this server has itself stays its own.
func dnsClusterFollow(payload map[string]any) (map[string]any, error) {
	zonesConfMu.Lock()
	defer zonesConfMu.Unlock()
	own, err := readDNSCluster()
	if err != nil {
		return nil, err
	}
	sources, err := followSources(anySlice(payload["sources"]), own.Catalog)
	if err != nil {
		return nil, err
	}
	oldConf, err := os.ReadFile(namedConf)
	if err != nil {
		return nil, err
	}
	oldOptions, oldZones := mustRead(followOptions), mustRead(followZones)
	if payload["partial"] == true {
		sources = keepFollowed(sources, string(oldZones))
	}
	result := map[string]any{"servers": len(sources)}
	options, zones := followConf(sources)
	if options != "" {
		full, _ := exec.Command("named-checkconf", "-p", "-x").Output() // with every included file
		options += followRates(string(oldOptions), string(oldConf)+string(full))
	}
	included := strings.Contains(string(oldConf), followOptions) && strings.Contains(string(oldConf), followZones)
	unchanged := included && string(oldOptions) == options && string(oldZones) == zones
	neverFollowed := !included && len(sources) == 0
	if unchanged || neverFollowed {
		return result, nil
	}
	conf, err := followIncludes(string(oldConf))
	if err != nil {
		return nil, err
	}
	write := func(options, zones, conf []byte) error {
		for file, text := range map[string][]byte{followOptions: options, followZones: zones} { // before the lines that name them
			if err := writeFileAtomic(file, text, 0640); err != nil {
				return err
			}
			if out, err := exec.Command("chown", "root:named", file).CombinedOutput(); err != nil {
				return fmt.Errorf("chown %s: %s", file, strings.TrimSpace(string(out)))
			}
		}
		return writeNamedConf(conf)
	}
	action := followAction(string(oldZones), zones)
	if err = write([]byte(options), []byte(zones), []byte(conf)); err == nil {
		// Also refuses a second catalog-zones, one that the administrator wrote.
		if out, checkErr := exec.Command("named-checkconf").CombinedOutput(); checkErr != nil {
			err = fmt.Errorf("named-checkconf: %s", strings.TrimSpace(string(out)))
		} else if out, reloadErr := exec.Command("systemctl", action, "named").CombinedOutput(); reloadErr != nil {
			err = fmt.Errorf("%s named: %s", action, strings.TrimSpace(string(out)))
		}
	}
	if err != nil {
		if back := write(oldOptions, oldZones, oldConf); back != nil {
			return nil, fmt.Errorf("%w; and named.conf could not be put back: %v", err, back)
		}
		if action == "reload" {
			action = followAction(zones, string(oldZones))
		}
		_ = exec.Command("systemctl", action, "named").Run()
		return nil, err
	}
	return result, nil
}
