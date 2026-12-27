// DNS zones in named: writing, publishing and removing them.

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	zonesConfPath = "/etc/named/otono-zones.conf"
	zoneDir       = "/var/named/otono"
)

// zonesConfMu serialises every read-modify-write of zonesConfPath.
var zonesConfMu sync.Mutex

var ddnsSecretRE = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)

// writeZonesConf replaces the zone include. It holds the TSIG secrets of
// dynamic-update keys, so only root and named may read it. Mode, owner and
// label are set on the temporary file, so named never sees an unreadable one.
func writeZonesConf(data []byte) error {
	temp := zonesConfPath + ".otono-tmp"
	_ = os.Remove(temp)
	if err := os.WriteFile(temp, data, 0640); err != nil {
		return err
	}
	fail := func(err error) error { _ = os.Remove(temp); return err }
	if err := os.Chmod(temp, 0640); err != nil {
		return fail(err)
	}
	if out, err := exec.Command("chown", "root:named", temp).CombinedOutput(); err != nil {
		return fail(fmt.Errorf("chown %s: %s", temp, strings.TrimSpace(string(out))))
	}
	_ = exec.Command("chcon", "-t", "named_conf_t", temp).Run() // fails only without SELinux
	if err := renameSynced(temp, zonesConfPath); err != nil {
		return fail(err)
	}
	return nil
}

// commitZonesConf writes data and checks the named configuration. When the
// check fails, the previous content goes back.
//
// Every change of a zone line passes here, so here the lines get who may read and copy the zone,
// and the cluster's catalog follows (dns_cluster.go).
func commitZonesConf(data, previous []byte) error {
	cluster, err := readDNSCluster()
	if err != nil {
		return fmt.Errorf("read the DNS cluster: %w", err)
	}
	conf, zones := clusterZonesConf(string(data), cluster)
	if err := writeZonesConf([]byte(conf)); err != nil {
		return err
	}
	if out, checkErr := exec.Command("named-checkconf").CombinedOutput(); checkErr != nil {
		err = fmt.Errorf("named-checkconf: %s", strings.TrimSpace(string(out)))
	} else if len(cluster.Peers) > 0 {
		// After the check: a peer drops a zone that the catalog no longer names.
		err = writeCatalogZone(zones)
	}
	if err != nil {
		if rerr := writeZonesConf(previous); rerr != nil {
			log.Printf("restore %s: %v", zonesConfPath, rerr)
		}
	}
	return err
}

// secureZonesConf fixes the mode of a zone include written by older agents (0644).
func secureZonesConf() {
	info, err := os.Stat(zonesConfPath)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	zonesConfMu.Lock()
	defer zonesConfMu.Unlock()
	if err := os.Chmod(zonesConfPath, 0640); err != nil {
		log.Printf("chmod %s: %v", zonesConfPath, err)
	}
	if err := exec.Command("chown", "root:named", zonesConfPath).Run(); err != nil {
		log.Printf("chown %s: %v", zonesConfPath, err)
	}
}

// namedCurrent: named took the include as it is on disk. False after a failed reload and after a start of
// the agent: then a grant or key that is gone from the file may still be live, and one zone is not enough.
var namedCurrent atomic.Bool

// reloadNamed makes named read its configuration again. BIND refuses ("already exists") while a zone of
// ours is also in the catalog of another server, as in every move of an account: a restart takes it then,
// and our own zone wins. A named that does not run is not started.
func reloadNamed() (failed error) {
	defer func() { namedCurrent.Store(failed == nil) }()
	out, err := exec.Command("systemctl", "reload", "named").CombinedOutput()
	if err == nil {
		return nil
	}
	if !namedRuns() {
		return fmt.Errorf("reload named: %s", strings.TrimSpace(string(out)))
	}
	if err := restartNamed(); err != nil {
		return fmt.Errorf("reload named: %s; %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func namedRuns() bool {
	return exec.Command("systemctl", "is-active", "--quiet", "named").Run() == nil
}

// restartNamed restarts named only when it would start again: its unit refuses to with one broken zone
// file, which a reload leaves out. A row of removals must not run into systemd's start limit either.
func restartNamed() error {
	if out, err := exec.Command("named-checkconf", "-z", namedConf).CombinedOutput(); err != nil {
		return fmt.Errorf("named not restarted: %s", lastLines(string(out), 3))
	}
	_ = exec.Command("systemctl", "reset-failed", "named").Run()
	if out, err := exec.Command("systemctl", "restart", "named").CombinedOutput(); err != nil {
		return fmt.Errorf("restart named: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// sameLines reports whether two includes differ in the order of their lines at most.
func sameLines(a, b string) bool {
	x, y := strings.Split(strings.TrimSpace(a), "\n"), strings.Split(strings.TrimSpace(b), "\n")
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

// zoneLoadedFrom reports whether "rndc zonestatus" shows a zone read from that file.
func zoneLoadedFrom(status, file string) bool {
	return slices.Contains(strings.Split(status, "\n"), "files: "+file)
}

// cleanupDNS removes a zone from the include file, then deletes its files and keys.
func cleanupDNS(domain string) {
	domain = strings.ToLower(domain)
	if !domainRE.MatchString(domain) {
		return
	}
	safe := strings.ReplaceAll(domain, ".", "_")
	zonePath := filepath.Join(zoneDir, domain+".zone")
	zonesConfMu.Lock()
	defer zonesConfMu.Unlock()
	raw, err := os.ReadFile(zonesConfPath)
	if err != nil && !os.IsNotExist(err) {
		log.Printf("cleanup DNS %s: %v", domain, err)
		return
	}
	if err == nil {
		keyLine := "key \"otono-" + safe + "\""
		var kept []string
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, "zone \""+domain+"\"") || strings.HasPrefix(strings.TrimSpace(line), keyLine) || strings.HasPrefix(strings.TrimSpace(line), acmeKeyLine(domain)) {
				continue
			}
			if strings.TrimSpace(line) != "" {
				kept = append(kept, line)
			}
		}
		if err := commitZonesConf([]byte(strings.Join(kept, "\n")+"\n"), raw); err != nil {
			log.Printf("cleanup DNS %s: %v", domain, err)
			return
		}
	}
	// The ACME key is gone from the include; its file goes even when the zone files stay.
	removeAcmeKey(domain)
	// Reload first: with inline signing, named keeps writing the signed copy
	// and its journal while the zone is still loaded. If named did not drop
	// the zone, keep its files and keys.
	if err := reloadNamed(); err != nil && namedRuns() {
		log.Printf("cleanup DNS %s: %v; zone files kept", domain, err)
		return
	}
	// A zone that another server's catalog names too (the account's new server) survives the reload: BIND
	// 9.18 hands the loaded one on to the catalog, and would answer with the old addresses until a restart.
	if out, err := exec.Command("rndc", "zonestatus", domain).CombinedOutput(); err == nil && zoneLoadedFrom(string(out), zonePath) {
		if err := restartNamed(); err != nil {
			log.Printf("cleanup DNS %s: it still answers with the old addresses, zone files kept: %v", domain, err)
			return
		}
	}
	// An explicit list: ".zone" is a TLD, so a glob would reach other domains.
	for _, suffix := range []string{"", ".tmp", ".jnl", ".jbk", ".signed", ".signed.jnl", ".signed.jbk"} {
		_ = os.Remove(zonePath + suffix)
	}
	_ = os.Remove("/var/lib/otono-agent/zone-" + safe + ".failed")
	keys, _ := filepath.Glob(filepath.Join(zoneDir, "K"+domain+".+*"))
	for _, key := range keys {
		_ = os.Remove(key)
	}
	select {
	case ownZonesGone <- domain:
	default: // nobody reads it in a test
	}
}

// quoteTXT quotes a TXT value for a zone file, split into strings of at most 255 bytes.
func quoteTXT(value string) string {
	escape := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	parts := []string{}
	for len(value) > 255 { // cut first: a cut inside an escape would open the string
		parts = append(parts, `"`+escape.Replace(value[:255])+`"`)
		value = value[255:]
	}
	parts = append(parts, `"`+escape.Replace(value)+`"`)
	return strings.Join(parts, " ")
}

// dnsRecord is one record of a zone as the panel sends it.
type dnsRecord struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Content  string `json:"content"`
	TTL      int    `json:"ttl"`
	Priority int    `json:"priority"`
}

// dnsApply writes a zone file from the panel's records, checks it with named-checkzone,
// rebuilds the zone's lines in the include file and reloads named.
func dnsApply(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	primaryNS := str(payload, "primaryNs")
	adminEmail := str(payload, "adminEmail")
	if !domainRE.MatchString(domain) || !domainRE.MatchString(strings.TrimSuffix(primaryNS, ".")) {
		return nil, errors.New("invalid DNS domain or nameserver")
	}
	if strings.ContainsAny(adminEmail, "\r\n") || !strings.Contains(adminEmail, "@") {
		return nil, errors.New("invalid DNS admin email")
	}
	// Reverse zones are server zones (the admin's Reverse DNS page); an account zone
	// may not take one over, and only they may hold PTR records.
	reverse, _ := payload["reverse"].(bool)
	if reverse != strings.HasSuffix(domain, ".arpa") {
		return nil, errors.New("reverse zones are managed by the server only")
	}
	rawRecords, _ := json.Marshal(payload["records"])
	var records []dnsRecord
	if err := json.Unmarshal(rawRecords, &records); err != nil {
		return nil, errors.New("invalid DNS records")
	}
	serial := intValue(payload, "serial", 1)
	dnssecEnabled, _ := payload["dnssec"].(bool)
	ddnsKeyName := str(payload, "ddnsKeyName")
	ddnsSecret := str(payload, "ddnsSecret")
	safeDomain := strings.ReplaceAll(domain, ".", "_")
	if ddnsKeyName != "" || ddnsSecret != "" {
		// Lower case, as the zone-include parsers expect; TSIG names ignore case.
		ddnsKeyName = strings.ToLower(ddnsKeyName)
		if ddnsKeyName != "otono-"+safeDomain || !ddnsSecretRE.MatchString(ddnsSecret) {
			return nil, errors.New("invalid DDNS key")
		}
	}
	zonesConfMu.Lock()
	defer zonesConfMu.Unlock()
	if err := os.MkdirAll(zoneDir, 0750); err != nil {
		return nil, err
	}
	_ = os.Chmod(zoneDir, 0750)
	_ = exec.Command("chown", "root:named", zoneDir).Run()
	// Group named may write here: it keeps journals and signed copies next to the zone files.
	_ = os.Chmod(zoneDir, 0770)
	zonePath := filepath.Join(zoneDir, domain+".zone")
	var zone strings.Builder
	fmt.Fprintf(&zone, "$TTL 14400\n@ IN SOA %s. %s. (\n  %d\n  3600\n  900\n  604800\n  300\n)\n", strings.TrimSuffix(primaryNS, "."), strings.ReplaceAll(adminEmail, "@", "."), serial)
	for _, record := range records {
		typ := strings.ToUpper(record.Type)
		if !map[string]bool{"A": true, "AAAA": true, "CNAME": true, "MX": true, "NS": true, "TXT": true, "SRV": true, "CAA": true, "PTR": reverse}[typ] {
			return nil, fmt.Errorf("unsupported DNS type %s", typ)
		}
		if strings.ContainsAny(record.Name, "\r\n") || strings.ContainsAny(record.Content, "\r\n") {
			return nil, errors.New("DNS record contains a newline")
		}
		// A name such as "$INCLUDE /x" would be a zone-file directive read by named as root.
		if !dnsRecordNameRE.MatchString(strings.ToLower(record.Name)) {
			return nil, fmt.Errorf("invalid DNS record name %q", record.Name)
		}
		content := record.Content
		if typ == "TXT" {
			content = quoteTXT(content)
		}
		if typ == "CNAME" || typ == "NS" || typ == "MX" || typ == "PTR" {
			if !strings.HasSuffix(content, ".") {
				content += "."
			}
		}
		ttl := record.TTL
		if ttl <= 0 {
			ttl = 14400 // store.DefaultDNSTTL
		}
		if typ == "MX" {
			fmt.Fprintf(&zone, "%s %d IN MX %d %s\n", record.Name, ttl, record.Priority, content)
		} else {
			fmt.Fprintf(&zone, "%s %d IN %s %s\n", record.Name, ttl, typ, content)
		}
	}
	temporary := zonePath + ".tmp"
	if err := os.WriteFile(temporary, []byte(zone.String()), 0640); err != nil {
		return nil, err
	}
	if out, err := exec.Command("named-checkzone", domain, temporary).CombinedOutput(); err != nil {
		_ = os.MkdirAll("/var/lib/otono-agent", 0700)
		failed := "/var/lib/otono-agent/zone-" + safeDomain + ".failed"
		_ = os.WriteFile(failed, []byte(zone.String()), 0600)
		_ = os.Remove(temporary)
		return nil, fmt.Errorf("named-checkzone: %s (saved %s)", strings.TrimSpace(string(out)), failed)
	}
	if err := renameSynced(temporary, zonePath); err != nil {
		return nil, err
	}
	// A dynamic-update journal can no longer be applied after replacing the
	// master file; remove it so BIND loads the new zone instead of failing with
	// "journal out of sync with zone".
	_ = os.Remove(zonePath + ".jnl")
	_ = os.Remove(zonePath + ".signed.jnl")
	_ = os.Chmod(zonePath, 0640)
	_ = exec.Command("chown", "root:named", zonePath).Run()
	_ = exec.Command("chcon", "-t", "named_zone_t", zonePath).Run()

	existing, err := os.ReadFile(zonesConfPath)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var kept []string
	for _, lineExisting := range strings.Split(string(existing), "\n") {
		// The rebuilt zone line has no ACME grant, so its key goes too.
		if strings.Contains(lineExisting, "zone \""+domain+"\"") || strings.Contains(lineExisting, "\"otono-"+safeDomain+"\"") || strings.HasPrefix(strings.TrimSpace(lineExisting), acmeKeyLine(domain)) {
			continue
		}
		if strings.TrimSpace(lineExisting) != "" {
			kept = append(kept, lineExisting)
		}
	}
	if ddnsKeyName != "" && ddnsSecret != "" {
		kept = append(kept, fmt.Sprintf("key \"%s\" { algorithm hmac-sha256; secret \"%s\"; };", ddnsKeyName, ddnsSecret))
	}
	zoneOptions := ""
	if dnssecEnabled {
		zoneOptions += " dnssec-policy default; inline-signing yes; key-directory \"/var/named/otono\";"
	}
	if ddnsKeyName != "" && ddnsSecret != "" {
		zoneOptions += fmt.Sprintf(" allow-update { key \"%s\"; };", ddnsKeyName)
	}
	kept = append(kept, fmt.Sprintf("zone \"%s\" { type master; file \"%s\";%s };", domain, zonePath, zoneOptions))
	if len(existing) == 0 {
		if err := writeZonesConf(nil); err != nil {
			return nil, err
		}
	}
	mainConfig, _ := os.ReadFile("/etc/named.conf")
	if !strings.Contains(string(mainConfig), "otono-zones.conf") {
		if err := writeFileSynced("/etc/named.conf", append(mainConfig, []byte("\ninclude \"/etc/named/otono-zones.conf\";\n")...), 0644); err != nil {
			return nil, err
		}
		_ = exec.Command("chcon", "-t", "named_conf_t", "/etc/named.conf").Run()
	}
	if err := commitZonesConf([]byte(strings.Join(kept, "\n")+"\n"), existing); err != nil {
		return nil, err
	}
	removeAcmeKey(domain)
	// Only when needed: each start, also of a named that runs, starts named-setup-rndc again, and systemd marks
	// that as failed after five in ten seconds.
	if !namedRuns() || exec.Command("systemctl", "is-enabled", "--quiet", "named").Run() != nil {
		if err := exec.Command("systemctl", "enable", "--now", "named").Run(); err != nil {
			return nil, fmt.Errorf("start named: %w", err)
		}
	}
	// Changed records only: that zone alone is read again. A full reload would be a restart for every
	// domain here while one of them is still on another server too (reloadNamed).
	alone := namedCurrent.Load() && zoneOptions == "" && sameLines(string(existing), string(mustRead(zonesConfPath)))
	if alone {
		out, err := exec.Command("rndc", "zonestatus", domain).CombinedOutput()
		alone = err == nil && zoneLoadedFrom(string(out), zonePath) && exec.Command("rndc", "reload", domain).Run() == nil
	}
	if !alone {
		if err := reloadNamed(); err != nil {
			return nil, err
		}
	}
	return map[string]any{"domain": domain, "records": len(records), "zoneFile": zonePath, "serial": serial}, nil
}
