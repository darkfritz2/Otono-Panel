// A zone that is in the catalogs of two servers (an account that moved, its old copy not deleted yet)
// belongs in BIND to the catalog that named it first. When that one drops it, BIND deletes the zone and
// does not look at the other catalog again: the domain is gone from this name server until a reload.

package main

import (
	"fmt"
	"log"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	catalogCopies = "/var/named/slaves" // where followConf keeps the catalogs
	// BIND reads a changed catalog up to 5 seconds later (min-update-interval).
	catalogSettle = 20 * time.Second
)

var catalogMemberRE = regexp.MustCompile(`(?m)^[0-9a-f]{40}\.zones\.\S+\s+\d+\s+IN\s+PTR\s+(\S+)\.$`)

// ownZonesGone are zones this server just gave up. Another server may have them (the account moved
// there); BIND does not always take that copy by itself.
var ownZonesGone = make(chan string, 1000)

// catalogMembers reads the zones out of a catalog in text form.
func catalogMembers(text string) []string {
	zones := []string{}
	for _, m := range catalogMemberRE.FindAllStringSubmatch(text, -1) {
		if zone := strings.ToLower(m[1]); domainRE.MatchString(zone) {
			zones = append(zones, zone)
		}
	}
	return zones
}

// leftCatalog lists the zones that one catalog dropped and another still names.
func leftCatalog(before, after map[string][]string) []string {
	out := []string{}
	for catalog, zones := range before {
		for _, zone := range zones {
			if slices.Contains(after[catalog], zone) || slices.Contains(out, zone) {
				continue
			}
			for _, others := range after {
				if slices.Contains(others, zone) {
					out = append(out, zone)
					break
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// newInCatalog lists the zones a catalog names that it did not name before; a catalog seen for the first time has
// none.
func newInCatalog(before, after map[string][]string) []string {
	out := []string{}
	for catalog, zones := range after {
		old, seen := before[catalog]
		for _, zone := range zones {
			if seen && !slices.Contains(old, zone) {
				out = append(out, zone)
			}
		}
	}
	return out
}

// followedCatalogs reads the catalogs this server copies, but only those whose file changed: seen has
// the state of each file. A catalog that cannot be read keeps the list it had.
func followedCatalogs(seen map[string]string, known map[string][]string) (now map[string][]string, changed bool) {
	now = map[string][]string{}
	for _, m := range followedRE.FindAllStringSubmatch(string(mustRead(followZones)), -1) {
		name, file, state := m[1], filepath.Join(catalogCopies, m[1]), ""
		for _, f := range []string{file, file + ".jnl"} {
			if info, err := os.Stat(f); err == nil {
				state += fmt.Sprintf("%d %d,", info.ModTime().UnixNano(), info.Size())
			}
		}
		if state == "" || !catalogNameRE.MatchString(name) {
			continue // not copied yet
		}
		now[name] = known[name]
		if seen[name] == state {
			continue
		}
		seen[name], changed = state, true
		// -j: a small change may be in the journal only for up to 15 minutes.
		out, err := exec.Command("named-compilezone", "-j", "-q", "-i", "none", "-k", "ignore", "-n", "ignore", "-m", "ignore",
			"-r", "ignore", "-f", "raw", "-F", "text", "-o", "-", name, file).Output()
		if err != nil {
			log.Printf("dns catalogs: read %s: %v", name, err)
			continue
		}
		now[name] = catalogMembers(string(out))
	}
	return now, changed || len(now) != len(known)
}

// missingZones are those that named does not have at all.
func missingZones(zones []string) []string {
	return slices.DeleteFunc(slices.Clone(zones), func(zone string) bool {
		out, err := exec.Command("rndc", "zonestatus", zone).CombinedOutput()
		return err == nil || !strings.Contains(string(out), "no matching zone")
	})
}

// retransferZone has named copy the zone from its server now, whatever the serials are. A zone that was copied here
// before may come back from the file of that time, and a domain added anew starts at serial 1 again: a
// "refresh" would then keep the old addresses.
func retransferZone(zone string) { _ = exec.Command("rndc", "retransfer", zone).Run() }

// catalogWatch reloads named when a zone that another server still has went away with a catalog.
func catalogWatch() {
	seen, known := map[string]string{}, map[string][]string{}
	atRisk := map[string]time.Time{}  // checked until then
	refresh := map[string]time.Time{} // asked for again then
	firstLook := time.Now().Add(catalogSettle)
	for ; ; time.Sleep(2 * time.Second) {
		now, changed := followedCatalogs(seen, known)
		if changed {
			for _, zone := range leftCatalog(known, now) {
				atRisk[zone] = time.Now().Add(catalogSettle)
			}
			// BIND may have a copy of that zone from an earlier time, with a serial that is not lower.
			for _, zone := range newInCatalog(known, now) {
				refresh[zone] = time.Now().Add(catalogSettle / 2)
			}
			known = now
		}
		for more := true; more; {
			select {
			case zone := <-ownZonesGone:
				for _, zones := range known {
					if slices.Contains(zones, zone) {
						atRisk[zone] = time.Now().Add(catalogSettle)
					}
				}
			default:
				more = false
			}
		}
		check := slices.Collect(maps.Keys(atRisk))
		if !firstLook.IsZero() && time.Now().After(firstLook) { // once: what went missing before this start
			firstLook = time.Time{}
			check = slices.Concat(append(slices.Collect(maps.Values(known)), check)...)
		}
		slices.Sort(check)
		missing := missingZones(slices.Compact(check))
		if len(missing) > 0 {
			zonesConfMu.Lock()
			err := reloadNamed()
			zonesConfMu.Unlock()
			log.Printf("dns catalogs: %s was missing, though another server has it: named reloaded (error: %v)", strings.Join(missing, ", "), err)
		}
		for zone, until := range atRisk {
			if slices.Contains(missing, zone) || time.Now().After(until) {
				delete(atRisk, zone) // one reload for each change
				refresh[zone] = time.Now().Add(5 * time.Second)
			}
		}
		for zone, at := range refresh {
			if time.Now().After(at) {
				delete(refresh, zone)
				retransferZone(zone)
			}
		}
	}
}
