package main

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// dnsHandover is the dns.handover operation, on the server an account moved away from: it gives up its own
// copy of a zone and copies the zone from the new server, as it copies every zone of its peers. With
// two owners BIND refuses to reload, and each change of any domain would restart it (reloadNamed).
// handed is false when this server does not copy the zone from there: then it keeps its own.
func dnsHandover(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid zone")
	}
	serial, ok := payload["serial"].(float64)
	if !ok || serial < 0 || serial > 1<<32-1 {
		return nil, errors.New("invalid serial")
	}
	if !strings.Contains(string(mustRead(zonesConfPath)), "zone \""+domain+"\"") {
		return map[string]any{"handed": zoneSerial("127.0.0.1", 53, domain) != ""}, nil
	}
	// The new server names the zone in its catalog; BIND here reads that a few seconds later.
	seen, known := map[string]string{}, map[string][]string{}
	named := waitFor(catalogSettle, func() bool {
		known, _ = followedCatalogs(seen, known)
		for _, zones := range known {
			if slices.Contains(zones, domain) {
				return true
			}
		}
		return false
	}, func() bool { return len(followedRE.FindAll(mustRead(followZones), -1)) == 0 })
	if !named {
		return map[string]any{"handed": false}, nil
	}
	cleanupDNS(domain)
	want := strconv.FormatInt(int64(serial), 10)
	arrived := func() bool {
		if zoneSerial("127.0.0.1", 53, domain) == want {
			return true
		}
		retransferZone(domain)
		return false
	}
	if !waitFor(30*time.Second, arrived, nil) {
		return nil, fmt.Errorf("%s did not arrive from its new server", domain)
	}
	return map[string]any{"handed": true}, nil
}

// waitFor asks done every second until it says yes, the time is up, or hopeless says so.
func waitFor(limit time.Duration, done, hopeless func() bool) bool {
	for end := time.Now().Add(limit); ; time.Sleep(time.Second) {
		if done() {
			return true
		}
		if time.Now().After(end) || hopeless != nil && hopeless() {
			return false
		}
	}
}
