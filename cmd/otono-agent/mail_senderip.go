package main

// Outgoing mail from each account's own IP address (Settings > Mail, "Send mail from the
// account's IP address"). Postfix picks the transport by envelope sender:
// sender_dependent_default_transport_maps maps @domain to an smtp transport bound to the
// account's address (smtp_bind_address) and greeting with that address's reverse name.
// The panel sends the whole list each time, so a run also removes domains that are gone.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	senderIPMap    = "/etc/postfix/otono_sender_ip"
	senderIPMarker = "# Otono Panel: mail from the account's IP address"
	senderIPPrefix = "otono-ip-"
	senderIPKey    = "sender_dependent_default_transport_maps"
)

var senderIPMapValue = "texthash:" + senderIPMap

func mailSenderIPs(payload map[string]any) (map[string]any, error) {
	enabled, _ := payload["enabled"].(bool)
	entries, _ := payload["entries"].([]any)
	if len(entries) > 20000 {
		return nil, errors.New("too many domains")
	}
	relayGuardMu.Lock()
	defer relayGuardMu.Unlock()
	if enabled && loadRelay().Enabled {
		return nil, errors.New("a smarthost is set: all mail leaves through it, so it cannot leave from the account's IP; turn the smarthost off first")
	}
	byDomain, skipped := senderIPEntries(enabled, entries, localIPv4s())
	ips := senderIPSet(byDomain)
	// Before the lock: a slow resolver must not hold master.cf (and every mail job) waiting.
	helo := heloNames(ips)
	masterCfMu.Lock()
	defer masterCfMu.Unlock()
	current, err := postconfValue(senderIPKey)
	if err != nil {
		return nil, err
	}
	// An admin's own sender transport map is not ours to replace (or to remove when off).
	if current != "" && current != senderIPMapValue {
		if !enabled {
			return map[string]any{"domains": 0, "addresses": 0, "skipped": skipped, "note": senderIPKey + " is set by hand; left alone"}, nil
		}
		return nil, fmt.Errorf("%s is already set to %q by hand; remove it first", senderIPKey, current)
	}
	oldMaster, err := os.ReadFile("/etc/postfix/master.cf")
	if err != nil {
		return nil, err
	}
	oldMap, mapErr := os.ReadFile(senderIPMap)
	if mapErr != nil && !os.IsNotExist(mapErr) {
		return nil, mapErr
	}
	restore := func() {
		_ = writeFileAtomic("/etc/postfix/master.cf", oldMaster, 0644)
		_ = os.Chmod("/etc/postfix/master.cf", 0644)
		if mapErr == nil {
			_ = writeFileAtomic(senderIPMap, oldMap, 0644)
			_ = os.Chmod(senderIPMap, 0644)
		} else {
			_ = os.Remove(senderIPMap)
		}
		if current == "" {
			_, _ = runFor(30*time.Second, "postconf", "-X", senderIPKey)
		} else {
			_, _ = runFor(30*time.Second, "postconf", "-e", senderIPKey+"="+current)
		}
		_ = reloadPostfix() // the running Postfix may have loaded the half-applied files
	}
	fail := func(err error) (map[string]any, error) {
		restore()
		return nil, err
	}
	master := stripSenderIPBlock(string(oldMaster))
	if len(byDomain) > 0 {
		master = strings.TrimRight(master, "\n") + "\n\n" + senderIPBlock(ips, helo)
	}
	if err := writeFileAtomic("/etc/postfix/master.cf", []byte(master), 0644); err != nil {
		return fail(err)
	}
	_ = os.Chmod("/etc/postfix/master.cf", 0644) // the agent's umask is 0077
	if len(byDomain) > 0 {
		if err := writeFileAtomic(senderIPMap, []byte(senderIPMapText(byDomain)), 0644); err != nil {
			return fail(err)
		}
		_ = os.Chmod(senderIPMap, 0644)
		if out, err := runFor(30*time.Second, "postconf", "-e", senderIPKey+"="+senderIPMapValue); err != nil {
			return fail(fmt.Errorf("postconf: %s", lastLines(out, 2)))
		}
	} else if current != "" {
		if out, err := runFor(30*time.Second, "postconf", "-X", senderIPKey); err != nil {
			return fail(fmt.Errorf("postconf: %s", lastLines(out, 2)))
		}
	}
	if out, err := runFor(60*time.Second, "postfix", "check"); err != nil {
		return fail(fmt.Errorf("postfix check: %s", lastLines(out, 3)))
	}
	if err := reloadPostfix(); err != nil {
		return fail(err)
	}
	if len(byDomain) == 0 {
		_ = os.Remove(senderIPMap) // main.cf no longer names it
	}
	return map[string]any{"domains": len(byDomain), "addresses": len(ips), "skipped": skipped}, nil
}

// senderIPEntries keeps the domains whose account address is an IPv4 address of this server.
// The payload may be stale (an address removed since): such domains keep the default route.
func senderIPEntries(enabled bool, entries []any, local map[string]bool) (map[string]string, []string) {
	byDomain := map[string]string{}
	skipped := []string{}
	if !enabled {
		return byDomain, skipped
	}
	for _, e := range entries {
		m, _ := e.(map[string]any)
		domain, ip := strings.ToLower(str(m, "domain")), str(m, "ip")
		if !domainRE.MatchString(domain) {
			continue
		}
		addr := net.ParseIP(ip).To4()
		// shortcut: IPv4 only (smtp_bind_address); add smtp_bind_address6 when accounts get IPv6 addresses.
		if addr == nil || addr.IsLoopback() || !local[addr.String()] {
			if len(skipped) < 20 {
				skipped = append(skipped, domain)
			}
			continue
		}
		byDomain[domain] = addr.String()
	}
	return byDomain, skipped
}

func senderIPSet(byDomain map[string]string) map[string]bool {
	ips := map[string]bool{}
	for _, ip := range byDomain {
		ips[ip] = true
	}
	return ips
}

// senderIPResync rebuilds the master.cf services from the current map after a mail snapshot
// restore: the restore keeps main.cf's key (postfixManaged) but writes the snapshot's
// master.cf, and a map naming a service master.cf lacks defers that sender's mail.
// The caller reloads Postfix.
func senderIPResync() error {
	byDomain := parseSenderIPMap(senderIPMap)
	helo := heloNames(senderIPSet(byDomain))
	masterCfMu.Lock()
	defer masterCfMu.Unlock()
	current, err := postconfValue(senderIPKey)
	if err != nil {
		return err
	}
	if current != senderIPMapValue {
		byDomain = nil // the setting is off (or the key is the admin's): no services of ours
	}
	old, err := os.ReadFile("/etc/postfix/master.cf")
	if err != nil {
		return err
	}
	master := stripSenderIPBlock(string(old))
	if len(byDomain) > 0 {
		master = strings.TrimRight(master, "\n") + "\n\n" + senderIPBlock(senderIPSet(byDomain), helo)
	}
	if master == string(old) {
		return nil
	}
	if err := writeFileAtomic("/etc/postfix/master.cf", []byte(master), 0644); err != nil {
		return err
	}
	_ = os.Chmod("/etc/postfix/master.cf", 0644)
	if out, err := runFor(60*time.Second, "postfix", "check"); err != nil {
		_ = writeFileAtomic("/etc/postfix/master.cf", old, 0644)
		return fmt.Errorf("postfix check: %s", lastLines(out, 3))
	}
	return nil
}

// parseSenderIPMap reads the panel's map back (@domain otono-ip-a-b-c-d), checking each line
// as strictly as the payload: the file is root's, but it is re-rendered into master.cf.
func parseSenderIPMap(path string) map[string]string {
	out := map[string]string{}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || !strings.HasPrefix(f[0], "@") || !strings.HasPrefix(f[1], senderIPPrefix) {
			continue
		}
		domain := f[0][1:]
		ip := net.ParseIP(strings.ReplaceAll(strings.TrimPrefix(f[1], senderIPPrefix), "-", ".")).To4()
		if domainRE.MatchString(domain) && ip != nil && senderIPTransport(ip.String()) == f[1] {
			out[domain] = ip.String()
		}
	}
	return out
}

func senderIPTransport(ip string) string {
	return senderIPPrefix + strings.ReplaceAll(ip, ".", "-")
}

func senderIPMapText(byDomain map[string]string) string {
	domains := make([]string, 0, len(byDomain))
	for d := range byDomain {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	var b strings.Builder
	for _, d := range domains {
		fmt.Fprintf(&b, "@%s %s\n", d, senderIPTransport(byDomain[d]))
	}
	return b.String()
}

// senderIPBlock renders the master.cf services, one per address, sorted for a stable file.
func senderIPBlock(ips map[string]bool, helo map[string]string) string {
	list := make([]string, 0, len(ips))
	for ip := range ips {
		list = append(list, ip)
	}
	sort.Strings(list)
	var b strings.Builder
	b.WriteString(senderIPMarker + "\n")
	for _, ip := range list {
		// syslog_name: the log then names the address a message left from.
		fmt.Fprintf(&b, "%s unix - - n - - smtp\n  -o syslog_name=postfix/%s\n  -o smtp_bind_address=%s\n", senderIPTransport(ip), senderIPTransport(ip), ip)
		if h := helo[ip]; h != "" {
			fmt.Fprintf(&b, "  -o smtp_helo_name=%s\n", h)
		}
	}
	return b.String()
}

// stripSenderIPBlock removes the marker and every otono-ip-* service with its -o lines.
func stripSenderIPBlock(master string) string {
	out := []string{}
	skip := false
	for _, line := range strings.Split(master, "\n") {
		t := strings.TrimSpace(line)
		if t == senderIPMarker {
			// The blank line written before the block goes with it, wherever the block now is.
			if n := len(out); n > 0 && strings.TrimSpace(out[n-1]) == "" {
				out = out[:n-1]
			}
			continue
		}
		if strings.HasPrefix(line, senderIPPrefix) {
			skip = true
			continue
		}
		if skip && line != t && strings.HasPrefix(t, "-o ") {
			continue
		}
		skip = false
		out = append(out, line)
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
}

// heloNames greets with an address's reverse name, but only one that resolves back to the
// same address: receivers check that pair, and a mismatched greeting is worse than the
// server's own name (myhostname, used when this returns nothing).
// All addresses are looked up at once, within 10 seconds in all.
func heloNames(ips map[string]bool) map[string]string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	out := map[string]string{}
	for ip := range ips {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			names, _ := net.DefaultResolver.LookupAddr(ctx, ip)
			for _, n := range names {
				n = strings.ToLower(strings.TrimSuffix(n, "."))
				if !domainRE.MatchString(n) {
					continue
				}
				addrs, _ := net.DefaultResolver.LookupHost(ctx, n)
				if slices.Contains(addrs, ip) {
					mu.Lock()
					out[ip] = n
					mu.Unlock()
					return
				}
			}
		}(ip)
	}
	wg.Wait()
	return out
}

func localIPv4s() map[string]bool {
	out := map[string]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			out[n.IP.To4().String()] = true
		}
	}
	return out
}
