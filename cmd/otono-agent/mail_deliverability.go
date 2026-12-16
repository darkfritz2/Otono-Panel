package main

// Delivery test and DNS audit (mail filtering diagnostics): DNS, SPF, DKIM, DMARC, BIMI,
// blocklists, MX, reverse DNS, SMTP and STARTTLS, MTA-STS, TLS-RPT and DANE for a domain, plus
// the outbound identity of this server for domains it hosts.
//
// Everything here reads DNS and connects out; it changes nothing. Names, banners and records
// come from whoever controls the tested domain's DNS: they are validated before use (domainRE)
// and every outgoing connection is checked at dial time (public addresses, ports 25 and 443).

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/publicsuffix"
)

// dcheck is one line of a report.
type dcheck struct {
	Group    string `json:"group"` // dns, spf, dkim, dmarc, reputation, mx, smtp, tls, mta-sts, dane, server
	Name     string `json:"name"`
	Status   string `json:"status"` // pass, warn, fail, unknown, na
	Evidence string `json:"evidence,omitempty"`
	Fix      string `json:"fix,omitempty"`
}

// dreport collects checks from several goroutines.
type dreport struct {
	mu     sync.Mutex
	Checks []dcheck `json:"checks"`
}

func (r *dreport) add(group, name, status, evidence, fix string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Checks = append(r.Checks, dcheck{Group: group, Name: clean(name, 200), Status: status, Evidence: clean(evidence, 600), Fix: clean(fix, 600)})
}

// clean: text from DNS or a remote server, printable and bounded.
func clean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\n') || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return truncate(s, n)
}

// ---- guarded network access ----

var nonPublic = func() []netip.Prefix {
	out := []netip.Prefix{}
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2002::/16", "2001::/32", "2001:10::/28", "3fff::/20", "192.88.99.0/24"} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// publicAddr: an address the test may connect to. Not loopback, private networks, link-local,
// CGNAT, multicast, documentation or other reserved ranges.
func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// guardedDialer returns a dialer that checks each address just before it connects, so after
// DNS: public addresses and the given ports only. A name that resolves to a private address
// is refused then, whatever an earlier lookup said.
func guardedDialer(timeout time.Duration, ports ...string) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Control: func(network, address string, _ syscall.RawConn) error {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		a, err := netip.ParseAddr(host)
		if err != nil || !publicAddr(a) {
			return fmt.Errorf("refused: %s is not a public address", host)
		}
		if !slices.Contains(ports, port) {
			return fmt.Errorf("refused: port %s", port)
		}
		return nil
	}}
}

// dig on a validated name; output bounded, each try gives up after 3 s.
func dig(ctx context.Context, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, "dig", append([]string{"+time=3", "+tries=2"}, args...)...)
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.Output()
	return truncate(string(out), 64<<10), err
}

// digResult is the part of dig's output the checks use.
type digResult struct {
	Status string     // NOERROR, NXDOMAIN, SERVFAIL...
	AD     bool       // the resolver validated the answer (DNSSEC)
	Answer [][]string // fields of each answer line: name ttl class type data...
}

var (
	digStatusRE    = regexp.MustCompile(`status: ([A-Z]+)`)
	digNameRE      = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))+$`)
	dkimSelectorRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	dkimQuotedRE   = regexp.MustCompile(`"([^"]*)"`)
)

// digQuery runs dig for a validated name and returns the answer lines of the asked type.
func digQuery(ctx context.Context, qtype, name string, extra ...string) (digResult, error) {
	if !digNameRE.MatchString(name) {
		return digResult{}, errors.New("invalid name")
	}
	out, err := dig(ctx, append(extra, "+dnssec", "+noall", "+comments", "+answer", qtype, name)...)
	if err != nil && out == "" {
		return digResult{}, fmt.Errorf("dig: %v", err)
	}
	r := digResult{}
	if m := digStatusRE.FindStringSubmatch(out); m != nil {
		r.Status = m[1]
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, ";; flags:") {
			flags, _, _ := strings.Cut(strings.TrimPrefix(l, ";; flags:"), ";")
			r.AD = slices.Contains(strings.Fields(flags), "ad")
		}
		if l == "" || strings.HasPrefix(l, ";") {
			continue
		}
		if f := strings.Fields(l); len(f) >= 5 && strings.EqualFold(f[3], qtype) {
			r.Answer = append(r.Answer, f)
		}
	}
	if r.Status == "" {
		return r, errors.New("no answer from the resolver")
	}
	return r, nil
}

// isNotFound: the DNS error says the name or record does not exist.
func isNotFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

// ---- entry point ----

// deliveryCached is a finished report, reused for a while.
type deliveryCached struct {
	at  time.Time
	out map[string]any
}

var deliveryRuns = struct {
	sync.Mutex
	slots   chan struct{}
	cache   map[string]deliveryCached
	recent  map[string][]time.Time
	running map[string]bool
}{slots: make(chan struct{}, 2), cache: map[string]deliveryCached{}, recent: map[string][]time.Time{}, running: map[string]bool{}}

// mailDelivery {target: "user@domain" or "domain", ip?, selector?, fresh?}. An account tests only
// its own domains (scope), with this server's IP, at most 20 times an hour.
func mailDelivery(payload map[string]any, scope map[string]bool) (map[string]any, error) {
	target := strings.ToLower(strings.TrimSpace(str(payload, "target")))
	domain := target
	if at := strings.LastIndex(target, "@"); at >= 0 {
		domain = target[at+1:]
	}
	domain = strings.TrimSuffix(domain, ".")
	if !domainRE.MatchString(domain) {
		return nil, errors.New("give an address or a domain name")
	}
	if scope != nil && !scope[domain] {
		return nil, errors.New("unknown domain")
	}
	var ip netip.Addr
	if s := strings.TrimSpace(str(payload, "ip")); s != "" {
		if scope != nil {
			return nil, errors.New("only the provider can test another sending IP")
		}
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return nil, errors.New("invalid sending IP")
		}
		ip = a.Unmap()
	}
	selector := strings.ToLower(strings.TrimSpace(str(payload, "selector")))
	if selector != "" && !dkimSelectorRE.MatchString(selector) {
		return nil, errors.New("invalid DKIM selector")
	}
	key := fmt.Sprintf("%s|%s|%s|%v", domain, ip, selector, scope == nil)
	who := "admin"
	if scope != nil {
		who = "account:" + str(payload, "account")
	} // the API's account id: stable when domains change

	deliveryRuns.Lock()
	if c, ok := deliveryRuns.cache[key]; ok && time.Since(c.at) < 10*time.Minute && payload["fresh"] != true {
		deliveryRuns.Unlock()
		out := map[string]any{"cached": true}
		for k, v := range c.out {
			out[k] = v
		}
		return out, nil
	}
	runs := []time.Time{}
	for _, t := range deliveryRuns.recent[who] {
		if time.Since(t) < time.Hour {
			runs = append(runs, t)
		}
	}
	if scope != nil && len(runs) >= 20 {
		deliveryRuns.Unlock()
		return nil, errors.New("20 tests an hour: try again later")
	}
	if scope != nil && deliveryRuns.running[who] {
		deliveryRuns.Unlock()
		return nil, errors.New("a test is already running")
	}
	deliveryRuns.running[who] = true
	defer func() { deliveryRuns.Lock(); delete(deliveryRuns.running, who); deliveryRuns.Unlock() }()
	deliveryRuns.recent[who] = append(runs, time.Now())
	for k, v := range deliveryRuns.recent {
		if len(v) == 0 || time.Since(v[len(v)-1]) > time.Hour {
			delete(deliveryRuns.recent, k)
		}
	}
	deliveryRuns.Unlock()

	if scope != nil { // accounts share two slots; the admin is never kept waiting by them
		select {
		case deliveryRuns.slots <- struct{}{}:
			defer func() { <-deliveryRuns.slots }()
		case <-time.After(30 * time.Second):
			return nil, errors.New("other tests are running: try again in a minute")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	hosted := hostedLocally(domain)
	if !ip.IsValid() && hosted {
		ip, _ = netip.ParseAddr(primaryIPv4())
	}
	r := &dreport{}
	var wg sync.WaitGroup
	run := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if e := recover(); e != nil {
					r.add("dns", "Internal error", "unknown", fmt.Sprint(e), "")
				}
			}()
			f()
		}()
	}
	run(func() { checkDNSBasics(ctx, r, domain) })
	run(func() { checkSPF(ctx, r, domain, ip) })
	run(func() { checkDKIM(ctx, r, domain, selector, hosted) })
	run(func() { checkDMARC(ctx, r, domain) })
	run(func() { checkDomainLists(ctx, r, domain) })
	if ip.IsValid() {
		run(func() { checkIPLists(ctx, r, "Sending IP "+ip.String(), ip, false) })
	}
	run(func() { checkReceiving(ctx, r, domain) })
	if hosted {
		run(func() { checkServerIdentity(ctx, r, domain) })
	}
	wg.Wait()
	r.mu.Lock()
	checks := append([]dcheck{}, r.Checks...)
	r.mu.Unlock()
	summary := map[string]int{}
	for _, c := range checks {
		summary[c.Status]++
	}
	out := map[string]any{"domain": domain, "ip": "", "hosted": hosted, "checks": checks, "summary": summary, "time": time.Now().UTC().Format(time.RFC3339)}
	if ip.IsValid() {
		out["ip"] = ip.String()
	}
	deliveryRuns.Lock()
	for k, c := range deliveryRuns.cache {
		if time.Since(c.at) > 10*time.Minute {
			delete(deliveryRuns.cache, k)
		}
	}
	if len(deliveryRuns.cache) < 500 {
		deliveryRuns.cache[key] = deliveryCached{time.Now(), out}
	}
	deliveryRuns.Unlock()
	return out, nil
}

// ---- DNS basics ----

// checkDNSBasics: name servers, no CNAME at the domain, SOA serials in step, DNSSEC.
func checkDNSBasics(ctx context.Context, r *dreport, domain string) {
	ns, err := net.DefaultResolver.LookupNS(ctx, domain)
	switch {
	case isNotFound(err):
		r.add("dns", "Domain exists", "fail", "no name servers: the domain does not exist in DNS", "Register the domain or fix its delegation.")
		return
	case err != nil:
		r.add("dns", "Name servers", "unknown", err.Error(), "")
	case len(ns) < 2:
		r.add("dns", "Name servers", "warn", fmt.Sprintf("%d name server", len(ns)), "Use at least two name servers on different networks.")
	default:
		names := []string{}
		for _, n := range ns {
			names = append(names, strings.TrimSuffix(n.Host, "."))
		}
		r.add("dns", "Name servers", "pass", strings.Join(names, ", "), "")
	}
	if cname, err := net.DefaultResolver.LookupCNAME(ctx, domain); err == nil && !strings.EqualFold(strings.TrimSuffix(cname, "."), domain) {
		r.add("dns", "No CNAME at the domain", "fail", "the domain is a CNAME to "+cname, "A domain that receives mail cannot be a CNAME: use A/AAAA and MX records.")
	}
	if _, err := exec.LookPath("dig"); err != nil {
		r.add("dns", "DNSSEC", "unknown", "dig is not installed", "dnf install bind-utils")
		return
	}
	// Every authoritative server should give the same SOA serial.
	serials := map[string][]string{}
	for i, n := range ns {
		if i >= 6 {
			break
		}
		host := strings.ToLower(strings.TrimSuffix(n.Host, "."))
		if !domainRE.MatchString(host) {
			continue
		}
		addrs, _ := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		var target netip.Addr
		for _, a := range addrs {
			if publicAddr(a) {
				target = a
				break
			}
		}
		s := "(no public address)"
		if target.IsValid() {
			out, _ := dig(ctx, "@"+target.String(), "+norecurse", "+short", "SOA", domain)
			s = "(no answer)"
			if f := strings.Fields(out); len(f) >= 3 {
				if _, e := strconv.ParseUint(f[2], 10, 32); e == nil {
					s = f[2]
				}
			}
		}
		serials[s] = append(serials[s], host)
	}
	if len(serials) == 1 {
		for s, hosts := range serials {
			if strings.HasPrefix(s, "(") {
				r.add("dns", "Name servers agree", "unknown", s+": "+strings.Join(hosts, ", "), "")
			} else {
				r.add("dns", "Name servers agree", "pass", "SOA serial "+s+" on every name server", "")
			}
		}
	} else if len(serials) > 1 {
		parts := []string{}
		for s, hosts := range serials {
			parts = append(parts, s+": "+strings.Join(hosts, ", "))
		}
		slices.Sort(parts)
		r.add("dns", "Name servers agree", "warn", strings.Join(parts, "; "), "The name servers serve different versions of the zone: check zone transfers or update each server.")
	}
	// DNSSEC: the resolver's AD flag. A SERVFAIL that goes away with +cd is a broken chain.
	res, err := digQuery(ctx, "SOA", domain)
	switch {
	case err != nil:
		r.add("dns", "DNSSEC", "unknown", err.Error(), "")
	case res.Status == "SERVFAIL":
		if cd, e := digQuery(ctx, "SOA", domain, "+cd"); e == nil && cd.Status == "NOERROR" {
			r.add("dns", "DNSSEC", "fail", "answers fail validation (SERVFAIL; fine with checking disabled)", "The DNSSEC chain is broken: fix the DS record at the registrar or re-sign the zone. Validating resolvers cannot reach this domain.")
		} else {
			r.add("dns", "DNSSEC", "unknown", "SERVFAIL", "")
		}
	case res.AD:
		r.add("dns", "DNSSEC", "pass", "signed and validated", "")
	default:
		if ds, _ := digQuery(ctx, "DS", domain); len(ds.Answer) > 0 {
			r.add("dns", "DNSSEC", "unknown", "a DS record exists but the resolver did not validate the answer", "Check with a validating resolver (delv).")
		} else {
			r.add("dns", "DNSSEC", "na", "not signed", "Optional; needed for DANE.")
		}
	}
}

// ---- SPF ----

// spfWalk counts DNS lookups and empty answers over a whole SPF record tree.
type spfWalk struct {
	ctx     context.Context
	lookups int
	voids   int
	notes   []string
}

// spfRecord returns the domain's v=spf1 TXT records (more than one is an error for callers).
func spfRecord(ctx context.Context, domain string) ([]string, error) {
	txt, err := net.DefaultResolver.LookupTXT(ctx, domain)
	if err != nil && !isNotFound(err) {
		return nil, err
	}
	recs := []string{}
	for _, t := range txt {
		if l := strings.ToLower(t); l == "v=spf1" || strings.HasPrefix(l, "v=spf1 ") {
			recs = append(recs, t)
		}
	}
	return recs, nil
}

// count walks the record for the DNS-lookup and void-lookup limits (RFC 7208 4.6.4).
func (w *spfWalk) count(domain string, depth int, seen map[string]bool) {
	if depth > 10 || w.lookups > 30 || w.ctx.Err() != nil {
		return
	}
	if seen[domain] {
		w.notes = append(w.notes, "loop through "+domain)
		return
	}
	seen[domain] = true
	defer delete(seen, domain)
	recs, err := spfRecord(w.ctx, domain)
	if err != nil {
		w.notes = append(w.notes, domain+": "+err.Error())
		return
	}
	if len(recs) == 0 {
		w.voids++
		if depth > 0 {
			w.notes = append(w.notes, "no SPF record at "+domain)
		}
		return
	}
	for _, term := range strings.Fields(recs[0])[1:] {
		t := strings.TrimLeft(strings.ToLower(term), "+-~?")
		name, arg, _ := strings.Cut(t, ":")
		if strings.HasPrefix(t, "redirect=") {
			name, arg = "redirect", strings.TrimPrefix(t, "redirect=")
		}
		if i := strings.Index(name, "/"); i >= 0 {
			name = name[:i]
		}
		switch name {
		case "include", "redirect":
			w.lookups++
			if strings.Contains(arg, "%") {
				w.notes = append(w.notes, "macro in "+term+": not followed")
				continue
			}
			if !digNameRE.MatchString(arg) {
				w.notes = append(w.notes, "invalid domain in "+term)
				continue
			}
			w.count(arg, depth+1, seen)
		case "a", "mx", "ptr", "exists":
			w.lookups++
			if name == "mx" {
				host := domain
				if arg != "" {
					host, _, _ = strings.Cut(arg, "/")
				}
				if digNameRE.MatchString(host) {
					mx, err := net.DefaultResolver.LookupMX(w.ctx, host)
					if isNotFound(err) || (err == nil && len(mx) == 0) {
						w.voids++
					} else if len(mx) > 10 {
						w.notes = append(w.notes, host+" has more than 10 MX hosts")
					}
				}
			}
		}
	}
}

var spfResults = map[string]string{"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}

// spfEval is check_host() for one IP: pass, fail, softfail, neutral, none, permerror, temperror.
// Macros are not expanded: a term with one gives "neutral" with the reason.
func spfEval(ctx context.Context, ip netip.Addr, domain string, depth int, lookups *int) (string, string) {
	if depth > 10 {
		return "permerror", "too many nested includes"
	}
	if ctx.Err() != nil {
		return "temperror", "out of time"
	}
	recs, err := spfRecord(ctx, domain)
	if err != nil {
		return "temperror", err.Error()
	}
	if len(recs) == 0 {
		return "none", "no SPF record at " + domain
	}
	if len(recs) > 1 {
		return "permerror", "more than one SPF record at " + domain
	}
	redirect := ""
	for _, term := range strings.Fields(recs[0])[1:] {
		if ctx.Err() != nil {
			return "temperror", "out of time"
		}
		q := "+"
		if strings.ContainsAny(term[:1], "+-~?") {
			q, term = term[:1], term[1:]
		}
		lt := strings.ToLower(term)
		if strings.HasPrefix(lt, "redirect=") {
			redirect = lt[len("redirect="):]
			continue
		}
		if strings.Contains(lt, "=") {
			continue
		} // exp= and unknown modifiers
		name, arg, _ := strings.Cut(lt, ":")
		cidr := ""
		if name != "ip4" && name != "ip6" {
			if i := strings.Index(name, "/"); i >= 0 {
				name, cidr = name[:i], name[i:]
			}
			if i := strings.Index(arg, "/"); i >= 0 {
				arg, cidr = arg[:i], arg[i:]
			}
		}
		if strings.Contains(arg, "%") {
			return "neutral", "a macro (" + term + ") is not evaluated here"
		}
		target := domain
		if arg != "" {
			target = arg
		}
		if name != "ip4" && name != "ip6" && name != "all" && !digNameRE.MatchString(target) {
			return "permerror", "invalid domain in " + term
		}
		match := false
		switch name {
		case "all":
			match = true
		case "ip4", "ip6":
			p, err := netip.ParsePrefix(arg)
			if err != nil {
				a, e := netip.ParseAddr(arg)
				if e != nil {
					return "permerror", "invalid " + term
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			match = p.Contains(ip)
		case "a", "mx":
			if *lookups++; *lookups > 10 {
				return "permerror", "more than 10 DNS lookups"
			}
			hosts := []string{target}
			if name == "mx" {
				mx, err := net.DefaultResolver.LookupMX(ctx, target)
				if err != nil && !isNotFound(err) {
					return "temperror", err.Error()
				}
				hosts = hosts[:0]
				for i, m := range mx {
					if i < 10 {
						hosts = append(hosts, strings.TrimSuffix(m.Host, "."))
					}
				}
			}
			for _, h := range hosts {
				// A lookup error is temperror, never "no match": the mail filter acts on fail,
				// and a slow resolver must not turn into the record's -all.
				addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
				if err != nil && !isNotFound(err) {
					return "temperror", err.Error()
				}
				for _, a := range addrs {
					if spfCIDR(a.Unmap(), ip, cidr) {
						match = true
					}
				}
			}
		case "include":
			if *lookups++; *lookups > 10 {
				return "permerror", "more than 10 DNS lookups"
			}
			res, why := spfEval(ctx, ip, target, depth+1, lookups)
			switch res {
			case "pass":
				match = true
			case "temperror", "permerror":
				return res, why
			case "none":
				return "permerror", "include of " + target + ", which has no SPF record"
			}
		case "exists":
			if *lookups++; *lookups > 10 {
				return "permerror", "more than 10 DNS lookups"
			}
			addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", target)
			if err != nil && !isNotFound(err) {
				return "temperror", err.Error()
			}
			match = len(addrs) > 0
		case "ptr":
			if *lookups++; *lookups > 10 {
				return "permerror", "more than 10 DNS lookups"
			}
			names, _ := net.DefaultResolver.LookupAddr(ctx, ip.String())
			for _, n := range names {
				n = strings.ToLower(strings.TrimSuffix(n, "."))
				if n == target || strings.HasSuffix(n, "."+target) {
					match = true
				}
			}
		default:
			return "permerror", "unknown mechanism " + term
		}
		if match {
			return spfResults[q], domain + ": " + q + term
		}
	}
	if redirect != "" {
		if *lookups++; *lookups > 10 {
			return "permerror", "more than 10 DNS lookups"
		}
		if !digNameRE.MatchString(redirect) {
			return "permerror", "invalid redirect"
		}
		res, why := spfEval(ctx, ip, redirect, depth+1, lookups)
		if res == "none" {
			return "permerror", "redirect to " + redirect + ", which has no SPF record"
		}
		return res, why
	}
	return "neutral", "no mechanism matched"
}

// spfCIDR: a/24, a//64 or a/24//64 against the address a found.
func spfCIDR(a, ip netip.Addr, cidr string) bool {
	if a.Is4() != ip.Is4() {
		return false
	}
	v4, v6, _ := strings.Cut(strings.TrimPrefix(cidr, "/"), "/")
	if strings.HasPrefix(cidr, "//") {
		v4, v6 = "", strings.TrimPrefix(cidr, "//")
	} else {
		v6 = strings.TrimPrefix(v6, "/")
	}
	bits, s := a.BitLen(), v4
	if !a.Is4() {
		s = v6
	}
	if n, err := strconv.Atoi(s); err == nil && n >= 0 && n <= bits {
		bits = n
	}
	p, err := a.Prefix(bits)
	return err == nil && p.Contains(ip)
}

// checkSPF: the record itself, its limits, and the result for ip when one is known.
func checkSPF(ctx context.Context, r *dreport, domain string, ip netip.Addr) {
	recs, err := spfRecord(ctx, domain)
	switch {
	case err != nil:
		r.add("spf", "SPF record", "unknown", err.Error(), "")
		return
	case len(recs) == 0:
		r.add("spf", "SPF record", "fail", "no v=spf1 record", "Publish one TXT record, for example: v=spf1 mx a ~all")
		return
	case len(recs) > 1:
		r.add("spf", "SPF record", "fail", strings.Join(recs, " | "), "Merge them into one TXT record: two SPF records are a permanent error.")
		return
	}
	rec := recs[0]
	r.add("spf", "SPF record", "pass", rec, "")
	if len(rec) > 450 {
		r.add("spf", "Record length", "warn", fmt.Sprintf("%d characters", len(rec)), "Long records may not fit one DNS answer: flatten or shorten includes.")
	}
	all := ""
	for _, t := range strings.Fields(strings.ToLower(rec))[1:] {
		bare := strings.TrimLeft(t, "+-~?")
		if bare == "all" {
			all = t
		}
		if bare == "ptr" || strings.HasPrefix(bare, "ptr:") || strings.HasPrefix(bare, "ptr/") {
			r.add("spf", "No ptr mechanism", "warn", t, "ptr is deprecated and slow; list the addresses instead.")
		}
	}
	switch all {
	case "-all", "~all":
		r.add("spf", "Default for other servers", "pass", all, "")
	case "+all", "all":
		r.add("spf", "Default for other servers", "fail", all+": every server on the internet may send as this domain", "End the record with ~all or -all.")
	case "?all":
		r.add("spf", "Default for other servers", "warn", "?all: no opinion about other servers", "End the record with ~all or -all.")
	default:
		if !strings.Contains(strings.ToLower(rec), "redirect=") {
			r.add("spf", "Default for other servers", "warn", "no all mechanism", "End the record with ~all or -all.")
		}
	}
	w := &spfWalk{ctx: ctx}
	w.count(domain, 0, map[string]bool{})
	if w.lookups > 10 {
		r.add("spf", "DNS lookups (limit 10)", "fail", fmt.Sprintf("%d lookups", w.lookups), "Over 10 lookups is a permanent error: remove or flatten includes.")
	} else {
		r.add("spf", "DNS lookups (limit 10)", "pass", fmt.Sprintf("%d lookups", w.lookups), "")
	}
	if w.voids > 2 {
		r.add("spf", "Void lookups (limit 2)", "fail", fmt.Sprintf("%d lookups found nothing", w.voids), "Remove includes and mx/a terms that point at nothing.")
	}
	if len(w.notes) > 0 {
		r.add("spf", "Includes", "warn", strings.Join(w.notes, "; "), "Fix or remove the includes named.")
	}
	if ip.IsValid() {
		n := 0
		res, why := spfEval(ctx, ip, domain, 0, &n)
		st := map[string]string{"pass": "pass", "fail": "fail", "softfail": "fail", "neutral": "warn", "none": "fail", "permerror": "fail", "temperror": "unknown"}[res]
		fix := ""
		if st != "pass" && st != "unknown" {
			mech := "ip4:"
			if ip.Is6() {
				mech = "ip6:"
			}
			fix = "Add " + mech + ip.String() + " (or a mechanism that covers it) before the all term."
		}
		r.add("spf", "SPF for "+ip.String(), st, res+": "+why, fix)
	}
}

// ---- DKIM ----

var dkimSelectors = []string{"otono", "default", "dkim", "mail", "selector1", "selector2", "google", "k1", "k2", "k3", "s1", "s2", "key1", "key2", "smtp", "mx", "zoho", "mandrill", "everlytickey1", "mxvault", "pm", "fm1", "fm2", "fm3", "protonmail", "protonmail2", "protonmail3"}

// checkDKIM looks for keys under the given selector and the common ones. For a hosted
// domain the otono key must be the one this server signs with.
func checkDKIM(ctx context.Context, r *dreport, domain, selector string, hosted bool) {
	list := dkimSelectors
	if selector != "" {
		list = append([]string{selector}, dkimSelectors...)
	}
	found := 0
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	seen := map[string]bool{}
	for _, sel := range list {
		if seen[sel] {
			continue
		}
		seen[sel] = true
		wg.Add(1)
		go func(sel string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			txt, err := net.DefaultResolver.LookupTXT(ctx, sel+"._domainkey."+domain)
			if err != nil || len(txt) == 0 {
				if sel == selector {
					r.add("dkim", "Selector "+sel, "fail", "no key at "+sel+"._domainkey."+domain, "Publish the DKIM public key for this selector.")
				}
				return
			}
			rec := strings.Join(txt, "")
			mu.Lock()
			found++
			mu.Unlock()
			st, ev, fix := dkimKey(rec)
			if hosted && sel == "otono" && st != "fail" {
				if local := localDKIM(domain); local != "" && local != dkimTag(rec, "p") {
					st, ev, fix = "fail", "the published key is not the key this server signs with", "Publish the key shown in the panel's email authentication settings."
				}
			}
			r.add("dkim", "Selector "+sel, st, ev, fix)
		}(sel)
	}
	wg.Wait()
	if found == 0 && selector == "" {
		st := "unknown"
		if hosted {
			st = "fail"
		}
		r.add("dkim", "DKIM key", st, fmt.Sprintf("no key under %d common selectors", len(seen)), "Give the selector your mail is signed with (the s= of a DKIM-Signature header).")
	}
}

// dkimTag: the value of tag in a "k=v; k=v" record, with spaces removed.
func dkimTag(rec, tag string) string {
	for _, part := range strings.Split(rec, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), tag) {
			return strings.Join(strings.Fields(v), "")
		}
	}
	return ""
}

// dkimKey judges a published DKIM key record.
func dkimKey(rec string) (status, evidence, fix string) {
	p := dkimTag(rec, "p")
	if p == "" {
		return "warn", "revoked key (empty p=)", "Remove the record if the selector is no longer used."
	}
	raw, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return "fail", "p= is not valid base64", "Publish the key exactly as generated."
	}
	notes := []string{}
	if strings.Contains(strings.ToLower(dkimTag(rec, "t")), "y") {
		notes = append(notes, "testing flag t=y: receivers may ignore failures")
	}
	if h := strings.ToLower(dkimTag(rec, "h")); h != "" && !strings.Contains(h, "sha256") {
		notes = append(notes, "only "+h+" allowed: SHA-1 signatures are rejected")
	}
	if strings.ToLower(dkimTag(rec, "k")) == "ed25519" {
		if len(raw) != 32 {
			return "fail", "ed25519 key of the wrong length", "Publish the key exactly as generated."
		}
		if len(notes) > 0 {
			return "warn", "ed25519; " + strings.Join(notes, "; "), ""
		}
		return "pass", "ed25519", ""
	}
	pub, err := x509.ParsePKIXPublicKey(raw)
	if err != nil {
		return "fail", "the key does not parse", "Publish the key exactly as generated."
	}
	bits := 0
	if k, ok := pub.(interface{ Size() int }); ok {
		bits = k.Size() * 8
	}
	ev := fmt.Sprintf("RSA %d bits", bits)
	if len(notes) > 0 {
		ev += "; " + strings.Join(notes, "; ")
	}
	switch {
	case bits < 1024:
		return "fail", ev, "Use a 2048-bit key."
	case bits < 2048:
		return "warn", ev, "Use a 2048-bit key."
	case len(notes) > 0:
		return "warn", ev, ""
	}
	return "pass", ev, ""
}

// localDKIM: the public key this server signs the domain's mail with (selector otono).
func localDKIM(domain string) string {
	if !domainRE.MatchString(domain) {
		return ""
	}
	raw, err := readNoFollow(filepath.Join("/etc/opendkim/keys", domain, "otono.txt"))
	if err != nil || raw == nil {
		return ""
	}
	// A zone-file fragment: ( "v=DKIM1; k=rsa; " "p=MIIB..." "..." )
	joined := ""
	for _, m := range dkimQuotedRE.FindAllStringSubmatch(string(raw), -1) {
		joined += m[1]
	}
	return dkimTag(joined, "p")
}

// ---- DMARC and BIMI ----

// dmarcRecord: the v=DMARC1 TXT record at _dmarc.name, or "".
func dmarcRecord(ctx context.Context, name string) (string, error) {
	txt, err := net.DefaultResolver.LookupTXT(ctx, "_dmarc."+name)
	if err != nil && !isNotFound(err) {
		return "", err
	}
	for _, t := range txt {
		if strings.HasPrefix(strings.ToLower(strings.ReplaceAll(t, " ", "")), "v=dmarc1") {
			return t, nil
		}
	}
	return "", nil
}

// checkDMARC: the record (the organisational domain's if the domain has none), its policy,
// where reports go, and BIMI.
func checkDMARC(ctx context.Context, r *dreport, domain string) {
	rec, err := dmarcRecord(ctx, domain)
	where := domain
	if err == nil && rec == "" {
		if org, e := publicsuffix.EffectiveTLDPlusOne(domain); e == nil && org != domain {
			if rec, err = dmarcRecord(ctx, org); rec != "" {
				where = org
			}
		}
	}
	switch {
	case err != nil:
		r.add("dmarc", "DMARC record", "unknown", err.Error(), "")
		return
	case rec == "":
		r.add("dmarc", "DMARC record", "fail", "no record at _dmarc."+domain, "Publish TXT _dmarc."+domain+": v=DMARC1; p=quarantine; rua=mailto:postmaster@"+domain)
		return
	}
	r.add("dmarc", "DMARC record", "pass", "_dmarc."+where+": "+rec, "")
	policy := strings.ToLower(dkimTag(rec, "p"))
	if where != domain {
		if sp := strings.ToLower(dkimTag(rec, "sp")); sp != "" {
			policy = sp
		}
	}
	switch policy {
	case "reject":
		r.add("dmarc", "Policy", "pass", "p=reject", "")
	case "quarantine":
		r.add("dmarc", "Policy", "pass", "p=quarantine (reject is stronger)", "")
	case "none":
		r.add("dmarc", "Policy", "warn", "p=none: forged mail is only reported", "Move to p=quarantine once reports show your own mail passes.")
	default:
		r.add("dmarc", "Policy", "fail", "missing or invalid p=", "Set p=none, quarantine or reject.")
	}
	pct := dkimTag(rec, "pct")
	if pct != "" && pct != "100" {
		r.add("dmarc", "Coverage", "warn", "pct="+pct, "Raise pct to 100.")
	}
	rua := dkimTag(rec, "rua")
	if rua == "" {
		r.add("dmarc", "Aggregate reports", "warn", "no rua=", "Add rua=mailto:postmaster@"+domain+" to receive reports.")
	}
	orgWhere, _ := publicsuffix.EffectiveTLDPlusOne(where)
	for i, uri := range strings.Split(rua, ",") {
		if i >= 5 {
			break
		}
		addr := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(uri)), "mailto:")
		if j := strings.Index(addr, "!"); j >= 0 {
			addr = addr[:j]
		}
		rd := addrDomain(addr)
		if rd == "" || !domainRE.MatchString(rd) {
			continue
		}
		if orgA, _ := publicsuffix.EffectiveTLDPlusOne(rd); orgA == orgWhere {
			continue
		}
		auth := where + "._report._dmarc." + rd
		txt, _ := net.DefaultResolver.LookupTXT(ctx, auth)
		if slices.ContainsFunc(txt, func(t string) bool {
			return strings.HasPrefix(strings.ToLower(strings.ReplaceAll(t, " ", "")), "v=dmarc1")
		}) {
			r.add("dmarc", "Reports to "+rd, "pass", "authorised by "+auth, "")
		} else {
			r.add("dmarc", "Reports to "+rd, "warn", "no authorisation record at "+auth, "Reports are dropped until "+rd+" publishes TXT "+auth+": v=DMARC1")
		}
	}
	if bimi, _ := net.DefaultResolver.LookupTXT(ctx, "default._bimi."+domain); len(bimi) > 0 {
		if (policy == "quarantine" || policy == "reject") && (pct == "" || pct == "100") {
			r.add("dmarc", "BIMI", "pass", strings.Join(bimi, ""), "")
		} else {
			r.add("dmarc", "BIMI", "warn", strings.Join(bimi, ""), "BIMI needs DMARC at quarantine or reject with pct=100.")
		}
	}
}

// ---- blocklists ----

// dnsbl is a DNS blocklist and the entry that proves it answers this resolver.
type dnsbl struct {
	zone, test, name string
	allow            bool // an allowlist: listed is good
}

var domainLists = []dnsbl{
	{"dbl.spamhaus.org", "dbltest.com", "Spamhaus DBL", false},
	{"multi.surbl.org", "test.surbl.org", "SURBL", false},
	{"multi.uribl.com", "test.uribl.com", "URIBL", false},
}

var ipLists = []dnsbl{
	{"zen.spamhaus.org", "127.0.0.2", "Spamhaus ZEN", false},
	{"bl.spamcop.net", "127.0.0.2", "SpamCop", false},
	{"b.barracudacentral.org", "127.0.0.2", "Barracuda", false},
	{"dnsbl-1.uceprotect.net", "127.0.0.2", "UCEPROTECT 1", false},
	{"dnsbl-2.uceprotect.net", "127.0.0.2", "UCEPROTECT 2", false},
	{"dnsbl-3.uceprotect.net", "127.0.0.2", "UCEPROTECT 3", false},
	{"psbl.surriel.com", "127.0.0.2", "PSBL", false},
	{"bl.mailspike.net", "127.0.0.2", "Mailspike", false},
	{"list.dnswl.org", "127.0.0.2", "DNSWL", true},
}

// listAnswer: the A records of name. The answers lists give to resolvers they refuse
// (Spamhaus 127.255.255.x, URIBL 127.0.0.1) are an error, never a listing.
func listAnswer(ctx context.Context, zone, name string) ([]string, error) {
	addrs, err := net.DefaultResolver.LookupHost(ctx, name)
	if isNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		switch {
		case err != nil || !ip.Is4() || ip.As4()[0] != 127:
			return nil, errors.New("unexpected answer " + a + ": the resolver answers for names that do not exist")
		case strings.HasPrefix(a, "127.255.255."), a == "127.0.0.1" && (zone == "multi.uribl.com" || zone == "multi.surbl.org"), a == "127.0.0.255" && zone == "list.dnswl.org":
			return nil, errors.New("the list refuses this resolver (" + a + ")")
		}
	}
	return addrs, nil
}

var listWorks sync.Map // zone -> when it last answered its own test entry

// listUsable: the list answers its test entry through this resolver; otherwise "not listed"
// would mean nothing.
func listUsable(ctx context.Context, l dnsbl) error {
	if t, ok := listWorks.Load(l.zone); ok && time.Since(t.(time.Time)) < time.Hour {
		return nil
	}
	q := l.test + "." + l.zone
	if a, err := netip.ParseAddr(l.test); err == nil {
		q = reverseName(a) + "." + l.zone
	}
	addrs, err := listAnswer(ctx, l.zone, q)
	if err != nil {
		return err
	}
	if len(addrs) == 0 {
		return errors.New("the list's test entry is not listed: this resolver is refused, or the list is gone")
	}
	listWorks.Store(l.zone, time.Now())
	return nil
}

// reverseName is the address in blocklist query form (reversed octets or nibbles).
func reverseName(a netip.Addr) string {
	if a.Is4() {
		b := a.As4()
		return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	}
	b := a.As16()
	h := hex.EncodeToString(b[:])
	parts := make([]string, 0, 32)
	for i := len(h) - 1; i >= 0; i-- {
		parts = append(parts, string(h[i]))
	}
	return strings.Join(parts, ".")
}

const listResolverFix = "Use a local caching resolver (for example unbound): public resolvers are refused."

// checkDomainLists looks the organisational domain up in the domain blocklists.
func checkDomainLists(ctx context.Context, r *dreport, domain string) {
	org, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		org = domain
	}
	for _, l := range domainLists {
		if err := listUsable(ctx, l); err != nil {
			r.add("reputation", l.name+" (domain)", "unknown", err.Error(), listResolverFix)
			continue
		}
		addrs, err := listAnswer(ctx, l.zone, org+"."+l.zone)
		switch {
		case err != nil:
			r.add("reputation", l.name+" (domain)", "unknown", err.Error(), "")
		case len(addrs) > 0:
			r.add("reputation", l.name+" (domain)", "fail", org+" listed: "+strings.Join(addrs, ", "), "Find and stop the abuse, then ask "+l.name+" for delisting.")
		default:
			r.add("reputation", l.name+" (domain)", "pass", org+" not listed", "")
		}
	}
}

// checkIPLists: for an MX (lightOnly) only Spamhaus, and a listing is a warning: the
// receiver's reputation is its own business.
func checkIPLists(ctx context.Context, r *dreport, label string, ip netip.Addr, lightOnly bool) {
	for _, l := range ipLists {
		if (ip.Is6() || lightOnly) && l.zone != "zen.spamhaus.org" {
			continue
		} // most lists are IPv4 only
		name := label + ": " + l.name
		if err := listUsable(ctx, l); err != nil {
			r.add("reputation", name, "unknown", err.Error(), listResolverFix)
			continue
		}
		addrs, err := listAnswer(ctx, l.zone, reverseName(ip)+"."+l.zone)
		switch {
		case err != nil:
			r.add("reputation", name, "unknown", err.Error(), "")
		case l.allow && len(addrs) > 0:
			r.add("reputation", name, "pass", "on the allowlist", "")
		case l.allow:
			r.add("reputation", name, "na", "not on the allowlist", "")
		case len(addrs) > 0:
			st, fix := "fail", "Find and stop the abuse, then request delisting from "+l.name+"."
			if lightOnly {
				st = "warn"
			}
			pbl := func(a string) bool { return a == "127.0.0.10" || a == "127.0.0.11" }
			if l.zone == "zen.spamhaus.org" && !slices.ContainsFunc(addrs, func(a string) bool { return !pbl(a) }) {
				st, fix = "warn", "Spamhaus PBL: this range should not send mail directly. If it is a mail server, remove it at spamhaus.org/pbl; otherwise send through your provider's smarthost."
			}
			r.add("reputation", name, st, "listed: "+strings.Join(addrs, ", "), fix)
		default:
			r.add("reputation", name, "pass", "not listed", "")
		}
	}
}

// ---- receiving side: MX, reverse DNS, SMTP, TLS, MTA-STS, TLS-RPT, DANE ----

// mxHost is one MX with the public addresses it resolves to.
type mxHost struct {
	name  string
	addrs []netip.Addr
	certs []*x509.Certificate // from the first successful STARTTLS (under dreport.mu)
}

var genericPTR = regexp.MustCompile(`(?i)(\d{1,3}[.-]\d{1,3}[.-]\d{1,3}[.-]\d{1,3})|dynamic|dhcp|pool|dsl|cable|dial|ppp|broadband|customer|client|host-?\d`)

// checkReceiving tests how the domain receives mail. It connects only to public addresses,
// at most three MX hosts.
func checkReceiving(ctx context.Context, r *dreport, domain string) {
	mx, err := net.DefaultResolver.LookupMX(ctx, domain)
	hosts := []*mxHost{}
	switch {
	case err != nil && !isNotFound(err):
		r.add("mx", "MX records", "unknown", err.Error(), "")
		return
	case len(mx) == 1 && (mx[0].Host == "." || mx[0].Host == ""):
		r.add("mx", "MX records", "na", "null MX: the domain accepts no mail", "")
		return
	case len(mx) == 0:
		r.add("mx", "MX records", "warn", "no MX: senders fall back to the A/AAAA record", "Publish an MX record.")
		hosts = append(hosts, &mxHost{name: domain})
	default:
		list := []string{}
		for _, m := range mx {
			list = append(list, fmt.Sprintf("%d %s", m.Pref, strings.TrimSuffix(m.Host, ".")))
		}
		r.add("mx", "MX records", "pass", strings.Join(list, ", "), "")
		for i, m := range mx {
			if i < 5 {
				hosts = append(hosts, &mxHost{name: strings.ToLower(strings.TrimSuffix(m.Host, "."))})
			}
		}
	}
	anyV6 := false
	for _, h := range hosts {
		if !domainRE.MatchString(h.name) {
			r.add("mx", h.name, "fail", "not a valid host name", "Point the MX at a host name.")
			continue
		}
		if cname, err := net.DefaultResolver.LookupCNAME(ctx, h.name); err == nil && !strings.EqualFold(strings.TrimSuffix(cname, "."), h.name) {
			r.add("mx", h.name, "warn", "is a CNAME to "+cname, "An MX must name a host with its own A/AAAA records.")
		}
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", h.name)
		if err != nil || len(addrs) == 0 {
			r.add("mx", h.name, "fail", "does not resolve", "Give the host an A (and AAAA) record.")
			continue
		}
		for i, a := range addrs {
			if i >= 4 {
				break
			}
			a = a.Unmap()
			if !publicAddr(a) {
				r.add("mx", h.name+" "+a.String(), "fail", "not a public address", "An MX must resolve to public addresses.")
				continue
			}
			if a.Is6() {
				anyV6 = true
			}
			h.addrs = append(h.addrs, a)
			names, _ := net.DefaultResolver.LookupAddr(ctx, a.String())
			if len(names) == 0 {
				r.add("mx", "Reverse DNS "+a.String(), "warn", "no PTR record", "Ask the network provider to set the PTR to "+h.name+".")
				continue
			}
			ptr := strings.ToLower(strings.TrimSuffix(names[0], "."))
			fwd, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", ptr)
			switch {
			case !slices.ContainsFunc(fwd, func(x netip.Addr) bool { return x.Unmap() == a }):
				r.add("mx", "Reverse DNS "+a.String(), "warn", ptr+" does not resolve back to "+a.String(), "Make the PTR name resolve to the address (FCrDNS).")
			case genericPTR.MatchString(ptr):
				r.add("mx", "Reverse DNS "+a.String(), "warn", ptr+" looks generic", "Use a mail host name as PTR, such as "+h.name+".")
			default:
				r.add("mx", "Reverse DNS "+a.String(), "pass", ptr, "")
			}
		}
	}
	if !anyV6 {
		r.add("mx", "IPv6", "na", "no MX has an IPv6 address", "Optional.")
	}
	// One SMTP session per MX and address family, three MX at most.
	var wg sync.WaitGroup
	for i, h := range hosts {
		if i >= 3 {
			break
		}
		var v4, v6 netip.Addr
		for _, a := range h.addrs {
			if a.Is4() && !v4.IsValid() {
				v4 = a
			} else if a.Is6() && !v6.IsValid() {
				v6 = a
			}
		}
		for _, a := range []netip.Addr{v4, v6} {
			if !a.IsValid() {
				continue
			}
			wg.Add(1)
			go func(h *mxHost, a netip.Addr) { defer wg.Done(); smtpProbe(ctx, r, h, a) }(h, a)
		}
		if v4.IsValid() {
			checkIPLists(ctx, r, "MX "+v4.String(), v4, true)
		}
	}
	wg.Wait()
	checkMTASTS(ctx, r, domain, hosts)
	txt, _ := net.DefaultResolver.LookupTXT(ctx, "_smtp._tls."+domain)
	if slices.ContainsFunc(txt, func(t string) bool { return strings.HasPrefix(strings.ToLower(t), "v=tlsrptv1") }) {
		r.add("mta-sts", "TLS-RPT", "pass", strings.Join(txt, " "), "")
	} else {
		r.add("mta-sts", "TLS-RPT", "na", "no _smtp._tls record", "Optional: v=TLSRPTv1; rua=mailto:postmaster@"+domain+" reports TLS failures.")
	}
	for i, h := range hosts {
		if i < 3 && len(h.addrs) > 0 {
			checkDANE(ctx, r, h)
		}
	}
}

var smtpEhloName = sync.OnceValue(func() string {
	if v, err := postconfValue("myhostname"); err == nil && domainRE.MatchString(strings.TrimSpace(v)) {
		return strings.TrimSpace(v)
	}
	if h, _ := os.Hostname(); domainRE.MatchString(h) {
		return h
	}
	return "localhost.localdomain"
})

// smtpProbe opens one SMTP session to an MX address: greeting, EHLO, STARTTLS, certificate.
// No mail is sent.
func smtpProbe(ctx context.Context, r *dreport, h *mxHost, a netip.Addr) {
	label := h.name + " " + a.String()
	start := time.Now()
	conn, err := guardedDialer(10*time.Second, "25").DialContext(ctx, "tcp", net.JoinHostPort(a.String(), "25"))
	if errors.Is(err, syscall.ENETUNREACH) {
		r.add("smtp", label, "unknown", "not tested: this server has no route to "+a.String(), "")
		return
	} // no IPv6 here
	if err != nil {
		r.add("smtp", label, "fail", "no connection on port 25: "+err.Error(), "Open port 25 to the internet on this MX.")
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(40 * time.Second))
	// The MX may belong to the tester: its answers are read up to 64 KB in all.
	tp := textproto.NewConn(struct {
		io.Reader
		io.Writer
		io.Closer
	}{io.LimitReader(conn, 64<<10), conn, conn})
	_, banner, err := tp.ReadResponse(220)
	if err != nil {
		r.add("smtp", label, "fail", "no 220 greeting: "+err.Error(), "")
		return
	}
	if delay := time.Since(start); delay > 5*time.Second {
		r.add("smtp", label+" greeting", "warn", fmt.Sprintf("greeting after %.0f s", delay.Seconds()), "Some senders give up after a long greeting delay.")
	}
	if _, err := tp.Cmd("EHLO %s", smtpEhloName()); err != nil {
		r.add("smtp", label, "fail", err.Error(), "")
		return
	}
	_, ehlo, err := tp.ReadResponse(250)
	if err != nil {
		r.add("smtp", label, "fail", "EHLO refused: "+err.Error(), "")
		return
	}
	lines := strings.Split(ehlo, "\n")
	ext := map[string]bool{}
	for _, l := range lines[1:] {
		if f := strings.Fields(l); len(f) > 0 {
			ext[strings.ToUpper(f[0])] = true
		}
	}
	missing := []string{}
	for _, e := range []string{"PIPELINING", "8BITMIME", "SIZE"} {
		if !ext[e] {
			missing = append(missing, e)
		}
	}
	ev := "greeting: " + clean(banner, 120) + "; EHLO: " + clean(lines[0], 80)
	if len(missing) > 0 {
		ev += "; does not offer " + strings.Join(missing, ", ")
	} // optional: senders cope
	r.add("smtp", label, "pass", ev, "")
	if ext["AUTH"] {
		r.add("smtp", label+" AUTH", "warn", "AUTH offered on port 25 before TLS", "Offer AUTH only after STARTTLS (Postfix: smtpd_tls_auth_only = yes).")
	}
	if !ext["STARTTLS"] {
		r.add("tls", label, "fail", "no STARTTLS", "Enable TLS on the MX: mail to it travels unencrypted.")
		return
	}
	if _, err := tp.Cmd("STARTTLS"); err != nil {
		r.add("tls", label, "fail", err.Error(), "")
		return
	}
	if _, _, err := tp.ReadResponse(220); err != nil {
		r.add("tls", label, "fail", "STARTTLS refused: "+err.Error(), "")
		return
	}
	// Verified below, by hand, so each problem (name, chain, expiry) is reported on its own.
	tc := tls.Client(conn, &tls.Config{ServerName: h.name, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
	if err := tc.HandshakeContext(ctx); err != nil {
		r.add("tls", label, "fail", "TLS handshake failed: "+err.Error(), "Fix the TLS setup of the MX.")
		return
	}
	st := tc.ConnectionState()
	_, _ = io.WriteString(tc, "QUIT\r\n")
	certs := st.PeerCertificates
	if len(certs) == 0 {
		r.add("tls", label, "fail", "no certificate", "")
		return
	}
	r.mu.Lock()
	if h.certs == nil {
		h.certs = certs
	}
	r.mu.Unlock()
	proto := tls.VersionName(st.Version) + ", " + tls.CipherSuiteName(st.CipherSuite)
	if st.Version < tls.VersionTLS12 {
		r.add("tls", label+" protocol", "warn", proto, "Enable TLS 1.2 or 1.3.")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	leaf := certs[0]
	days := int(time.Until(leaf.NotAfter).Hours() / 24)
	_, verr := leaf.Verify(x509.VerifyOptions{DNSName: h.name, Intermediates: inter})
	switch {
	case time.Now().After(leaf.NotAfter):
		r.add("tls", label+" certificate", "fail", "expired "+leaf.NotAfter.UTC().Format("2006-01-02"), "Renew the certificate.")
	case verr != nil:
		var hn x509.HostnameError
		var ua x509.UnknownAuthorityError
		fix := "Install a certificate from a public CA with its full chain."
		if errors.As(verr, &hn) {
			fix = "The certificate must name " + h.name + " (it names " + strings.Join(leaf.DNSNames, ", ") + ")."
		} else if errors.As(verr, &ua) && len(certs) == 1 {
			fix = "Send the intermediate certificates with the certificate (missing chain)."
		}
		r.add("tls", label+" certificate", "warn", verr.Error()+"; "+proto, fix+" Most senders still deliver; MTA-STS and DANE senders do not.")
	case days < 14:
		r.add("tls", label+" certificate", "warn", fmt.Sprintf("expires in %d days", days), "Renew the certificate.")
	default:
		r.add("tls", label+" certificate", "pass", fmt.Sprintf("trusted, valid %d more days; %s", days, proto), "")
	}
}

var mtaStsMX = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// checkMTASTS fetches the policy over HTTPS (public addresses only, no redirects) and
// checks that it covers every MX.
func checkMTASTS(ctx context.Context, r *dreport, domain string, hosts []*mxHost) {
	txt, _ := net.DefaultResolver.LookupTXT(ctx, "_mta-sts."+domain)
	rec := ""
	for _, t := range txt {
		if strings.HasPrefix(strings.ToLower(strings.ReplaceAll(t, " ", "")), "v=stsv1") {
			rec = t
		}
	}
	if rec == "" {
		r.add("mta-sts", "MTA-STS", "na", "no _mta-sts record", "Optional: makes senders require TLS to your MX.")
		return
	}
	if dkimTag(rec, "id") == "" {
		r.add("mta-sts", "MTA-STS record", "fail", rec, "The record needs an id= value.")
	}
	client := &http.Client{Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not allowed for the MTA-STS policy")
		},
		Transport: &http.Transport{DialContext: guardedDialer(8*time.Second, "443").DialContext, Proxy: nil, TLSHandshakeTimeout: 8 * time.Second, ResponseHeaderTimeout: 8 * time.Second, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://mta-sts."+domain+"/.well-known/mta-sts.txt", nil)
	resp, err := client.Do(req)
	if err != nil {
		r.add("mta-sts", "MTA-STS policy", "fail", err.Error(), "Serve the policy at https://mta-sts."+domain+"/.well-known/mta-sts.txt with a valid certificate.")
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != 200 {
		r.add("mta-sts", "MTA-STS policy", "fail", fmt.Sprintf("HTTP %d", resp.StatusCode), "Serve the policy file with status 200.")
		return
	}
	mode, maxAge, patterns := "", 0, []string{}
	sc := bufio.NewScanner(strings.NewReader(string(body)))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = strings.ToLower(strings.TrimSpace(v))
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "mode":
			mode = v
		case "max_age":
			maxAge, _ = strconv.Atoi(v)
		case "mx":
			if mtaStsMX.MatchString(v) && len(patterns) < 20 {
				patterns = append(patterns, v)
			}
		}
	}
	ev := fmt.Sprintf("mode %s, max_age %d, mx %s", mode, maxAge, strings.Join(patterns, " "))
	switch mode {
	case "enforce":
		r.add("mta-sts", "MTA-STS policy", "pass", ev, "")
	case "testing":
		r.add("mta-sts", "MTA-STS policy", "warn", ev, "Switch to mode: enforce once TLS reports are clean.")
	case "none":
		r.add("mta-sts", "MTA-STS policy", "na", ev, "")
	default:
		r.add("mta-sts", "MTA-STS policy", "fail", "invalid mode: "+ev, "mode must be enforce, testing or none.")
	}
	if maxAge > 0 && maxAge < 86400 {
		r.add("mta-sts", "MTA-STS max_age", "warn", strconv.Itoa(maxAge)+" seconds", "Use at least 604800 (a week).")
	}
	if mode == "none" {
		return
	}
	for _, h := range hosts {
		covered := slices.ContainsFunc(patterns, func(p string) bool {
			if rest, ok := strings.CutPrefix(p, "*."); ok {
				_, tail, found := strings.Cut(h.name, ".")
				return found && tail == rest
			}
			return p == h.name
		})
		if !covered {
			r.add("mta-sts", "MTA-STS covers "+h.name, "fail", "the policy does not list this MX", "Add mx: "+h.name+" to the policy: senders in enforce mode refuse this MX.")
		}
	}
}

// checkDANE compares DNSSEC-validated TLSA records with the certificate the MX showed.
func checkDANE(ctx context.Context, r *dreport, h *mxHost) {
	if _, err := exec.LookPath("dig"); err != nil {
		return
	}
	res, err := digQuery(ctx, "TLSA", "_25._tcp."+h.name)
	if err != nil {
		r.add("dane", "DANE "+h.name, "unknown", err.Error(), "")
		return
	}
	if len(res.Answer) == 0 {
		r.add("dane", "DANE "+h.name, "na", "no TLSA record", "Optional; needs DNSSEC.")
		return
	}
	if !res.AD {
		r.add("dane", "DANE "+h.name, "unknown", "TLSA records, but the resolver did not validate them (DNSSEC)", "Sign the zone of "+h.name+" with DNSSEC; unvalidated TLSA records are ignored by senders.")
		return
	}
	r.mu.Lock()
	certs := h.certs
	r.mu.Unlock()
	if len(certs) == 0 {
		r.add("dane", "DANE "+h.name, "unknown", "no certificate to compare (STARTTLS failed)", "")
		return
	}
	matched := ""
	for _, f := range res.Answer {
		if len(f) < 8 {
			continue
		}
		usage, sel, mt, want := f[4], f[5], f[6], strings.ToLower(strings.Join(f[7:], ""))
		candidates := certs[:1]
		if usage == "2" || usage == "0" {
			candidates = certs[1:]
		}
		for _, c := range candidates {
			data := c.Raw
			if sel == "1" {
				data = c.RawSubjectPublicKeyInfo
			}
			var got string
			switch mt {
			case "0":
				got = hex.EncodeToString(data)
			case "1":
				s := sha256.Sum256(data)
				got = hex.EncodeToString(s[:])
			case "2":
				s := sha512.Sum512(data)
				got = hex.EncodeToString(s[:])
			}
			if got != "" && got == want {
				matched = strings.Join(f[4:7], " ")
			}
		}
	}
	if matched != "" {
		r.add("dane", "DANE "+h.name, "pass", "TLSA "+matched+" matches the certificate", "")
	} else {
		r.add("dane", "DANE "+h.name, "fail", "no TLSA record matches the certificate the MX shows", "Publish TLSA records for the current certificate (keep the old one during a key change).")
	}
}

// ---- this server, for the domains it hosts ----

// checkServerIdentity: this server's reverse DNS, HELO name, outgoing port 25 and whether
// the domain's MX and the panel's routing agree.
func checkServerIdentity(ctx context.Context, r *dreport, domain string) {
	ipStr := primaryIPv4()
	ip, err := netip.ParseAddr(ipStr)
	if err != nil || !publicAddr(ip) {
		r.add("server", "Sending IP", "unknown", "no public IPv4 address on this server ("+ipStr+")", "")
		return
	}
	helo := smtpEhloName()
	names, _ := net.DefaultResolver.LookupAddr(ctx, ipStr)
	ptr := ""
	if len(names) > 0 {
		ptr = strings.ToLower(strings.TrimSuffix(names[0], "."))
	}
	switch {
	case ptr == "":
		r.add("server", "Reverse DNS of "+ipStr, "fail", "no PTR record", "Ask the provider of "+ipStr+" to set its PTR to "+helo+".")
	case ptr != strings.ToLower(helo):
		r.add("server", "Reverse DNS of "+ipStr, "warn", "PTR "+ptr+", but Postfix greets as "+helo, "Make the PTR and Postfix's myhostname the same name.")
	default:
		r.add("server", "Reverse DNS of "+ipStr, "pass", ptr, "")
	}
	if fwd, _ := net.DefaultResolver.LookupNetIP(ctx, "ip4", helo); slices.Contains(fwd, ip) {
		r.add("server", "HELO name "+helo, "pass", "resolves to "+ipStr, "")
	} else {
		r.add("server", "HELO name "+helo, "fail", helo+" does not resolve to "+ipStr, "Give "+helo+" an A record for "+ipStr+", or set myhostname to a name that has one.")
	}
	// Port 25 out: many networks block it, and then nothing leaves the queue.
	if c, err := guardedDialer(8*time.Second, "25").DialContext(ctx, "tcp", "gmail-smtp-in.l.google.com:25"); err == nil {
		c.Close()
		r.add("server", "Outgoing port 25", "pass", "this server reaches other mail servers", "")
	} else {
		r.add("server", "Outgoing port 25", "fail", err.Error(), "The network blocks outgoing port 25: ask the provider to open it, or use a smarthost.")
	}
	mx, _ := net.DefaultResolver.LookupMX(ctx, domain)
	here := false
	for i, m := range mx {
		if i >= 5 {
			break
		}
		addrs, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", strings.TrimSuffix(m.Host, "."))
		for _, a := range addrs {
			if localAddress(a.Unmap()) {
				here = true
			}
		}
	}
	mode := mailRoutingMode(domain)
	switch {
	case len(mx) == 0:
	case mode == "local" && !here:
		r.add("server", "Mail routing", "warn", "the panel delivers "+domain+" here, but no MX points to this server", "Point the MX here, or set the domain's mail routing to remote.")
	case mode != "local" && here:
		r.add("server", "Mail routing", "warn", "the MX points here, but the panel's routing for "+domain+" is "+mode, "Set the domain's mail routing to local.")
	default:
		r.add("server", "Mail routing", "pass", "routing "+mode+", MX here: "+strconv.FormatBool(here), "")
	}
	if q, err := queueCountCached(); err == nil {
		if q > 500 {
			r.add("server", "Mail queue", "warn", fmt.Sprintf("%d messages queued", q), "Check Email › Mail queue for stuck mail.")
		} else {
			r.add("server", "Mail queue", "pass", fmt.Sprintf("%d messages queued", q), "")
		}
	}
}

// ---- DNS audit: SPF, DKIM and DMARC of many domains at once ----

var dnsAuditCache = struct {
	sync.Mutex
	m     map[string]deliveryCached
	fresh map[string]time.Time
}{m: map[string]deliveryCached{}, fresh: map[string]time.Time{}}

var dnsAuditSem = make(chan struct{}, 6) // across all calls

// mailDNSAudit {names: [...], fresh?}: per domain the SPF, DKIM (selector otono, against this
// server's key) and DMARC states, and whether its name servers are this server.
func mailDNSAudit(payload map[string]any, scope map[string]bool) (map[string]any, error) {
	names := []string{}
	if list, ok := payload["names"].([]any); ok {
		for _, v := range list {
			d, _ := v.(string)
			d = strings.ToLower(d)
			if domainRE.MatchString(d) && inScope(scope, d) && len(names) < 2000 && !slices.Contains(names, d) {
				names = append(names, d)
			}
		}
	}
	fresh := payload["fresh"] == true
	who := "admin"
	if scope != nil {
		who = "account:" + str(payload, "account")
	}
	dnsAuditCache.Lock()
	if fresh && time.Since(dnsAuditCache.fresh[who]) < 5*time.Minute {
		fresh = false
	} // a fresh check every 5 minutes
	if fresh {
		dnsAuditCache.fresh[who] = time.Now()
	}
	for k, t := range dnsAuditCache.fresh {
		if time.Since(t) > 5*time.Minute {
			delete(dnsAuditCache.fresh, k)
		}
	}
	dnsAuditCache.Unlock()
	ip, _ := netip.ParseAddr(primaryIPv4())
	items := make([]map[string]any, len(names))
	sem := dnsAuditSem
	stop := time.Now().Add(8 * time.Minute) // the rest is reported as pending: the next call continues
	var wg sync.WaitGroup
	for i, d := range names {
		dnsAuditCache.Lock()
		c, ok := dnsAuditCache.m[d]
		dnsAuditCache.Unlock()
		if ok && !fresh && time.Since(c.at) < time.Hour {
			items[i] = c.out
			continue
		}
		wg.Add(1)
		go func(i int, d string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if time.Now().After(stop) {
				items[i] = map[string]any{"domain": d, "pending": true}
				return
			}
			items[i] = auditDomain(d, ip)
			dnsAuditCache.Lock()
			for k, v := range dnsAuditCache.m {
				if time.Since(v.at) > time.Hour {
					delete(dnsAuditCache.m, k)
				}
			}
			dnsAuditCache.m[d] = deliveryCached{time.Now(), items[i]}
			dnsAuditCache.Unlock()
		}(i, d)
	}
	wg.Wait()
	return map[string]any{"items": items}, nil
}

// auditDomain is the short SPF, DKIM and DMARC state of one domain for the audit table.
func auditDomain(d string, ip netip.Addr) map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out := map[string]any{"domain": d, "checked": time.Now().UTC().Format(time.RFC3339)}
	org, _ := publicsuffix.EffectiveTLDPlusOne(d)
	out["subdomain"] = org != "" && org != d
	ns, _ := net.DefaultResolver.LookupNS(ctx, d)
	nsHere := false
	for i, n := range ns {
		if i >= 6 {
			break
		}
		addrs, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", strings.TrimSuffix(n.Host, "."))
		for _, a := range addrs {
			if localAddress(a.Unmap()) {
				nsHere = true
			}
		}
	}
	out["nsHere"] = nsHere
	spf := map[string]any{}
	recs, err := spfRecord(ctx, d)
	switch {
	case err != nil:
		spf["status"], spf["detail"] = "unknown", err.Error()
	case len(recs) == 0:
		spf["status"], spf["detail"] = "fail", "no SPF record"
	case len(recs) > 1:
		spf["status"], spf["detail"] = "fail", "more than one SPF record"
	default:
		w := &spfWalk{ctx: ctx}
		w.count(d, 0, map[string]bool{})
		terms := strings.Fields(strings.ToLower(recs[0]))[1:]
		has := func(t string) bool { return slices.Contains(terms, t) }
		res := "pass"
		if ip.IsValid() {
			n := 0
			res, _ = spfEval(ctx, ip, d, 0, &n)
		}
		switch {
		case has("+all") || has("all"):
			spf["status"], spf["detail"] = "fail", "+all lets anyone send"
		case w.lookups > 10:
			spf["status"], spf["detail"] = "fail", fmt.Sprintf("%d DNS lookups (limit 10)", w.lookups)
		case res == "temperror":
			spf["status"], spf["detail"] = "unknown", "could not evaluate for this server"
		case res != "pass":
			spf["status"], spf["detail"] = "fail", "does not allow this server ("+ip.String()+"): "+res
		case !has("~all") && !has("-all") && !strings.Contains(recs[0], "redirect="):
			spf["status"], spf["detail"] = "warn", "no ~all or -all"
		case slices.ContainsFunc(terms, func(t string) bool {
			b := strings.TrimLeft(t, "+-~?")
			return b == "ptr" || strings.HasPrefix(b, "ptr:")
		}):
			spf["status"], spf["detail"] = "warn", "uses ptr"
		default:
			spf["status"], spf["detail"] = "ok", clean(recs[0], 300)
		}
	}
	out["spf"] = spf
	dkim := map[string]any{}
	txt, err := net.DefaultResolver.LookupTXT(ctx, "otono._domainkey."+d)
	switch {
	case err != nil && !isNotFound(err):
		dkim["status"], dkim["detail"] = "unknown", err.Error()
	case len(txt) == 0:
		dkim["status"], dkim["detail"] = "fail", "no key published (selector otono)"
	default:
		rec := strings.Join(txt, "")
		st, ev, _ := dkimKey(rec)
		if st == "pass" {
			st = "ok"
		}
		if local := localDKIM(d); local == "" {
			st, ev = "warn", "published, but this server has no key for the domain"
		} else if local != dkimTag(rec, "p") {
			st, ev = "fail", "the published key is not the key this server signs with"
		}
		dkim["status"], dkim["detail"] = st, ev
	}
	out["dkim"] = dkim
	dm := map[string]any{}
	rec, err := dmarcRecord(ctx, d)
	inherited := false
	if err == nil && rec == "" && org != "" && org != d {
		if rec, err = dmarcRecord(ctx, org); rec != "" {
			inherited = true
		}
	}
	switch p := strings.ToLower(dkimTag(rec, "p")); {
	case err != nil:
		dm["status"], dm["detail"] = "unknown", err.Error()
	case rec == "":
		dm["status"], dm["detail"] = "fail", "no DMARC record"
	case inherited:
		dm["status"], dm["detail"] = "na", "uses the policy of "+org
	case p == "reject" || p == "quarantine":
		dm["status"], dm["detail"] = "ok", "p="+p
	case p == "none":
		dm["status"], dm["detail"] = "warn", "p=none: only reports"
	default:
		dm["status"], dm["detail"] = "fail", "invalid record"
	}
	out["dmarc"] = dm
	return out
}
