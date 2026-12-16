package main

// Sender authentication for mail filtering: SPF, DKIM, DMARC and the client's reverse DNS.
// A domain (or the server default) picks an action for mail that fails a check; the
// strongest of those and the spam verdict wins (mailScanFilter).
//
// SPF is evaluated by spfEval (mail_deliverability.go), which checks both kinds of
// mechanism: address ones (ip4, ip6) against the client, and domain ones (a, mx, include,
// redirect) through DNS. DKIM is verified here; DMARC needs an aligned SPF or DKIM pass.
// The client, its HELO name and its reverse name come from this server's own Received line,
// where Postfix writes "unknown" unless the PTR name resolves back to the address.
//
// A DNS error (temperror) never acts on a message: mail must not be held because a resolver
// was slow. shortcut: SPF macros are not expanded (the result is neutral, no action); add
// macro expansion when admins report domains that depend on them.

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// receivedFromRE reads "from HELO (NAME [IP])" from Postfix's Received line.
var receivedFromRE = regexp.MustCompile(`(?i)\bfrom\s+(\S+)\s+\((\S+)\s+\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]\)`)

// dkimLookupTXT is replaced in tests.
var dkimLookupTXT = func(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

var actionRank = map[string]int{"deliver": 0, "junk": 1, "quarantine": 2, "delete": 3}

// authFinding is one failed check and the action the policy gives it.
type authFinding struct{ action, reason string }

// authChecksOn: at least one check has an action.
func authChecksOn(e scanEffective) bool {
	return e.SPFAction != "off" || e.DMARCAction != "off" || e.RDNSAction != "off"
}

// senderAuth runs the checks the policy turns on. received is this server's Received line,
// sender the envelope sender, message the whole message.
func senderAuth(ctx context.Context, e scanEffective, received, sender, message string) []authFinding {
	m := receivedFromRE.FindStringSubmatch(received)
	if m == nil {
		return nil
	}
	helo, ptr := strings.ToLower(strings.Trim(m[1], "[]")), strings.ToLower(m[2])
	ip, err := netip.ParseAddr(m[3])
	if err != nil {
		return nil
	}
	ip = ip.Unmap()
	h, _ := scanHeaders(message)
	fromDomain := authDomain(headerAddress(h["from"]))
	mailFrom := authDomain(sender)
	out := []authFinding{}

	// SPF: the MAIL FROM domain, or the HELO name for a bounce (empty sender).
	spfDomain := mailFrom
	if spfDomain == "" {
		spfDomain = helo
	}
	spf := "none"
	if (e.SPFAction != "off" || e.DMARCAction != "off") && digNameRE.MatchString(spfDomain) {
		lookups := 0
		var why string
		spf, why = spfEval(ctx, ip, spfDomain, 0, &lookups)
		if e.SPFAction != "off" && (spf == "fail" || (spf == "softfail" && e.SPFSoftfail)) {
			out = append(out, authFinding{e.SPFAction, fmt.Sprintf("SPF %s for %s from %s (%s)", spf, spfDomain, ip, why)})
		}
	}

	if e.DMARCAction != "off" && fromDomain != "" {
		// SPF alignment is judged on the domain SPF was run on (the HELO name for a bounce).
		if result, policy, why := dmarcCheck(ctx, fromDomain, spfDomain, spf, message); result == "fail" && (!e.DMARCPolicy || policy != "none") {
			out = append(out, authFinding{e.DMARCAction, fmt.Sprintf("DMARC fail for %s (p=%s): %s", fromDomain, policy, why)})
		}
	}

	if e.RDNSAction != "off" {
		temp := false
		if ptr == "unknown" || ptr == "" {
			// Postfix also writes "unknown" after a temporary DNS failure: look again.
			ptr, temp = confirmedPTR(ctx, ip)
		}
		switch {
		case temp:
		case ptr == "":
			out = append(out, authFinding{e.RDNSAction, fmt.Sprintf("no confirmed reverse DNS for %s", ip)})
		case e.RDNSAligned && !orgAligned(ptr, mailFrom) && !orgAligned(ptr, fromDomain):
			out = append(out, authFinding{e.RDNSAction, fmt.Sprintf("reverse DNS %s is not in the sender's domain (%s)", ptr, firstNonEmpty(fromDomain, mailFrom))})
		}
	}
	return out
}

// confirmedPTR: a PTR name of ip that resolves back to ip, or "". temp reports a DNS
// error, after which nothing is decided.
func confirmedPTR(ctx context.Context, ip netip.Addr) (name string, temp bool) {
	names, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
	if err != nil {
		return "", !isNotFound(err)
	}
	for i, n := range names {
		if i == 5 {
			break
		}
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", n)
		if err != nil && !isNotFound(err) {
			temp = true
			continue
		}
		for _, a := range addrs {
			if a.Unmap() == ip {
				return n, false
			}
		}
	}
	return "", temp
}

func authDomain(addr string) string {
	at := strings.LastIndex(addr, "@")
	if at < 0 {
		return ""
	}
	d := strings.ToLower(strings.TrimSuffix(addr[at+1:], "."))
	if !digNameRE.MatchString(d) {
		return ""
	}
	return d
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// orgAligned: both names have the same organisational domain (relaxed alignment).
func orgAligned(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	oa, err1 := publicsuffix.EffectiveTLDPlusOne(a)
	ob, err2 := publicsuffix.EffectiveTLDPlusOne(b)
	return err1 == nil && err2 == nil && oa == ob
}

// dmarcAligned: strict ("s") needs the same name, relaxed the same organisational domain.
func dmarcAligned(a, b, mode string) bool {
	if mode == "s" {
		return a != "" && a == b
	}
	return orgAligned(a, b)
}

// dmarcCheck returns pass, fail, none (no record) or temperror, the policy that applies
// (p=, or sp= for a subdomain covered by its organisational domain's record) and why.
func dmarcCheck(ctx context.Context, fromDomain, mailFrom, spf, message string) (result, policy, why string) {
	record, err := dmarcRecord(ctx, fromDomain)
	if err != nil {
		return "temperror", "", err.Error()
	}
	sub := false
	if record == "" {
		org, e := publicsuffix.EffectiveTLDPlusOne(fromDomain)
		if e != nil || org == fromDomain {
			return "none", "", ""
		}
		if record, err = dmarcRecord(ctx, org); err != nil {
			return "temperror", "", err.Error()
		}
		if record == "" {
			return "none", "", ""
		}
		sub = true
	}
	tags := map[string]string{}
	for _, part := range strings.Split(record, ";") {
		if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
			tags[strings.ToLower(strings.TrimSpace(k))] = strings.ToLower(strings.TrimSpace(v))
		}
	}
	policy = tags["p"]
	if sub && tags["sp"] != "" {
		policy = tags["sp"]
	}
	if policy != "none" && policy != "quarantine" && policy != "reject" {
		policy = "none"
	}
	if spf == "pass" && dmarcAligned(mailFrom, fromDomain, tags["aspf"]) {
		return "pass", policy, "SPF aligned"
	}
	results := dkimVerifyAll(ctx, message)
	for _, r := range results {
		if r.err == nil && dmarcAligned(r.domain, fromDomain, tags["adkim"]) {
			return "pass", policy, "DKIM aligned (" + r.domain + ")"
		}
	}
	for _, r := range results {
		if r.temp {
			return "temperror", policy, r.err.Error()
		}
	}
	if spf == "temperror" {
		return "temperror", policy, "SPF lookup failed"
	}
	why = "SPF " + spf
	if mailFrom != "" && spf == "pass" {
		why += " for " + mailFrom + " (not aligned)"
	}
	if len(results) == 0 {
		why += ", no DKIM signature"
	}
	for _, r := range results {
		if r.err != nil {
			why += ", DKIM " + r.domain + ": " + r.err.Error()
		} else {
			why += ", DKIM pass for " + r.domain + " (not aligned)"
		}
	}
	return "fail", policy, why
}

// ---- DKIM (RFC 6376, RFC 8463) ----

type dkimResult struct {
	domain string
	err    error
	temp   bool // a DNS error: neither pass nor fail
}

type dkimField struct{ name, raw string } // raw: "Name: value" with its folding, no final CRLF

// dkimSplit gives the header fields in order and the body, both with CRLF line ends.
func dkimSplit(message string) ([]dkimField, string) {
	msg := strings.ReplaceAll(strings.ReplaceAll(message, "\r\n", "\n"), "\n", "\r\n")
	end := strings.Index(msg, "\r\n\r\n")
	head, body := msg, ""
	if end >= 0 {
		head, body = msg[:end], msg[end+4:]
	}
	fields := []dkimField{}
	for _, line := range strings.Split(head, "\r\n") {
		if line == "" {
			continue
		}
		if (line[0] == ' ' || line[0] == '\t') && len(fields) > 0 {
			fields[len(fields)-1].raw += "\r\n" + line
			continue
		}
		if i := strings.Index(line, ":"); i > 0 {
			fields = append(fields, dkimField{strings.TrimSpace(line[:i]), line})
		}
	}
	return fields, body
}

var wspRunRE = regexp.MustCompile(`[ \t]+`)

func canonHeader(raw, mode string) string {
	if mode != "relaxed" {
		return raw + "\r\n"
	}
	name, value, _ := strings.Cut(raw, ":")
	value = strings.ReplaceAll(value, "\r\n", "")
	value = strings.TrimSpace(wspRunRE.ReplaceAllString(value, " "))
	return strings.ToLower(strings.TrimSpace(name)) + ":" + value + "\r\n"
}

func canonBody(body, mode string) string {
	if mode == "relaxed" {
		lines := strings.Split(body, "\r\n")
		for i, l := range lines {
			lines[i] = strings.TrimRight(wspRunRE.ReplaceAllString(l, " "), " ")
		}
		body = strings.Join(lines, "\r\n")
	}
	for strings.HasSuffix(body, "\r\n") {
		body = strings.TrimSuffix(body, "\r\n")
	}
	if body == "" {
		if mode == "relaxed" {
			return ""
		}
		return "\r\n"
	}
	return body + "\r\n"
}

// dkimTags parses tag=value pairs; whitespace inside values is dropped (b=, bh=, h= fold).
func dkimTags(value string) map[string]string {
	tags := map[string]string{}
	for _, part := range strings.Split(value, ";") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		tags[strings.TrimSpace(k)] = strings.Join(strings.Fields(v), "")
	}
	return tags
}

var dkimBTagRE = regexp.MustCompile(`((?:^|;)[ \t\r\n]*b[ \t\r\n]*=)[^;]*`)

// dkimVerifyAll checks up to five DKIM-Signature fields; each gives one result.
func dkimVerifyAll(ctx context.Context, message string) []dkimResult {
	fields, body := dkimSplit(message)
	out := []dkimResult{}
	for i, f := range fields {
		if !strings.EqualFold(f.name, "DKIM-Signature") {
			continue
		}
		if len(out) == 5 {
			break
		}
		out = append(out, dkimVerify(ctx, i, fields, body))
	}
	return out
}

func dkimVerify(ctx context.Context, at int, fields []dkimField, body string) dkimResult {
	sig := fields[at]
	_, value, _ := strings.Cut(sig.raw, ":")
	t := dkimTags(value)
	r := dkimResult{domain: strings.ToLower(t["d"])}
	fail := func(format string, a ...any) dkimResult { r.err = fmt.Errorf(format, a...); return r }
	if !digNameRE.MatchString(r.domain) {
		r.domain = "" // a sender's text: kept out of the log
		return fail("invalid d=")
	}
	if t["v"] != "1" {
		return fail("unsupported version")
	}
	algo := strings.ToLower(t["a"])
	if algo != "rsa-sha256" && algo != "ed25519-sha256" {
		return fail("unsupported algorithm %s", algo)
	}
	if !digNameRE.MatchString(r.domain) || !dkimSelectorRE.MatchString(t["s"]) {
		return fail("invalid d= or s=")
	}
	if x := t["x"]; x != "" {
		if exp, err := strconv.ParseInt(x, 10, 64); err == nil && time.Now().Unix() > exp {
			return fail("signature expired")
		}
	}
	signed := strings.Split(strings.ToLower(t["h"]), ":")
	hasFrom := false
	for _, h := range signed {
		hasFrom = hasFrom || strings.TrimSpace(h) == "from"
	}
	if !hasFrom {
		return fail("From is not signed")
	}
	hc, bc, _ := strings.Cut(strings.ToLower(firstNonEmpty(t["c"], "simple/simple")), "/")
	if bc == "" {
		bc = "simple"
	}
	cb := canonBody(body, bc)
	if l := t["l"]; l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 0 || n > len(cb) {
			return fail("invalid l=")
		}
		cb = cb[:n]
	}
	bh := sha256.Sum256([]byte(cb))
	if base64.StdEncoding.EncodeToString(bh[:]) != t["bh"] {
		return fail("body hash does not match (the message was changed)")
	}
	// Signed fields are taken from the bottom up, each instance once (RFC 6376 5.4.2).
	used := map[int]bool{at: true}
	var data strings.Builder
	for _, name := range signed {
		name = strings.TrimSpace(name)
		for i := len(fields) - 1; i >= 0; i-- {
			if !used[i] && strings.EqualFold(fields[i].name, name) {
				used[i] = true
				data.WriteString(canonHeader(fields[i].raw, hc))
				break
			}
		}
	}
	name, _, _ := strings.Cut(sig.raw, ":")
	data.WriteString(strings.TrimSuffix(canonHeader(name+":"+dkimBTagRE.ReplaceAllString(value, "$1"), hc), "\r\n"))
	digest := sha256.Sum256([]byte(data.String()))
	signature, err := base64.StdEncoding.DecodeString(t["b"])
	if err != nil {
		return fail("invalid b=")
	}
	txt, err := dkimLookupTXT(ctx, t["s"]+"._domainkey."+r.domain)
	if err != nil {
		if isNotFound(err) {
			return fail("no key published")
		}
		r.err, r.temp = err, true
		return r
	}
	key := dkimTags(strings.Join(txt, ""))
	if key["p"] == "" {
		return fail("key revoked or missing")
	}
	raw, err := base64.StdEncoding.DecodeString(key["p"])
	if err != nil {
		return fail("invalid key")
	}
	switch algo {
	case "ed25519-sha256":
		if k := strings.ToLower(key["k"]); k != "ed25519" || len(raw) != ed25519.PublicKeySize {
			return fail("key is not ed25519")
		}
		if !ed25519.Verify(ed25519.PublicKey(raw), digest[:], signature) {
			return fail("signature does not verify")
		}
	default:
		if k := strings.ToLower(key["k"]); k != "" && k != "rsa" {
			return fail("key is not rsa")
		}
		pub, err := parseRSAKey(raw)
		if err != nil {
			return fail("invalid key")
		}
		if pub.N.BitLen() < 1024 {
			return fail("key shorter than 1024 bits")
		}
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], signature) != nil {
			return fail("signature does not verify")
		}
	}
	return r
}

func parseRSAKey(raw []byte) (*rsa.PublicKey, error) {
	if k, err := x509.ParsePKIXPublicKey(raw); err == nil {
		if pub, ok := k.(*rsa.PublicKey); ok {
			return pub, nil
		}
		return nil, errors.New("not rsa")
	}
	return x509.ParsePKCS1PublicKey(raw)
}
