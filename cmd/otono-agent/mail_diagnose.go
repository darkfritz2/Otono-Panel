package main

// Message analysis (an uploaded .eml or bounce, and the diagnostic inbox), a real test send
// followed through the Postfix log, and the open-relay check of the Postfix configuration.
// Nothing in a message is fetched: links and names are only read, DNS names are validated
// (digNameRE) before any lookup.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/mail"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

var (
	bounceCodeRE = regexp.MustCompile(`\b([245][0-9][0-9])[ -]([245]\.[0-9]{1,3}\.[0-9]{1,3})\b`)
	linkRE       = regexp.MustCompile(`(?i)\bhttps?://([a-z0-9.\-]+|\[[0-9a-f:.]+\])(?::[0-9]+)?`)
	receivedFrom = regexp.MustCompile(`(?i)^from\s+(\S+)`)
	receivedBy   = regexp.MustCompile(`(?i)\bby\s+(\S+)`)
	shorteners   = map[string]bool{"bit.ly": true, "tinyurl.com": true, "t.co": true, "goo.gl": true, "ow.ly": true, "is.gd": true, "buff.ly": true, "rebrand.ly": true, "cutt.ly": true, "shorturl.at": true, "t.ly": true, "rb.gy": true}
	riskyExts    = map[string]bool{"exe": true, "scr": true, "com": true, "bat": true, "cmd": true, "pif": true, "js": true, "jse": true, "vbs": true, "vbe": true, "wsf": true, "hta": true, "msi": true, "jar": true, "ps1": true, "lnk": true, "iso": true, "img": true}
	macroExts    = map[string]bool{"docm": true, "xlsm": true, "pptm": true, "dotm": true, "xlam": true, "xltm": true}
)

// mailAnalyse {messageB64, sender?, ip?} (admin): an uploaded message or bounce.
func mailAnalyse(payload map[string]any) (map[string]any, error) {
	raw, err := base64.StdEncoding.DecodeString(str(payload, "messageB64"))
	if err != nil || len(raw) == 0 {
		return nil, errors.New("give a message file")
	}
	if len(raw) > 700<<10 {
		return nil, errors.New("message over 700 KB")
	} // the agent socket takes 1 MB lines
	var ip netip.Addr
	if s := strings.TrimSpace(str(payload, "ip")); s != "" {
		if ip, err = netip.ParseAddr(s); err != nil || ip.Zone() != "" {
			return nil, errors.New("invalid sending IP")
		}
		ip = ip.Unmap()
	}
	sender := strings.ToLower(strings.TrimSpace(str(payload, "sender")))
	if sender != "" && !validEnvelopeSender(sender) {
		return nil, errors.New("invalid sender")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return analyseMessage(ctx, strings.ReplaceAll(string(raw), "\r\n", "\n"), sender, ip, nil), nil
}

// arrival: what this server saw when the message came in (the diagnostic inbox).
type arrival struct {
	Sender   string `json:"sender"`
	ClientIP string `json:"clientIp"`
	TLS      bool   `json:"tls"`
	Auth     bool   `json:"auth"`
}

// analyseMessage builds the report for one message. here is set for the diagnostic inbox:
// what this server saw on arrival. It makes DNS lookups only; nothing in the message is fetched.
func analyseMessage(ctx context.Context, message, sender string, ip netip.Addr, here *arrival) map[string]any {
	r := &dreport{}
	h, received := scanHeaders(message)
	from := headerAddress(h["from"])
	fromDomain := addrDomain(from)
	if sender == "" && here != nil {
		sender = here.Sender
	}
	if sender == "" {
		sender = headerAddress(h["return-path"])
	}
	facts := map[string]any{"from": from, "sender": sender, "subject": decodeHeader(h["subject"]), "messageId": decodeHeader(h["message-id"]), "date": decodeHeader(h["date"])}
	if isBounce(h, message) {
		analyseBounce(r, message)
		return reportOut(r, "bounce", facts)
	}
	// The sending server: the client in the topmost Received line with a public address.
	if !ip.IsValid() {
		for _, line := range received {
			if m := mailScanIPRE.FindStringSubmatch(line); m != nil {
				if a, err := netip.ParseAddr(m[1]); err == nil && publicAddr(a.Unmap()) {
					ip = a.Unmap()
					break
				}
			}
		}
	}
	if ip.IsValid() {
		facts["ip"] = ip.String()
	}
	// Receiver's verdicts (the topmost Authentication-Results).
	if ar := h["authentication-results"]; ar != "" {
		server, _, _ := strings.Cut(ar, ";")
		for _, kind := range []string{"spf", "dkim", "dmarc", "arc"} {
			m := regexp.MustCompile(`(?i)\b` + kind + `=([a-z]+)`).FindStringSubmatch(ar)
			if m == nil {
				continue
			}
			res := strings.ToLower(m[1])
			st := map[string]string{"pass": "pass", "fail": "fail", "softfail": "fail", "permerror": "fail", "neutral": "warn", "none": "warn", "temperror": "unknown", "policy": "warn"}[res]
			if st == "" {
				st = "unknown"
			}
			r.add("auth", "Receiver: "+strings.ToUpper(kind), st, res+" (by "+strings.TrimSpace(server)+")", "")
		}
	} else if here == nil {
		r.add("auth", "Receiver's results", "na", "no Authentication-Results header (the receiving server adds it)", "")
	}
	// SPF for the sending IP.
	sd := addrDomain(sender)
	switch {
	case sd == "" || !digNameRE.MatchString(sd):
		r.add("auth", "SPF", "na", "no envelope sender (a bounce or the sender is unknown)", "")
	case !ip.IsValid():
		r.add("auth", "SPF", "unknown", "the sending IP is not known: give it", "")
	case here != nil && here.Auth:
		r.add("auth", "SPF", "na", "sent by a logged-in user of this server: SPF is checked by the next server", "")
	default:
		n := 0
		res, why := spfEval(ctx, ip, sd, 0, &n)
		st := map[string]string{"pass": "pass", "fail": "fail", "softfail": "fail", "neutral": "warn", "none": "fail", "permerror": "fail", "temperror": "unknown"}[res]
		r.add("auth", "SPF of "+sd+" for "+ip.String(), st, res+": "+why, "")
	}
	// DKIM signature: alignment and the published key (the signature itself is not verified).
	sig := h["dkim-signature"]
	if sig == "" {
		r.add("auth", "DKIM signature", "warn", "the message is not signed", "Sign outgoing mail with DKIM: DMARC needs it for forwarded mail.")
	} else {
		d, s, a := strings.ToLower(dkimTag(sig, "d")), strings.ToLower(dkimTag(sig, "s")), strings.ToLower(dkimTag(sig, "a"))
		if a == "rsa-sha1" {
			r.add("auth", "DKIM algorithm", "warn", a, "Sign with rsa-sha256 or ed25519-sha256.")
		}
		if orgOf(d) != "" && orgOf(d) == orgOf(fromDomain) {
			r.add("auth", "DKIM alignment", "pass", "signed by "+d+", From is "+fromDomain, "")
		} else {
			r.add("auth", "DKIM alignment", "warn", "signed by "+d+", From is "+fromDomain, "DMARC needs a signature by the From domain (or its organisational domain).")
		}
		if digNameRE.MatchString(d) && dkimSelectorRE.MatchString(s) {
			txt, err := net.DefaultResolver.LookupTXT(ctx, s+"._domainkey."+d)
			switch {
			case err != nil && !isNotFound(err):
				r.add("auth", "DKIM key "+s+"._domainkey."+d, "unknown", err.Error(), "")
			case len(txt) == 0:
				r.add("auth", "DKIM key "+s+"._domainkey."+d, "fail", "no key published: receivers cannot verify the signature", "Publish the key for selector "+s+".")
			default:
				st, ev, fix := dkimKey(strings.Join(txt, ""))
				r.add("auth", "DKIM key "+s+"._domainkey."+d, st, ev, fix)
			}
		}
	}
	// Envelope and header alignment, reply and display-name tricks.
	if sd != "" && fromDomain != "" && orgOf(sd) != orgOf(fromDomain) {
		r.add("align", "Return-Path and From", "warn", "envelope sender "+sd+", From "+fromDomain, "SPF does not count for DMARC unless the domains align.")
	} else if sd != "" {
		r.add("align", "Return-Path and From", "pass", sd, "")
	}
	if rt := headerAddress(h["reply-to"]); rt != "" && orgOf(addrDomain(rt)) != orgOf(fromDomain) {
		r.add("align", "Reply-To", "warn", "replies go to "+rt+", not to the From domain", "Normal for some services; in unexpected mail a sign of fraud.")
	}
	if a, err := mail.ParseAddress(decodeHeader(h["from"])); err == nil && strings.Contains(a.Name, "@") && !strings.Contains(strings.ToLower(a.Name), a.Address) {
		r.add("align", "From display name", "warn", "the name shows another address: "+a.Name, "A display name with an address is a common phishing trick.")
	}
	// Required headers, date, encoding.
	for _, name := range []string{"from", "date", "message-id"} {
		if h[name] == "" {
			st := "fail"
			if name == "message-id" {
				st = "warn"
			}
			r.add("headers", map[string]string{"from": "From", "date": "Date", "message-id": "Message-ID"}[name]+" header", st, "missing", "Every message needs a "+name+" header (RFC 5322).")
		}
	}
	if d, err := mail.ParseDate(h["date"]); err == nil && len(received) > 0 {
		if at, ok := receivedTime(received[0]); ok {
			if skew := at.Sub(d); skew > 15*time.Minute || skew < -15*time.Minute {
				r.add("headers", "Date", "warn", fmt.Sprintf("the Date header is %s off the arrival time", skew.Round(time.Minute)), "Check the sending computer's clock.")
			}
		}
	} else if h["date"] != "" && err != nil {
		r.add("headers", "Date", "warn", "the Date header does not parse", "")
	}
	head := message[:headerEnd(message)]
	if strings.IndexFunc(head, func(c rune) bool { return c > 127 }) >= 0 {
		r.add("headers", "8-bit headers", "warn", "headers carry unencoded 8-bit characters", "Encode them (RFC 2047); some servers refuse such mail.")
	}
	for _, line := range strings.Split(message, "\n") {
		if len(line) > 998 {
			r.add("headers", "Line length", "warn", "a line is longer than 998 characters", "Long lines are cut or refused by some servers.")
			break
		}
	}
	// The route: hops oldest first, with the delay between them.
	type hop struct {
		from, by string
		at       time.Time
		ok       bool
	}
	hops := []hop{}
	for i := len(received) - 1; i >= 0 && len(hops) < 30; i-- {
		hp := hop{}
		if m := receivedFrom.FindStringSubmatch(received[i]); m != nil {
			hp.from = m[1]
		}
		if m := receivedBy.FindStringSubmatch(received[i]); m != nil {
			hp.by = m[1]
		}
		hp.at, hp.ok = receivedTime(received[i])
		hops = append(hops, hp)
	}
	parts, worst := []string{}, time.Duration(0)
	for i, hp := range hops {
		step := clean(hp.by, 60)
		if i > 0 && hp.ok && hops[i-1].ok {
			dl := hp.at.Sub(hops[i-1].at)
			if dl > worst {
				worst = dl
			}
			step += " (+" + dl.Round(time.Second).String() + ")"
		}
		parts = append(parts, step)
	}
	if len(hops) > 0 {
		st, fix := "pass", ""
		if worst > 10*time.Minute {
			st, fix = "warn", "A hop held the message for long: a queue, greylisting or a slow filter."
		}
		r.add("route", fmt.Sprintf("%d hops", len(hops)), st, strings.Join(parts, " → "), fix)
	}
	if here != nil {
		if here.TLS {
			r.add("route", "TLS to this server", "pass", "the last hop used TLS", "")
		} else {
			r.add("route", "TLS to this server", "warn", "the last hop was not encrypted", "Enable TLS on the sending server.")
		}
		if here.Auth {
			r.add("route", "Submitted by a logged-in user", "pass", "SMTP AUTH on this server", "")
		}
		if here.ClientIP != "" {
			facts["clientIp"] = here.ClientIP
		}
	} else if len(received) > 0 {
		top := received[0]
		if strings.Contains(top, "ESMTPS") || strings.Contains(strings.ToLower(top), "using tls") {
			r.add("route", "TLS on the last hop", "pass", "", "")
		} else {
			r.add("route", "TLS on the last hop", "warn", "not shown in the topmost Received line", "")
		}
	}
	// Bulk mail: one-click unsubscribe (Gmail and Yahoo require it from bulk senders).
	if h["list-id"] != "" || strings.EqualFold(strings.TrimSpace(h["precedence"]), "bulk") || strings.EqualFold(strings.TrimSpace(h["precedence"]), "list") || h["list-unsubscribe"] != "" {
		lu, post := h["list-unsubscribe"], h["list-unsubscribe-post"]
		switch {
		case lu == "":
			r.add("content", "Unsubscribe", "fail", "bulk mail without List-Unsubscribe", "Add List-Unsubscribe and List-Unsubscribe-Post: List-Unsubscribe=One-Click.")
		case !strings.Contains(strings.ToLower(lu), "https:") || !strings.Contains(strings.ToLower(post), "one-click"):
			r.add("content", "Unsubscribe", "warn", "List-Unsubscribe without one-click (RFC 8058)", "Add an https link and List-Unsubscribe-Post: List-Unsubscribe=One-Click.")
		default:
			r.add("content", "Unsubscribe", "pass", "one-click unsubscribe", "")
		}
	}
	// Body, links, attachments.
	view := messageView(message)
	text, _ := view["text"].(string)
	htmlText, _ := view["html"].(string)
	if strings.TrimSpace(text) == "" && strings.TrimSpace(htmlText) == "" {
		r.add("content", "Text", "warn", "no readable text part", "Mail with only images or attachments scores as spam.")
	}
	if htmlText != "" && strings.TrimSpace(text) == "" {
		r.add("content", "Plain-text part", "warn", "HTML only", "Add a text/plain alternative.")
	}
	hosts := map[string]int{}
	for _, m := range linkRE.FindAllStringSubmatch(text+"\n"+htmlText, 500) {
		hosts[strings.ToLower(m[1])]++
	}
	for host := range hosts {
		bare := strings.Trim(host, "[]")
		switch {
		case net.ParseIP(bare) != nil:
			r.add("links", "Link to "+host, "warn", "a link to a bare IP address", "Spam filters score links to IP addresses.")
		case shorteners[host]:
			r.add("links", "Link to "+host, "warn", "a link shortener hides the target", "Link to your own domain.")
		}
	}
	if len(hosts) > 0 {
		r.add("links", "Links", "pass", fmt.Sprintf("%d hosts: %s", len(hosts), strings.Join(firstKeys(hosts, 8), ", ")), "")
	}
	checked := 0
	for _, host := range firstKeys(hosts, 20) {
		org := orgOf(host)
		if org == "" || checked >= 5 || !digNameRE.MatchString(org) {
			continue
		}
		checked++
		if listUsable(ctx, domainLists[0]) != nil {
			break
		}
		if addrs, err := listAnswer(ctx, domainLists[0].zone, org+"."+domainLists[0].zone); err == nil && len(addrs) > 0 {
			r.add("links", "Link domain "+org, "fail", "listed on Spamhaus DBL", "Remove links to listed domains.")
		}
	}
	atts, _ := view["attachments"].([]map[string]any)
	for _, a := range atts {
		name, _ := a["name"].(string)
		lower := strings.ToLower(name)
		parts := strings.Split(lower, ".")
		ext := parts[len(parts)-1]
		size := 0
		fmt.Sscan(fmt.Sprint(a["size"]), &size)
		switch {
		case riskyExts[ext]:
			r.add("attachments", name, "fail", "an executable or script attachment", "Most servers refuse these: share a link instead.")
		case macroExts[ext]:
			r.add("attachments", name, "warn", "an Office file with macros", "Send the macro-free format (.docx, .xlsx).")
		case len(parts) > 2 && len(parts[len(parts)-2]) <= 4 && parts[len(parts)-2] != "tar":
			r.add("attachments", name, "warn", "a double extension", "A second extension hides the real file type.")
		case size > 10<<20:
			r.add("attachments", name, "warn", fmt.Sprintf("%d MB", size>>20), "Large attachments are refused by some servers; share a link.")
		}
	}
	if s, ok := spamScore(message); ok {
		facts["spamScore"] = s
	}
	return reportOut(r, "message", facts)
}

// reportOut is the reply for a report: its checks and a count per status.
func reportOut(r *dreport, kind string, facts map[string]any) map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	summary := map[string]int{}
	for _, c := range r.Checks {
		summary[c.Status]++
	}
	return map[string]any{"kind": kind, "facts": facts, "checks": append([]dcheck{}, r.Checks...), "summary": summary}
}

// firstKeys: the first n keys in sorted order.
func firstKeys(m map[string]int, n int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if len(keys) > n {
		keys = keys[:n]
	}
	return keys
}

// orgOf is the organisational domain (public suffix plus one label), or the name itself
// when that cannot be told.
func orgOf(domain string) string {
	if domain == "" {
		return ""
	}
	org, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(domain))
	if err != nil {
		return strings.ToLower(domain)
	}
	return org
}

// receivedTime: the date after the last ";" of a Received line.
func receivedTime(line string) (time.Time, bool) {
	i := strings.LastIndex(line, ";")
	if i < 0 {
		return time.Time{}, false
	}
	t, err := mail.ParseDate(strings.TrimSpace(line[i+1:]))
	return t, err == nil
}

// spamScore: SpamAssassin's score through spamd, if the spam filter is on.
func spamScore(message string) (float64, bool) {
	score, _, ok := spamCheck(message)
	return score, ok
}

// spamCheck: SpamAssassin's score and its spam threshold through spamd, if the filter is on.
func spamCheck(message string) (score, threshold float64, ok bool) {
	if !spamFilterOn() {
		return 0, 0, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "spamc", "-c", "-s", "5242880")
	cmd.WaitDelay = 5 * time.Second
	cmd.Stdin = strings.NewReader(message)
	res, _ := cmd.Output()
	s, th, ok := strings.Cut(strings.TrimSpace(string(res)), "/")
	if !ok || th == "0" || th == "0.0" {
		return 0, 0, false
	} // 0/0: spamd not reached
	v, err := strconv.ParseFloat(s, 64)
	t, err2 := strconv.ParseFloat(th, 64)
	return v, t, err == nil && err2 == nil
}

// ---- bounces ----

// isBounce: a delivery status report, or a mailer-daemon message that reads like one.
func isBounce(h map[string]string, message string) bool {
	if strings.Contains(strings.ToLower(h["content-type"]), "report-type=delivery-status") {
		return true
	}
	from := strings.ToLower(h["from"])
	subj := strings.ToLower(decodeHeader(h["subject"]))
	return (strings.Contains(from, "mailer-daemon") || strings.Contains(from, "postmaster")) &&
		(strings.Contains(subj, "undeliver") || strings.Contains(subj, "delivery status") || strings.Contains(subj, "failure") || strings.Contains(subj, "returned") || strings.Contains(subj, "not delivered"))
}

type bounceInfo struct{ meaning, fix string }

var bounceMeanings = []struct {
	prefix string
	info   bounceInfo
}{
	{"5.1.1", bounceInfo{"the mailbox does not exist", "Check the address; remove it from lists."}},
	{"5.1.10", bounceInfo{"the recipient's domain has a null MX or the address does not exist", "Check the address."}},
	{"5.1.", bounceInfo{"bad address or domain", "Check the address."}},
	{"5.2.2", bounceInfo{"the mailbox is full", "The recipient must make room; try later."}},
	{"4.2.2", bounceInfo{"the mailbox is full (temporary)", "The server retries."}},
	{"5.2.", bounceInfo{"the mailbox is disabled or refuses mail", "Contact the recipient another way."}},
	{"5.3.4", bounceInfo{"the message is too big", "Send smaller attachments or a link."}},
	{"5.4.", bounceInfo{"routing or DNS problem at the recipient", "Check the recipient domain's MX."}},
	{"4.4.", bounceInfo{"no answer from the recipient's server (temporary)", "The server retries."}},
	{"5.7.26", bounceInfo{"refused: the message failed DMARC (SPF and DKIM do not align)", "Fix SPF and DKIM for the From domain (Delivery test)."}},
	{"5.7.27", bounceInfo{"refused: the sender domain has no SPF that allows this server", "Fix the SPF record."}},
	{"5.7.25", bounceInfo{"refused: this server's IP has no reverse DNS", "Ask the provider to set the PTR."}},
	{"5.7.1", bounceInfo{"refused by policy: spam, a blocklist or the sender is not allowed", "Read the remote text; check blocklists (Delivery test)."}},
	{"4.7.", bounceInfo{"deferred by policy: rate limit, greylisting or reputation (temporary)", "The server retries; if it repeats, lower the sending rate."}},
	{"5.7.", bounceInfo{"refused by security policy", "Read the remote text."}},
}

var bounceProviders = []struct{ match, name, page string }{
	{"google.com", "Gmail / Google", "https://postmaster.google.com/"},
	{"gsmtp", "Gmail / Google", "https://postmaster.google.com/"},
	{"outlook.com", "Microsoft", "https://sender.office.com/"},
	{"protection.outlook", "Microsoft", "https://sender.office.com/"},
	{"hotmail", "Microsoft", "https://sender.office.com/"},
	{"yahoo", "Yahoo", "https://senders.yahooinc.com/"},
	{"icloud", "Apple iCloud", ""},
	{"spamhaus", "Spamhaus listing", "https://check.spamhaus.org/"},
}

// analyseBounce reads the per-recipient status blocks, or failing that any SMTP reply codes.
func analyseBounce(r *dreport, message string) {
	found := 0
	for _, block := range strings.Split(message, "\n\n") {
		if !strings.Contains(strings.ToLower(block), "final-recipient:") {
			continue
		}
		fields := map[string]string{}
		key := ""
		for _, line := range strings.Split(block, "\n") {
			if line != "" && (line[0] == ' ' || line[0] == '\t') && key != "" {
				fields[key] += " " + strings.TrimSpace(line)
				continue
			}
			if k, v, ok := strings.Cut(line, ":"); ok {
				key = strings.ToLower(strings.TrimSpace(k))
				fields[key] = strings.TrimSpace(v)
			}
		}
		rcpt := fields["final-recipient"]
		if _, v, ok := strings.Cut(rcpt, ";"); ok {
			rcpt = strings.TrimSpace(v)
		}
		bounceLine(r, rcpt, fields["status"], fields["remote-mta"]+" "+fields["diagnostic-code"], fields["diagnostic-code"])
		if found++; found >= 20 {
			break
		}
	}
	if found == 0 {
		for _, line := range strings.Split(message, "\n") {
			m := bounceCodeRE.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			bounceLine(r, "", m[2], line, strings.TrimSpace(line))
			if found++; found >= 10 {
				break
			}
		}
	}
	if found == 0 {
		r.add("bounce", "Bounce", "unknown", "no delivery status or SMTP reply found in the message", "")
	}
}

// bounceLine adds one recipient's result, with what the status code means.
func bounceLine(r *dreport, rcpt, status, context_, remote string) {
	status = strings.TrimSpace(status)
	info := bounceInfo{"see the remote server's text", ""}
	for _, b := range bounceMeanings {
		if strings.HasPrefix(status, b.prefix) {
			info = b.info
			break
		}
	}
	provider := ""
	lc := strings.ToLower(context_)
	for _, p := range bounceProviders {
		if strings.Contains(lc, p.match) {
			provider = p.name
			if p.page != "" {
				info.fix += " " + p.name + ": " + p.page
			}
			break
		}
	}
	st := "fail"
	if strings.HasPrefix(status, "4") {
		st = "warn"
	}
	if strings.HasPrefix(status, "2") {
		st = "pass"
	}
	name := "Recipient"
	if rcpt != "" {
		name = rcpt
	}
	ev := status + ": " + info.meaning
	if provider != "" {
		ev += " (" + provider + ")"
	}
	if remote != "" {
		ev += ". Remote: " + remote
	}
	r.add("bounce", name, st, ev, strings.TrimSpace(info.fix))
}

// ---- diagnostic inbox ----

const (
	diagMapPath = "/etc/postfix/otono-diag"
	diagWait    = 30 * time.Minute
	diagMax     = 5
	diagMsgMax  = 2 << 20
)

var (
	mailScanDiagDir = mailScanDir + "/diag"
	diagTokenRE     = regexp.MustCompile(`^[0-9a-f]{16}$`)
	diagMu          sync.Mutex
)

// diagState is one diagnostic address: waiting, used or expired.
type diagState struct {
	Token    string    `json:"token"`
	Address  string    `json:"address"`
	Domain   string    `json:"domain"`
	Created  time.Time `json:"created"`
	Expires  time.Time `json:"expires"`
	Received *arrival  `json:"received,omitempty"`
	At       time.Time `json:"at,omitempty"`
}

// diagLoad reads an address's state. The token is checked first: it is a file name.
func diagLoad(token string) (*diagState, error) {
	if !diagTokenRE.MatchString(token) {
		return nil, errors.New("not found")
	}
	raw, err := readNoFollow(filepath.Join(mailScanDiagDir, token+".json"))
	if err != nil || raw == nil {
		return nil, errors.New("not found")
	}
	var s diagState
	if json.Unmarshal(raw, &s) != nil {
		return nil, errors.New("not found")
	}
	return &s, nil
}

// diagSave writes an address's state.
func diagSave(s *diagState) error {
	if err := os.MkdirAll(mailScanDiagDir, 0700); err != nil {
		return err
	}
	raw, _ := json.Marshal(s)
	return writeFileAtomic(filepath.Join(mailScanDiagDir, s.Token+".json"), raw, 0600)
}

// diagAll: every address on disk.
func diagAll() []*diagState {
	out := []*diagState{}
	files, _ := os.ReadDir(mailScanDiagDir)
	for _, f := range files {
		if t, ok := strings.CutSuffix(f.Name(), ".json"); ok {
			if s, err := diagLoad(t); err == nil {
				out = append(out, s)
			}
		}
	}
	return out
}

// diagSyncMap writes the addresses still waiting into Postfix's map (so Postfix accepts them;
// the content filter takes the mail before any delivery) and reloads Postfix if it changed.
// The caller holds diagMu.
func diagSyncMap() error {
	lines := []string{}
	for _, s := range diagAll() {
		if s.Received == nil && time.Now().Before(s.Expires) {
			lines = append(lines, s.Address+" "+s.Domain+"/.otono-diag/")
		}
	}
	return acceptMailAddresses(diagMapPath, lines)
}

// acceptMailAddresses makes lines ("address folder/") the content of one of Postfix's mailbox
// maps, adds the map when it is new, and reloads Postfix if anything changed. Only the mail
// filter takes this mail: the folders do not exist.
func acceptMailAddresses(path string, lines []string) error {
	slices.Sort(lines)
	text := strings.Join(lines, "\n")
	if text != "" {
		text += "\n"
	}
	old, err := os.ReadFile(path)
	if os.IsNotExist(err) && text == "" {
		return nil // never used: nothing to accept, and Postfix must not be told of a missing map
	}
	changed := err != nil || string(old) != text
	if changed {
		if err := writeMailFile(path, text); err != nil {
			return err
		}
	}
	maps, err := postconfValue("virtual_mailbox_maps")
	if err != nil {
		return err
	}
	if !strings.Contains(maps, path) {
		value := strings.TrimSpace(maps)
		if value != "" {
			value += ", "
		}
		if out, err := runFor(30*time.Second, "postconf", "-e", "virtual_mailbox_maps="+value+"texthash:"+path); err != nil {
			return fmt.Errorf("postconf: %s", lastLines(out, 2))
		}
		changed = true
	}
	if changed {
		return reloadPostfix()
	}
	return nil
}

// diagCreate {domain} (admin): a one-time address on a domain of this server.
func diagCreate(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(strings.TrimSpace(str(payload, "domain")))
	if !domainRE.MatchString(domain) || !hostedLocally(domain) || mailRoutingMode(domain) != "local" {
		return nil, errors.New("choose a mail domain that this server receives")
	}
	if text, _ := readMailMap(catchallPath); strings.Contains("\n"+text, "\n@"+domain+" ") {
		return nil, errors.New("this domain has a catch-all address, which would take the test message: choose another domain")
	}
	diagMu.Lock()
	defer diagMu.Unlock()
	open := 0
	for _, s := range diagAll() {
		if s.Received == nil && time.Now().Before(s.Expires) {
			open++
		}
	}
	if open >= diagMax {
		return nil, fmt.Errorf("%d addresses are waiting already: use one of them", diagMax)
	}
	secret, err := randomSecret()
	if err != nil {
		return nil, err
	}
	s := &diagState{Token: secret[:16], Domain: domain, Created: time.Now().UTC(), Expires: time.Now().UTC().Add(diagWait)}
	s.Address = "dt-" + s.Token + "@" + domain
	if err := diagSave(s); err != nil {
		return nil, err
	}
	if err := diagSyncMap(); err != nil {
		_ = os.Remove(filepath.Join(mailScanDiagDir, s.Token+".json"))
		return nil, err
	}
	return map[string]any{"token": s.Token, "address": s.Address, "expires": s.Expires.Format(time.RFC3339)}, nil
}

// diagCapture: called by the mail filter for dt-<token>@domain. The first message is kept for
// analysis; later ones, and mail to a used or expired address, are dropped.
func diagCapture(token, recipient, sender, message string) (map[string]any, bool) {
	if !diagTokenRE.MatchString(token) {
		return nil, false
	} // a real dt-... mailbox never waits on the lock
	diagMu.Lock()
	defer diagMu.Unlock()
	s, err := diagLoad(token)
	if err != nil || s.Address != recipient {
		return nil, false
	} // not a diagnostic address: normal delivery
	if s.Received != nil || time.Now().After(s.Expires) {
		return map[string]any{"action": "dropped"}, true
	}
	if len(message) > diagMsgMax {
		message = message[:diagMsgMax]
	}
	meta := scanFacts(sender, recipient, s.Domain, message, "", false)
	_, received := scanHeaders(message)
	tls := false
	if len(received) > 0 {
		head, _, _ := strings.Cut(received[0], " id ")
		tls = strings.Contains(head, "ESMTPS") || strings.Contains(head, "LMTPS") || strings.Contains(head, "ESMTPSA")
	}
	if err := os.WriteFile(filepath.Join(mailScanDiagDir, token+".eml"), []byte(message), 0600); err != nil {
		return nil, false
	}
	s.Received, s.At = &arrival{Sender: sender, ClientIP: meta.ClientIP, TLS: tls, Auth: meta.Auth}, time.Now().UTC()
	if err := diagSave(s); err != nil {
		return nil, false
	}
	go func() { // the address is used: Postfix stops accepting it (not under this delivery)
		diagMu.Lock()
		defer diagMu.Unlock()
		if err := diagSyncMap(); err != nil {
			log.Printf("mail diagnostic inbox: %v", err)
		}
	}()
	return map[string]any{"action": "diagnosed"}, true
}

// diagGet {token}: waiting, or the analysis of the message that arrived.
func diagGet(payload map[string]any) (map[string]any, error) {
	diagMu.Lock()
	s, err := diagLoad(str(payload, "token"))
	diagMu.Unlock()
	if err != nil {
		return nil, errors.New("address not found (it expires 30 minutes after it was made)")
	}
	out := map[string]any{"token": s.Token, "address": s.Address, "expires": s.Expires.Format(time.RFC3339)}
	if s.Received == nil {
		out["state"] = "waiting"
		if time.Now().After(s.Expires) {
			out["state"] = "expired"
		}
		return out, nil
	}
	out["state"], out["at"] = "received", s.At.Format(time.RFC3339)
	cachePath := filepath.Join(mailScanDiagDir, s.Token+".report.json")
	if cached, _ := readNoFollow(cachePath); cached != nil {
		var rep map[string]any
		if json.Unmarshal(cached, &rep) == nil {
			out["report"] = rep
			return out, nil
		}
	}
	raw, err := readNoFollow(filepath.Join(mailScanDiagDir, s.Token+".eml"))
	if err != nil || raw == nil {
		return nil, errors.New("the message is gone")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rep := analyseMessage(ctx, string(raw), "", netip.Addr{}, s.Received)
	if b, err := json.Marshal(rep); err == nil {
		_ = writeFileAtomic(cachePath, b, 0600)
	}
	out["report"] = rep
	return out, nil
}

// diagList: the addresses and their states, for the panel.
func diagList() map[string]any {
	diagMu.Lock()
	defer diagMu.Unlock()
	items := []map[string]any{}
	for _, s := range diagAll() {
		st := "waiting"
		if s.Received != nil {
			st = "received"
		} else if time.Now().After(s.Expires) {
			st = "expired"
		}
		items = append(items, map[string]any{"token": s.Token, "address": s.Address, "state": st, "created": s.Created.Format(time.RFC3339)})
	}
	return map[string]any{"items": items}
}

// diagClean drops expired addresses and messages kept over an hour (all of a domain being
// forgotten, if given), and syncs Postfix's map.
func diagClean(forget string) {
	diagMu.Lock()
	defer diagMu.Unlock()
	changed := false
	for _, s := range diagAll() {
		old := (s.Received == nil && time.Since(s.Expires) > 0) || (s.Received != nil && time.Since(s.At) > time.Hour)
		if old || s.Domain == forget {
			_ = os.Remove(filepath.Join(mailScanDiagDir, s.Token+".eml"))
			_ = os.Remove(filepath.Join(mailScanDiagDir, s.Token+".report.json"))
			_ = os.Remove(filepath.Join(mailScanDiagDir, s.Token+".json"))
			changed = true
		}
	}
	if _, err := os.Stat(diagMapPath); err == nil || changed {
		if err := diagSyncMap(); err != nil {
			log.Printf("mail diagnostic inbox: %v", err)
		}
	}
}

// ---- real test send ----

// sendTest is a test message that was sent, kept in memory to follow it in the log.
type sendTest struct {
	Tag, From, To, MessageID string
	Start                    time.Time
}

var testSends = struct {
	sync.Mutex
	m      map[string]*sendTest
	recent []time.Time
}{m: map[string]*sendTest{}}

// mailTestSend {from, to} (admin): one fixed message from an address of this server, through
// Postfix like any other mail. At most 10 an hour.
func mailTestSend(payload map[string]any) (map[string]any, error) {
	from := strings.ToLower(strings.TrimSpace(str(payload, "from")))
	to := strings.ToLower(strings.TrimSpace(str(payload, "to")))
	if !validEnvelopeSender(from) || !hostedLocally(addrDomain(from)) {
		return nil, errors.New("send from an address of a domain on this server")
	}
	if !validEnvelopeSender(to) {
		return nil, errors.New("invalid recipient")
	}
	testSends.Lock()
	recent := []time.Time{}
	for _, t := range testSends.recent {
		if time.Since(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	if len(recent) >= 10 {
		testSends.Unlock()
		return nil, errors.New("10 test messages an hour: try again later")
	}
	testSends.recent = append(recent, time.Now())
	for k, t := range testSends.m {
		if time.Since(t.Start) > 24*time.Hour {
			delete(testSends.m, k)
		}
	}
	testSends.Unlock()
	secret, err := randomSecret()
	if err != nil {
		return nil, err
	}
	t := &sendTest{Tag: secret[:12], From: from, To: to, Start: time.Now()}
	t.MessageID = "<deliverytest." + t.Tag + "@" + addrDomain(from) + ">"
	msg := "From: <" + from + ">\nTo: <" + to + ">\nSubject: Mail delivery test " + t.Tag + "\nDate: " + time.Now().UTC().Format(time.RFC1123Z) +
		"\nMessage-ID: " + t.MessageID + "\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n\n" +
		"This is a delivery test sent by the administrator of " + addrDomain(from) + ".\nIt checks that mail from this server arrives. No reply is needed.\n"
	if out, err := runStdin(30*time.Second, msg, "/usr/sbin/sendmail", "-f", from, "-i", "--", to); err != nil {
		return nil, fmt.Errorf("sendmail: %s", lastLines(out, 2))
	}
	testSends.Lock()
	testSends.m[t.Tag] = t
	testSends.Unlock()
	return map[string]any{"tag": t.Tag, "messageId": t.MessageID}, nil
}

// runStdin runs a command with stdin, and returns up to 4 KB of its output.
func runStdin(timeout time.Duration, stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return truncate(string(out), 4096), err
}

var (
	pfQueueLineRE = regexp.MustCompile(`postfix/([a-z]+)\[[0-9]+\]: ([0-9A-Za-z]+): (.*)$`)
	pfFieldRE     = regexp.MustCompile(`\b(relay|delay|dsn|status)=([^, ]+)`)
)

// mailTestSendStatus {tag}: the message followed in the journal (queue ids that carry its
// Message-ID; the content filter reinjects it under a second id).
func mailTestSendStatus(payload map[string]any) (map[string]any, error) {
	testSends.Lock()
	t := testSends.m[str(payload, "tag")]
	testSends.Unlock()
	if t == nil {
		return nil, errors.New("test not found")
	}
	// Filtered reads, so a busy log never pushes the message's lines past the output cap: the
	// queue ids that carry its Message-ID, then those ids' lines.
	journal := func(grep string) []string {
		out, _ := outFor(15*time.Second, "journalctl", "--since", "@"+strconv.FormatInt(t.Start.Unix()-5, 10), "-o", "short", "--no-pager", "-q", "--grep", grep, // short keeps the "postfix/qmgr[pid]:" prefix
			"-t", "postfix/cleanup", "-t", "postfix/qmgr", "-t", "postfix/smtp", "-t", "postfix/lmtp", "-t", "postfix/pipe", "-t", "postfix/bounce", "-t", "postfix/error", "-t", "postfix/local", "-t", "postfix/virtual")
		return strings.Split(string(out), "\n")
	}
	ids := map[string]bool{}
	for _, l := range journal("message-id=" + regexp.QuoteMeta(t.MessageID)) {
		if m := pfQueueLineRE.FindStringSubmatch(l); m != nil && m[1] == "cleanup" && strings.Contains(m[3], "message-id="+t.MessageID) {
			ids[m[2]] = true
		}
	}
	// MailScanner (mailscanner.go) puts the message back under a new queue id.
	if len(ids) > 0 && mailScannerEngine() {
		out, _ := outFor(15*time.Second, "journalctl", "--since", "@"+strconv.FormatInt(t.Start.Unix()-5, 10), "-o", "cat", "--no-pager", "-q", "-t", "MailScanner", "--grep", "^Requeue: ")
		for _, l := range strings.Split(string(out), "\n") {
			if m := msRequeueRE.FindStringSubmatch(l); m != nil && ids[m[1]] {
				ids[m[2]] = true
			}
		}
	}
	lines := []string{}
	if len(ids) > 0 {
		alt := []string{}
		for id := range ids {
			alt = append(alt, regexp.QuoteMeta(id))
		}
		lines = journal("^(" + strings.Join(alt, "|") + "): ") // --grep sees the MESSAGE field only
	}
	filtered := false
	res := map[string]any{"tag": t.Tag, "from": t.From, "to": t.To, "elapsed": int(time.Since(t.Start).Seconds()), "state": "queued", "steps": []string{}}
	steps := []string{}
	final := ""
	for _, l := range lines {
		m := pfQueueLineRE.FindStringSubmatch(l)
		if m == nil || !ids[m[2]] {
			continue
		}
		f := map[string]string{}
		for _, x := range pfFieldRE.FindAllStringSubmatch(m[3], -1) {
			f[x[1]] = x[2]
		}
		if f["status"] == "" {
			continue
		}
		step := clean(m[1]+": "+m[3], 400)
		steps = append(steps, step)
		if f["relay"] == "otono-boxtrapper" {
			filtered = filtered || f["status"] == "sent"
			continue
		} // the content filter, not the delivery
		final = f["status"]
		res["relay"], res["dsn"], res["delay"], res["response"] = f["relay"], f["dsn"], f["delay"], step
	}
	res["steps"] = steps
	switch {
	case final == "sent":
		res["state"] = "delivered"
	case final == "bounced" || final == "expired":
		res["state"] = "refused"
	case final == "deferred":
		res["state"] = "deferred"
	case final == "" && filtered && hostedLocally(addrDomain(t.To)):
		res["state"], res["relay"] = "delivered", "a mailbox of this server (through the mail filter)"
	case len(ids) == 0 && time.Since(t.Start) > 30*time.Second:
		res["state"] = "not found in the log"
	}
	// TLS: the smtp client logs the connection to the relay host.
	if relay, _ := res["relay"].(string); relay != "" && strings.Contains(relay, "[") {
		host, _, _ := strings.Cut(relay, "[")
		for _, l := range journal("TLS connection established to " + regexp.QuoteMeta(host)) {
			if strings.Contains(l, "TLS connection established to "+host) {
				res["tls"] = clean(l[strings.Index(l, "TLS connection"):], 200)
			}
		}
	}
	if res["state"] == "refused" || res["state"] == "deferred" {
		r := &dreport{}
		dsn, _ := res["dsn"].(string)
		resp, _ := res["response"].(string)
		bounceLine(r, t.To, dsn, resp, "")
		if len(r.Checks) > 0 {
			res["meaning"], res["fix"] = r.Checks[0].Evidence, r.Checks[0].Fix
		}
	}
	return res, nil
}

// ---- open relay (configuration) ----

// relayCheck reads Postfix's relay rules: a probe from this server would pass as mynetworks.
func relayCheck() doctorCheck {
	expand := func(name string) []string {
		out, _ := outFor(10*time.Second, "postconf", "-xh", name)
		return strings.FieldsFunc(string(out), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
	}
	protects := func(list []string) bool {
		for _, t := range list {
			switch t {
			case "reject_unauth_destination", "defer_unauth_destination":
				return true
			case "permit":
				return false
			}
		}
		return false
	}
	if !protects(expand("smtpd_relay_restrictions")) && !protects(expand("smtpd_recipient_restrictions")) {
		return doctorCheck{ID: "relay", Status: "fail", Title: "Postfix may relay for anyone (open relay)", Detail: "Neither smtpd_relay_restrictions nor smtpd_recipient_restrictions ends unknown destinations with reject_unauth_destination.", Fix: "postconf -e 'smtpd_relay_restrictions=permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination'; postfix reload"}
	}
	wide := []string{}
	for _, n := range expand("mynetworks") {
		p, err := netip.ParsePrefix(strings.NewReplacer("[", "", "]", "").Replace(n)) // [::1]/128
		if err != nil {
			continue
		}
		if (p.Addr().Is4() && p.Bits() < 24 && !p.Addr().IsPrivate() && !p.Addr().IsLoopback()) || (p.Addr().Is6() && p.Bits() < 48 && !p.Addr().IsPrivate() && !p.Addr().IsLoopback()) || p.Bits() == 0 {
			wide = append(wide, p.String())
		}
	}
	if len(wide) > 0 {
		return doctorCheck{ID: "relay", Status: "warn", Title: "mynetworks trusts wide public ranges", Detail: strings.Join(wide, ", ") + " may relay without logging in.", Fix: "Limit mynetworks to this server's own addresses."}
	}
	return doctorCheck{ID: "relay", Status: "ok", Title: "Not an open relay (Postfix relay rules)"}
}
