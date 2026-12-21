package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestScanContent(t *testing.T) {
	msg := "From: Bob <bob@x.test>\nSubject: =?UTF-8?Q?Invoice_overdue?=\nX-Mailer: BulkBlaster 9\nContent-Type: multipart/mixed; boundary=B\n\n--B\nContent-Type: text/plain\n\nPlease pay now\n--B\nContent-Type: application/octet-stream; name=\"scan.PDF.exe\"\n\nMZ\n--B--\n"
	cfg := scanConfig{Default: scanPolicy{Rules: []scanRule{{Field: "header:X-Mailer", Match: "regex", Pattern: `^bulkblaster\b`, Action: "delete"}}, BlockExt: []string{"exe"}, AttachAction: "quarantine"},
		Domains: map[string]scanPolicy{"a.test": {Rules: []scanRule{{Name: "pay", Field: "body", Match: "contains", Pattern: "PAY NOW", Action: "junk"}}}}}
	p := effectivePolicy(cfg, "a.test")
	if v, a, r := scanContent(p, "bob@x.test", msg); v != "rule" || a != "delete" || !strings.HasPrefix(r, "server rule: ") {
		t.Errorf("server rule first: %s %s %s", v, a, r)
	}
	p.Rules = p.Rules[1:]
	if v, a, r := scanContent(p, "bob@x.test", msg); v != "rule" || a != "junk" || r != "rule: pay" {
		t.Errorf("body rule: %s %s %s", v, a, r)
	}
	p.Rules = nil
	if v, a, r := scanContent(p, "bob@x.test", msg); v != "attachment" || a != "quarantine" || !strings.Contains(r, "scan.pdf.exe") {
		t.Errorf("attachment: %s %s %s", v, a, r)
	}
	p.AttachAction = "off"
	if v, _, _ := scanContent(p, "bob@x.test", msg); v != "" {
		t.Errorf("attachments off: %s", v)
	}
	p.AttachAction = "quarantine"
	fwd := "Subject: fw\nContent-Type: multipart/mixed; boundary=O\n\n--O\nContent-Type: message/rfc822\n\nSubject: inner\nContent-Type: multipart/mixed; boundary=I\n\n--I\nContent-Type: application/x-thing; name=run.EXE\n\nMZ\n--I--\n--O--\n"
	if v, _, _ := scanContent(p, "", fwd); v != "attachment" {
		t.Error("attachment inside a forwarded message missed")
	}
	broken := "Subject: b\nContent-Type: multipart/mixed; boundary=O\n\n--O\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename=a.txt; filename=\"x.exe\"\n\nMZ\n--O--\n"
	if v, _, _ := scanContent(p, "", broken); v != "attachment" {
		t.Error("broken Content-Disposition not checked")
	}
	many := "Subject: m\nContent-Type: multipart/mixed; boundary=O\n\n" + strings.Repeat("--O\nContent-Type: text/plain\n\nx\n", 60) + "--O--\n"
	if v, _, r := scanContent(p, "", many); v != "attachment" || !strings.Contains(r, "too many") {
		t.Errorf("60 parts: %s %s", v, r)
	}
	if other := effectivePolicy(cfg, "b.test"); len(other.Rules) != 1 {
		t.Errorf("b.test got a.test's rules: %+v", other.Rules)
	}
	// subject and sender fields
	p = scanEffective{AttachAction: "off", Rules: []scanRule{{Field: "subject", Match: "contains", Pattern: "invoice overdue", Action: "quarantine"}}}
	if v, _, _ := scanContent(p, "", msg); v != "rule" {
		t.Error("decoded subject not matched")
	}
	p.Rules[0] = scanRule{Field: "sender", Match: "regex", Pattern: `@x\.test$`, Action: "deliver"}
	if _, a, _ := scanContent(p, "bob@x.test", msg); a != "deliver" {
		t.Error("sender rule")
	}
}

func TestValidRules(t *testing.T) {
	bad := [][]scanRule{
		{{Field: "body", Match: "regex", Pattern: "(", Action: "junk"}},
		{{Field: "header:X Y", Match: "contains", Pattern: "a", Action: "junk"}},
		{{Field: "body", Match: "glob", Pattern: "a", Action: "junk"}},
		{{Field: "body", Match: "contains", Pattern: "", Action: "junk"}},
		{{Field: "body", Match: "contains", Pattern: "a", Action: "bounce"}},
		{{Name: "a\nb", Field: "body", Match: "contains", Pattern: "a", Action: "junk"}},
		{{Field: "header:Received", Match: "contains", Pattern: "a", Action: "junk"}},
		{{Field: "body", Match: "regex", Pattern: strings.Repeat(".{0,200}", 20), Action: "junk"}},
		{{Field: "body", Match: "contains", Pattern: "a\nb", Action: "junk"}},
	}
	for _, r := range bad {
		if validRules(r) == nil {
			t.Errorf("accepted %+v", r)
		}
	}
	if err := validRules([]scanRule{{Field: "header:List-Id", Match: "regex", Pattern: `news\.example`, Action: "deliver"}}); err != nil {
		t.Error(err)
	}
	if validExtensions([]string{".exe"}) == nil || validExtensions([]string{"exe", "js"}) != nil {
		t.Error("extensions")
	}
	if validScanPolicy(scanPolicy{AttachAction: "bounce"}) == nil {
		t.Error("attach action")
	}
	if validBanExempt([]string{"203.0.113.0/24", "2001:db8::1"}) != nil || validBanExempt([]string{"host.example"}) == nil {
		t.Error("exempt")
	}
}

func TestBanHit(t *testing.T) {
	banned := []string{}
	mailBanFirewall = func(a netip.Addr, hours, hits int) (string, error) {
		banned = append(banned, a.String())
		return "test", nil
	}
	logPath := mailScanBanLog
	mailScanBanLog = t.TempDir() + "/bans.jsonl"
	defer func() { mailScanBanLog = logPath }()
	defer func() { mailBanFirewall = banFirewall }()
	cfg := scanConfig{BanHits: 3, BanHours: 1, BanExempt: []string{"198.51.100.0/24"}}
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "192.168.1.1", "198.51.100.7", "::1", "not-an-ip", ""} {
		for i := 0; i < 5; i++ {
			if banHit(cfg, ip, false, "") {
				t.Errorf("%q banned", ip)
			}
		}
	}
	for i := 0; i < 5; i++ {
		if banHit(cfg, "203.0.113.9", true, "") {
			t.Error("authenticated client banned")
		}
	}
	got := []bool{}
	for i := 0; i < 4; i++ {
		got = append(got, banHit(cfg, "203.0.113.9", false, ""))
	}
	if got[0] || got[1] || !got[2] || got[3] {
		t.Errorf("third message bans, once: %v", got)
	}
	if banHit(scanConfig{}, "203.0.113.10", false, "") {
		t.Error("banned with auto-ban off")
	}
	// one message to many recipients counts once
	for i := 0; i < 5; i++ {
		if banHit(cfg, "203.0.113.20", false, "<same@x>") {
			t.Error("one message banned its sender")
		}
	}
	time.Sleep(50 * time.Millisecond) // the firewall call runs in a goroutine
	if len(banned) != 1 || banned[0] != "203.0.113.9" {
		t.Errorf("firewall calls %v", banned)
	}
}

func TestValidEnvelopeRecipient(t *testing.T) {
	for addr, want := range map[string]bool{"a@b.test": true, "a@[192.0.2.1]": true, "a@[ipv6:2001:db8::1]": true,
		"a@[2001:db8::1]": false, "a@[ipv6:192.0.2.1]": false, "a@[ipv6:::ffff:192.0.2.1]": false, "a@[192.0.2.1>": false,
		"a@[ipv6:fe80::1%eth0]": false, "a b@[192.0.2.1]": false, "@[192.0.2.1]": false, "a@[192.0.2.1]>x": false} {
		if validEnvelopeRecipient(addr) != want {
			t.Errorf("%q: want %v", addr, want)
		}
	}
}

func TestOutboundOver(t *testing.T) {
	outbound.Lock()
	outbound.hour, outbound.cur, outbound.prev = 0, nil, nil
	outbound.Unlock()
	for i := 0; i < 5; i++ {
		outboundCount("a@x.test")
	}
	outboundCount("b@x.test")
	if got := outboundOver(5); len(got) != 1 || got[0] != "a@x.test (5)" {
		t.Errorf("%v", got)
	}
	if got := outboundOver(1); len(got) != 2 {
		t.Errorf("%v", got)
	}
}

func TestQueueFilter(t *testing.T) {
	m := queueMessage{Queue: "deferred", ID: "ABC123", Arrival: time.Now().Add(-3 * time.Hour).Unix(), Sender: ""}
	m.Recipients = append(m.Recipients, struct {
		Address string `json:"address"`
		Reason  string `json:"delay_reason"`
	}{Address: "User@Dest.test"})
	for f, want := range map[queueFilter]bool{
		{}: true, {Queue: "deferred"}: true, {Queue: "hold"}: false, {BouncesOnly: true}: true, {Sender: "x"}: false,
		{Recipient: "dest.test"}: true, {Recipient: "other"}: false, {OlderHours: 2}: true, {OlderHours: 4}: false,
		{OlderHours: 2, OlderMins: 59}: true, {OlderMins: 181}: false, {Direction: "outgoing"}: true, {Direction: "incoming"}: false,
		{Field: "to", Op: "begin", Text: "user@"}: true, {Field: "to", Op: "begin", Text: "user@", Not: true}: false, {Field: "to", Op: "end", Text: "user"}: false,
		{Field: "id", Op: "equal", Text: "abc123"}: true, {Field: "from", Op: "contain", Text: "x"}: false, {Field: "from", Op: "contain", Text: "x", Not: true}: true,
	} {
		if f.match(m) != want {
			t.Errorf("%+v: want %v", f, want)
		}
	}
	// A misspelt filter must be refused: it would select every message, also for a delete.
	for _, bad := range []map[string]any{{"queue": "bogus"}, {"direction": "in"}, {"text": "x"}, {"text": "x", "field": "body"}, {"text": "x", "field": "to", "match": "regex"}, {"olderMinutes": -1}} {
		if _, err := queueFilterFrom(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	acct, err := queueFilterFrom(map[string]any{"account": true, "senderDomains": []any{"acct.test"}, "senders": []any{"zz@host.test"}})
	if err != nil || acct.empty() {
		t.Fatalf("account filter: %v", err)
	}
	for sender, want := range map[string]bool{"a@ACCT.test": true, "zz@host.test": true, "x@host.test": false, "": false} {
		if got := acct.match(queueMessage{Sender: sender}); got != want {
			t.Errorf("account filter %q: got %v", sender, got)
		}
	}
	if _, err := queueFilterFrom(map[string]any{"account": true, "senderDomains": []any{"bad domain"}}); err == nil {
		t.Error("bad sender domain accepted")
	}
}
