package main

import (
	"strings"
	"testing"
	"time"
)

const sampleMailLog = `Dec  9 21:49:45 h postfix/postfix-script[1]: starting the Postfix mail system
Dec  9 22:00:01 h postfix/smtpd[10]: 4AB12C3D4E: client=mail.example.net[203.0.113.5]
Dec  9 22:00:01 h postfix/cleanup[11]: 4AB12C3D4E: message-id=<m1@example.net>
Dec  9 22:00:01 h postfix/qmgr[12]: 4AB12C3D4E: from=<alice@example.net>, size=900, nrcpt=2 (queue active)
Dec  9 22:00:02 h postfix/lmtp[13]: 4AB12C3D4E: to=<bob@shop.test>, relay=127.0.0.1[127.0.0.1]:24, delay=0.4, delays=0.1/0/0/0.3, dsn=2.0.0, status=sent (250 2.0.0 <bob@shop.test> Saved)
Dec  9 22:00:02 h postfix/smtp[14]: 4AB12C3D4E: to=<carol@far.example>, relay=none, delay=1, delays=1/0/0/0, dsn=4.4.1, status=deferred (connect to far.example[198.51.100.9]:25: Connection timed out)
Dec 10 03:00:02 h postfix/smtp[14]: 4AB12C3D4E: to=<carol@far.example>, relay=none, delay=18001, delays=1/0/0/0, dsn=4.4.1, status=deferred (connect to far.example[198.51.100.9]:25: Connection timed out)
Dec 10 03:10:00 h postfix/qmgr[12]: 4AB12C3D4E: from=<alice@example.net>, status=expired, returned to sender
Dec  9 22:05:00 h postfix/smtpd[10]: NOQUEUE: reject: RCPT from unknown[192.0.2.7]: 554 5.7.1 <x@ab.shop.test>: Relay access denied; from=<spam@bad.example> to=<x@ab.shop.test> proto=ESMTP helo=<x>
Dec  9 22:06:00 h postfix/smtp[15]: 5BC23D4E5F: to=<dave@other.test>, relay=mx.other.test[192.0.2.1]:25, delay=2, delays=0/0/1/1, dsn=5.1.1, status=bounced (host mx.other.test said: 550 5.1.1 no such user)
Dec  9 22:06:00 h dovecot[20]: lmtp(bob@shop.test): saved mail to INBOX
`

func TestParseMailLog(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.Local)
	entries := parseMailLog(strings.NewReader(sampleMailLog), now)
	byTo := map[string]trackEntry{}
	for _, e := range entries {
		byTo[e.To] = e
	}
	if len(entries) != 4 {
		t.Fatalf("got %d entries, want 4: %+v", len(entries), entries)
	}
	bob := byTo["bob@shop.test"]
	if bob.Status != "sent" || bob.From != "alice@example.net" || bob.DSN != "2.0.0" || bob.QueueID != "4AB12C3D4E" || bob.MessageID != "m1@example.net" || bob.Client != "mail.example.net[203.0.113.5]" {
		t.Errorf("bob: %+v", bob)
	}
	if bob.Time.Year() != 2026 || bob.Time.Hour() != 22 {
		t.Errorf("bob time: %v", bob.Time)
	}
	if carol := byTo["carol@far.example"]; carol.Status != "expired" || !strings.Contains(carol.Reason, "Connection timed out") {
		t.Errorf("carol: %+v", carol)
	}
	if dave := byTo["dave@other.test"]; dave.Status != "bounced" || dave.DSN != "5.1.1" || dave.Reason != "host mx.other.test said: 550 5.1.1 no such user" {
		t.Errorf("dave: %+v", dave)
	}
	if rej := byTo["x@ab.shop.test"]; rej.Status != "rejected" || rej.From != "spam@bad.example" || rej.DSN != "5.7.1" || rej.Client != "unknown[192.0.2.7]" {
		t.Errorf("reject: %+v", rej)
	}
	// Our filter says what it did; throwing a mail away is no delivery.
	const filterLine = "postfix/pipe[1]: AB12C3D4E5: to=<a@b.test>, relay=otono-boxtrapper, dsn=2.0.0, status=sent (delivered via otono-boxtrapper service"
	for line, want := range map[string]string{
		filterLine + " (delivered))":      "sent",
		filterLine + " (delivered-junk))": "sent",
		filterLine + " (held-spam))":      "filter",
		filterLine + " (challenged))":     "filter",
		filterLine + " (dropped-loop))":   "discarded",
		filterLine + ")":                  "sent",
		"postfix/discard[1]: AB12C3D4E5: to=<a@b.test>, relay=none, dsn=2.0.0, status=sent (off)": "discarded",
	} {
		if got := parseMailLog(strings.NewReader("Dec  9 22:15:01 h "+line+"\n"), now); len(got) != 1 || got[0].Status != want {
			t.Errorf("%s: %+v, want %s", line, got, want)
		}
	}
	// A year-less December line read in January belongs to the year before.
	jan := time.Date(2027, 1, 2, 0, 0, 0, 0, time.Local)
	if at, _, _, ok := splitSyslog("Dec 31 23:59:00 h postfix/qmgr[1]: x", jan); !ok || at.Year() != 2026 {
		t.Errorf("year rollover: %v %v", at, ok)
	}
}

// The output of a cron job: no sender, and it passes our filter, which gives it a new queue ID.
func TestTrackingSender(t *testing.T) {
	const log = `Dec  9 22:00:02 h postfix/pickup[1]: 1C4353001A84: uid=5001 from=<>
Dec  9 22:00:02 h postfix/cleanup[2]: 1C4353001A84: message-id=<1@h>
Dec  9 22:00:02 h postfix/otono-reinject/smtpd[3]: 313D13049E40: client=localhost[127.0.0.1]
Dec  9 22:00:02 h postfix/cleanup[2]: 313D13049E40: message-id=<1@h>
Dec  9 22:00:02 h postfix/pipe[4]: 1C4353001A84: to=<a@far.test>, relay=otono-boxtrapper, dsn=2.0.0, status=sent (delivered)
Dec  9 22:00:02 h postfix/qmgr[5]: 1C4353001A84: removed
Dec  9 22:00:03 h postfix/smtp[6]: 313D13049E40: to=<a@far.test>, relay=mx.far.test[192.0.2.1]:25, dsn=5.7.26, status=bounced (no)
Dec  9 22:00:04 h postfix/smtpd[3]: 5555555555: client=localhost[127.0.0.1]
Dec  9 22:00:04 h postfix/cleanup[2]: 5555555555: message-id=<1@h>
Dec  9 22:00:04 h postfix/smtp[6]: 5555555555: to=<b@far.test>, relay=none, dsn=2.0.0, status=sent (ok)
Dec  9 22:00:05 h postfix/submission/smtpd[3]: 6666666666: client=pc[192.0.2.9], sasl_method=PLAIN, sasl_username=bob@shop.test
Dec  9 22:00:05 h postfix/smtp[6]: 6666666666: to=<c@far.test>, relay=none, dsn=2.0.0, status=sent (ok)
Dec  9 22:00:06 h postfix/smtpd[3]: 7777777777: client=evil[192.0.2.8]
Dec  9 22:00:06 h postfix/qmgr[5]: 7777777777: from=<bob@shop.test>, size=1, nrcpt=1 (queue active)
Dec  9 22:00:06 h postfix/lmtp[6]: 7777777777: to=<d@shop.test>, relay=dovecot, dsn=2.0.0, status=sent (ok)
Dec  9 22:00:07 h postfix/smtpd[3]: 8888888888: client=localhost[127.0.0.1]
Dec  9 22:00:07 h postfix/smtpd[3]: 8888888888: warn: DATA from localhost[127.0.0.1]: otono-uid=5003; from=<bob@shop.test> to=<e@far.test> proto=ESMTP helo=<x>
Dec  9 22:00:07 h postfix/cleanup[2]: 8888888888: message-id=<8@h>
Dec  9 22:00:07 h postfix/smtp[6]: 8888888888: to=<e@far.test>, relay=none, dsn=2.0.0, status=sent (ok)
Dec  9 22:00:08 h postfix/smtpd[3]: 9999999999: client=localhost[127.0.0.1]
Dec  9 22:00:08 h postfix/smtpd[3]: 9999999999: warn: DATA from localhost[127.0.0.1]: other text; from=<otono-uid=5009;@shop.test> to=<f@far.test> proto=ESMTP helo=<warn: DATA from x: otono-uid=5009;>
Dec  9 22:00:08 h postfix/qmgr[5]: 9999999999: from=<bob@shop.test>, size=1, nrcpt=1 (queue active)
Dec  9 22:00:08 h postfix/smtp[6]: 9999999999: to=<f@far.test>, relay=none, dsn=2.0.0, status=sent (ok)
`
	byTo := map[string]trackEntry{}
	entries := parseMailLog(strings.NewReader(log), time.Date(2026, 12, 10, 12, 0, 0, 0, time.Local))
	for _, e := range entries {
		byTo[e.To] = e
	}
	if len(entries) != 6 {
		t.Fatalf("got %d rows, want 6 (one per mail): %+v", len(entries), entries)
	}
	if e := byTo["a@far.test"]; e.uid != "5001" || e.Status != "bounced" {
		t.Errorf("the cron mail lost its user or its result: %+v", e)
	}
	if e := byTo["b@far.test"]; e.uid != "" {
		t.Errorf("a later mail with the same Message-ID took over the user: %+v", e)
	}
	owners := map[string]any{"shop.test": "shop"}
	if e := byTo["c@far.test"]; e.Login != "bob@shop.test" || e.Client != "pc[192.0.2.9]" || e.ownerByDomain(owners) != "shop" {
		t.Errorf("a signed-in mailbox: %+v", e)
	}
	if e := byTo["d@shop.test"]; e.ownerByDomain(owners) != "" {
		t.Errorf("a forged sender from outside counts as the account's mail: %+v", e)
	}
	if e := byTo["e@far.test"]; e.uid != "5003" || e.handed.IsZero() {
		t.Errorf("a program that used SMTP here lost its user: %+v", e)
	}
	if e := byTo["f@far.test"]; e.uid != "" || e.ownerByDomain(owners) != "" {
		t.Errorf("a sender's own words name an account: %+v", e)
	}
}

// Mail that comes back from the filter: who sent it is only what its first queue ID says.
func TestTrackingReturned(t *testing.T) {
	const log = `Dec  9 22:00:01 h postfix/pickup[1]: AAAAAAAAAA: uid=5001 from=<>
Dec  9 22:00:01 h postfix/cleanup[2]: AAAAAAAAAA: message-id=<two@h>
Dec  9 22:00:02 h postfix/otono-reinject/smtpd[3]: BBBBBBBBBB: client=localhost[127.0.0.1]
Dec  9 22:00:02 h postfix/cleanup[2]: BBBBBBBBBB: message-id=<two@h>
Dec  9 22:00:02 h postfix/otono-reinject/smtpd[3]: CCCCCCCCCC: client=localhost[127.0.0.1]
Dec  9 22:00:02 h postfix/cleanup[2]: CCCCCCCCCC: message-id=<two@h>
Dec  9 22:00:03 h postfix/pipe[4]: AAAAAAAAAA: to=<a@far.test>, relay=otono-boxtrapper, dsn=2.0.0, status=sent (delivered)
Dec  9 22:00:03 h postfix/pipe[4]: AAAAAAAAAA: to=<b@far.test>, relay=otono-boxtrapper, dsn=2.0.0, status=sent (delivered)
Dec  9 22:00:03 h postfix/qmgr[5]: AAAAAAAAAA: removed
Dec  9 23:00:03 h postfix/smtp[6]: BBBBBBBBBB: to=<a@far.test>, relay=mx[192.0.2.1]:25, dsn=5.0.0, status=bounced (no)
Dec  9 23:00:03 h postfix/smtp[6]: CCCCCCCCCC: to=<b@far.test>, relay=mx[192.0.2.1]:25, dsn=5.0.0, status=bounced (no)
Dec  9 23:01:00 h postfix/otono-reinject/smtpd[3]: DDDDDDDDDD: client=localhost[127.0.0.1]
Dec  9 23:01:00 h postfix/cleanup[2]: DDDDDDDDDD: message-id=<>
Dec  9 23:01:00 h postfix/qmgr[5]: DDDDDDDDDD: from=<bob@shop.test>, size=1, nrcpt=1 (queue active)
Dec  9 23:01:00 h postfix/smtp[6]: DDDDDDDDDD: to=<c@far.test>, relay=none, dsn=2.0.0, status=sent (ok)
Dec  9 23:02:00 h postfix/pickup[1]: EEEEEEEEEE: uid=5001 from=<x>
Dec  9 23:02:00 h postfix/cleanup[2]: EEEEEEEEEE: message-id=<same@h>
Dec  9 23:02:00 h postfix/pickup[1]: FFFFFFFFFF: uid=5002 from=<x>
Dec  9 23:02:00 h postfix/cleanup[2]: FFFFFFFFFF: message-id=<same@h>
Dec  9 23:02:01 h postfix/otono-reinject/smtpd[3]: ABABABABAB: client=localhost[127.0.0.1]
Dec  9 23:02:01 h postfix/cleanup[2]: ABABABABAB: message-id=<same@h>
Dec  9 23:02:01 h postfix/smtp[6]: ABABABABAB: to=<d@far.test>, relay=none, dsn=2.0.0, status=sent (ok)
Dec  9 23:02:30 h postfix/submission/smtpd[3]: ACACACACAC: client=pc[192.0.2.9], sasl_method=PLAIN, sasl_username=bob@shop.test
Dec  9 23:02:30 h postfix/cleanup[2]: ACACACACAC: message-id=<fwd@h>
Dec  9 23:02:31 h postfix/pickup[1]: ADADADADAD: uid=0 from=<bob@shop.test>
Dec  9 23:02:31 h postfix/cleanup[2]: ADADADADAD: message-id=<fwd@h>
Dec  9 23:02:31 h postfix/qmgr[5]: ACACACACAC: removed
Dec  9 23:02:32 h postfix/otono-reinject/smtpd[3]: AEAEAEAEAE: client=localhost[127.0.0.1]
Dec  9 23:02:32 h postfix/cleanup[2]: AEAEAEAEAE: message-id=<fwd@h>
Dec  9 23:02:32 h postfix/smtp[6]: AEAEAEAEAE: to=<f@far.test>, relay=none, dsn=2.0.0, status=sent (ok)
Dec  9 23:03:00 h postfix/pickup[1]: BBBBBBBBBB: uid=5003 from=<y>
Dec  9 23:03:00 h postfix/smtp[6]: BBBBBBBBBB: to=<e@far.test>, relay=none, dsn=2.0.0, status=sent (ok)
`
	byTo := map[string][]trackEntry{}
	for _, e := range parseMailLog(strings.NewReader(log), time.Date(2026, 12, 10, 12, 0, 0, 0, time.Local)) {
		byTo[e.To] = append(byTo[e.To], e)
	}
	for _, to := range []string{"a@far.test", "b@far.test"} {
		// The hand-in time counts for a reused uid, not that of the last try an hour later.
		if e := byTo[to]; len(e) != 1 || e[0].Status != "bounced" || e[0].uid != "5001" || e[0].handed.Hour() != 22 {
			t.Errorf("%s: %+v", to, e)
		}
	}
	if e := byTo["c@far.test"]; len(e) != 1 || e[0].ownerByDomain(map[string]any{"shop.test": "shop"}) != "" {
		t.Errorf("a sender nobody proved names an account: %+v", e)
	}
	if e := byTo["d@far.test"]; len(e) != 1 || e[0].uid != "" {
		t.Errorf("one of two mails with the same Message-ID got a user: %+v", e)
	}
	if e := byTo["f@far.test"]; len(e) != 1 || e[0].Login != "bob@shop.test" || e[0].uid != "" {
		t.Errorf("a mail the filter sent on lost its sender: %+v", e)
	}
	if e := byTo["e@far.test"]; len(e) != 1 || e[0].uid != "5003" {
		t.Errorf("a queue ID used again: %+v", e)
	}
}

func TestInDomainsExact(t *testing.T) {
	// "b.ro" must not see "ab.ro" or "x.b.ro" mail.
	for addr, want := range map[string]bool{"u@b.ro": true, "u@B.RO": true, "u@ab.ro": false, "u@x.b.ro": false, "b.ro": false, "": false} {
		if got := inDomains(addr, []string{"b.ro"}); got != want {
			t.Errorf("inDomains(%q) = %v, want %v", addr, got, want)
		}
	}
}
