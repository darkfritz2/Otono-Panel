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
	// A year-less December line read in January belongs to the year before.
	jan := time.Date(2027, 1, 2, 0, 0, 0, 0, time.Local)
	if at, _, _, ok := splitSyslog("Dec 31 23:59:00 h postfix/qmgr[1]: x", jan); !ok || at.Year() != 2026 {
		t.Errorf("year rollover: %v %v", at, ok)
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
