package main

import (
	"strings"
	"testing"
)

func TestScanDecide(t *testing.T) {
	cfg := scanConfig{
		Default: scanPolicy{LowAction: "junk", HighAction: "quarantine", Block: []string{"*@spam.example"}},
		Domains: map[string]scanPolicy{"a.test": {High: func() *float64 { v := 8.0; return &v }(), Allow: []string{"boss@spam.example"}}},
	}
	p := effectivePolicy(cfg, "a.test")
	cases := []struct {
		sender, from string
		score        float64
		scored       bool
		verdict, act string
	}{
		{"x@ok.test", "", 1, true, "clean", "deliver"},
		{"x@ok.test", "", 5, true, "low", "junk"},
		{"x@ok.test", "", 8, true, "high", "quarantine"},
		{"x@ok.test", "", 50, false, "unscanned", "deliver"},
		{"y@spam.example", "", 0, true, "blocked", "quarantine"},
		{"", "y@spam.example", 0, false, "blocked", "quarantine"},            // header From counts too
		{"boss@spam.example", "", 99, true, "allowed", "deliver"},            // allow wins over block and score
		{"x@ok.test", "boss@spam.example", 8, true, "blocked", "quarantine"}, // a From header cannot allow
	}
	for _, c := range cases {
		v, a, _ := scanDecide(p, c.sender, c.from, c.score, c.scored)
		if v != c.verdict || a != c.act {
			t.Errorf("%+v: got %s/%s", c, v, a)
		}
	}
	if other := effectivePolicy(cfg, "b.test"); other.High != 10 || len(other.Allow) != 0 {
		t.Errorf("another domain must not get a.test's settings: %+v", other)
	}
}

func TestListMatch(t *testing.T) {
	list := []string{"@a.test", "*.b.test", "c@c.test"}
	for addr, want := range map[string]bool{"x@a.test": true, "x@sub.a.test": false, "x@b.test": true, "x@deep.b.test": true, "c@c.test": true, "d@c.test": false, "": false, "noat": false} {
		if got := listMatch(list, addr) != ""; got != want {
			t.Errorf("%q: got %v", addr, got)
		}
	}
}

func TestValidScanPolicy(t *testing.T) {
	lo, hi := 9.0, 3.0
	if validEffective(effectivePolicy(scanConfig{Default: scanPolicy{Low: &lo, High: &hi}}, "")) == nil {
		t.Error("accepted low above high")
	}
	if validEffective(effectivePolicy(scanConfig{Default: scanPolicy{Low: &lo}}, "")) != nil {
		t.Error("low 9 under the default high 10 refused")
	}
	for _, p := range []scanPolicy{{LowAction: "bounce"}, {Allow: []string{"bad entry"}}, {Block: []string{"<x>@y"}}} {
		if validScanPolicy(p) == nil {
			t.Errorf("accepted %+v", p)
		}
	}
	if err := validScanPolicy(scanPolicy{LowAction: "junk", Allow: []string{"*@x.test", "a@b.test", "*.c.test"}}); err != nil {
		t.Error(err)
	}
}

func TestScanFacts(t *testing.T) {
	msg := "Received: from mx.example (mx.example [203.0.113.5])\n\tby here\nReceived: from inner ([10.0.0.1])\nFrom: =?UTF-8?B?QsO2Yg==?= <Bob@Example.com>\nSubject: =?UTF-8?Q?caf=C3=A9?=\nX-Spam-Status: Yes, score=7.4 required=5.0\n\nbody\n"
	m := scanFacts("bob@example.com", "u@a.test", "a.test", msg, "", true)
	if !m.Scored || m.Score != 7.4 || m.ClientIP != "203.0.113.5" || m.From != "bob@example.com" || m.Subject != "café" {
		t.Errorf("%+v", m)
	}
	if off := scanFacts("", "u@a.test", "a.test", msg, "", false); off.Scored {
		t.Error("score read with the spam filter off")
	}
	// The HELO name comes first and is the sender's: only "(rdns [ip])" counts.
	forged := "Received: from [192.0.2.77] (mail.example [203.0.113.5])\n\tby here (Postfix) with ESMTP id ABC for <\"x with ESMTPA y\"@a.test>\n\nb\n"
	if f := scanFacts("", "u@a.test", "a.test", forged, "", true); f.ClientIP != "203.0.113.5" || f.Auth {
		t.Errorf("forged: %+v", f)
	}
	v6 := "Received: from x (unknown [IPv6:2001:db8::5])\n\tby here (Postfix) with ESMTPSA id Q\n\nb\n"
	if f := scanFacts("", "u@a.test", "a.test", v6, "", true); f.ClientIP != "2001:db8::5" || !f.Auth {
		t.Errorf("v6: %+v", f)
	}
}

func TestStripHeader(t *testing.T) {
	msg := "A: 1\nX-Otono-Folder: Junk\n  folded\nx-otono-folder: Junk\nB: 2\n\nX-Otono-Folder: body stays\n"
	got := stripHeader(msg, mailScanFolderH)
	if got != "A: 1\nB: 2\n\nX-Otono-Folder: body stays\n" {
		t.Errorf("%q", got)
	}
	if got := stripHeader("A: 1\nX-Otono-Folder : Junk\n", mailScanFolderH); got != "A: 1\n" {
		t.Errorf("no body: %q", got)
	}
}

func TestMessageView(t *testing.T) {
	msg := "From: a@b\nContent-Type: multipart/mixed; boundary=XX\n\n--XX\nContent-Type: text/html\n\n<p>Hi <a href=\"http://evil.test/x\">bank</a></p><script>x()</script>\n--XX\nContent-Type: application/octet-stream; name=\"run.exe\"\nContent-Transfer-Encoding: base64\n\nTVqQ AAMA\n--XX--\n"
	v := messageView(msg)
	text := v["text"].(string)
	if !strings.Contains(text, "[http://evil.test/x]") || strings.Contains(text, "<") || strings.Contains(text, "x()") {
		t.Errorf("text %q", text)
	}
	att := v["attachments"].([]map[string]any)
	if len(att) != 1 || att[0]["name"] != "run.exe" || att[0]["size"] != int64(6) {
		t.Errorf("attachments %+v", att)
	}
	// Malformed input must not panic.
	for _, bad := range []string{"", "no headers", "Content-Type: multipart/mixed\n\nx", "Content-Type: multipart/mixed; boundary=Q\n\n--Q\n" + strings.Repeat("--Q\n", 200)} {
		messageView(bad)
	}
}
