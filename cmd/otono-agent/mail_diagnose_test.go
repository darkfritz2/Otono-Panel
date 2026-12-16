package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func findCheck(out map[string]any, group, prefix string) *dcheck {
	for _, c := range out["checks"].([]dcheck) {
		if c.Group == group && strings.HasPrefix(c.Name, prefix) {
			return &c
		}
	}
	return nil
}

func TestAnalyseMessage(t *testing.T) {
	msg := "Received: from mx.example.net (mx.example.net [192.0.2.7]) by mail.example.org with ESMTPS id X1; Tue, 8 Dec 2026 10:00:30 +0000\n" +
		"Received: from pc (pc [10.0.0.2]) by mx.example.net with ESMTPSA id X0; Tue, 8 Dec 2026 10:00:00 +0000\n" +
		"From: \"support@bank.test\" <a@example.net>\nReply-To: <x@other.test>\nTo: <b@example.org>\nSubject: hi\n" +
		"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=B\n\n--B\nContent-Type: text/plain\n\nsee https://bit.ly/x and http://192.0.2.9/y\n" +
		"--B\nContent-Type: application/octet-stream; name=\"invoice.pdf.exe\"\nContent-Disposition: attachment; filename=\"invoice.pdf.exe\"\n\nMZ\n--B--\n"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out := analyseMessage(ctx, msg, "", netip.Addr{}, nil)
	if out["kind"] != "message" {
		t.Fatal("kind")
	}
	for _, want := range []struct{ group, name, status string }{
		{"headers", "Date header", "fail"}, {"headers", "Message-ID header", "warn"}, {"align", "Reply-To", "warn"},
		{"align", "From display name", "warn"}, {"auth", "DKIM signature", "warn"}, {"links", "Link to bit.ly", "warn"},
		{"links", "Link to 192.0.2.9", "warn"}, {"attachments", "invoice.pdf.exe", "fail"}, {"route", "2 hops", "pass"},
	} {
		c := findCheck(out, want.group, want.name)
		if c == nil || c.Status != want.status {
			t.Errorf("%s/%s: got %+v", want.group, want.name, c)
		}
	}
	if !strings.Contains(findCheck(out, "route", "2 hops").Evidence, "(+30s)") {
		t.Error("hop delay")
	}
}

func TestAnalyseBounce(t *testing.T) {
	msg := "From: Mail Delivery System <MAILER-DAEMON@mx.example.org>\nSubject: Undelivered Mail Returned to Sender\n" +
		"Content-Type: multipart/report; report-type=delivery-status; boundary=B\n\n--B\nContent-Type: text/plain\n\nsorry\n\n" +
		"--B\nContent-Type: message/delivery-status\n\nReporting-MTA: dns; mx.example.org\n\nFinal-Recipient: rfc822; nobody@gmail.com\nAction: failed\nStatus: 5.1.1\n" +
		"Remote-MTA: dns; gmail-smtp-in.l.google.com\nDiagnostic-Code: smtp; 550-5.1.1 The email account that you tried to reach does not exist.\n  gsmtp\n\n--B--\n"
	out := analyseMessage(context.Background(), msg, "", netip.Addr{}, nil)
	c := findCheck(out, "bounce", "nobody@gmail.com")
	if out["kind"] != "bounce" || c == nil || c.Status != "fail" || !strings.Contains(c.Evidence, "does not exist") || !strings.Contains(c.Evidence, "Gmail") {
		t.Fatalf("%v %+v", out["kind"], c)
	}
	plain := "From: postmaster@x.test\nSubject: Delivery Status Notification (Failure)\n\nhost said: 452 4.2.2 mailbox full\n"
	if c := findCheck(analyseMessage(context.Background(), plain, "", netip.Addr{}, nil), "bounce", "Recipient"); c == nil || c.Status != "warn" {
		t.Fatalf("%+v", c)
	}
}

func TestArchiveSearch(t *testing.T) {
	old := mailScanArchiveDir
	mailScanArchiveDir = t.TempDir()
	defer func() { mailScanArchiveDir = old }()
	cfg := scanDefaults(scanConfig{Archive: true})
	a := scanMeta{Time: "2026-12-09T10:00:00Z", From: "x@sender.test", Recipient: "u@a.test", Domain: "a.test", Subject: "Invoice"}
	b := scanMeta{Time: "2026-12-09T11:00:00Z", From: "y@sender.test", Recipient: "u@b.test", Domain: "b.test", Subject: "Invoice too"}
	archiveStore(cfg, &a, "Subject: Invoice\n\nthe secret word is Pelican\n", "deliver")
	archiveStore(cfg, &b, "Subject: Invoice too\n\nnothing here\n", "deliver")
	count := func(scope map[string]bool, p map[string]any) int {
		archiveSearches.Lock()
		clear(archiveSearches.last)
		archiveSearches.Unlock() // the per-account pause
		out, err := archiveSearch(cfg, scope, p)
		if err != nil {
			t.Fatal(err)
		}
		return len(out["items"].([]scanMeta))
	}
	if n := count(nil, map[string]any{"q": "pelican"}); n != 1 {
		t.Errorf("text: %d", n)
	}
	if n := count(nil, map[string]any{"subject": "invoice"}); n != 2 {
		t.Errorf("subject: %d", n)
	}
	if n := count(map[string]bool{"b.test": true}, map[string]any{"q": "pelican"}); n != 0 {
		t.Errorf("scope: %d", n)
	}
	if n := count(map[string]bool{"b.test": true}, map[string]any{"from": "sender.test"}); n != 1 {
		t.Errorf("scoped from: %d", n)
	}
	for _, bad := range []map[string]any{{}, {"q": "ab"}, {"q": "abc", "days": 40.0}} {
		if _, err := archiveSearch(cfg, nil, bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestMailSnapRead(t *testing.T) {
	mk := func(name string) map[string]any {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(zw)
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: 3, Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte("a=b"))
		_ = tw.Close()
		_ = zw.Close()
		return map[string]any{"dataB64": base64.StdEncoding.EncodeToString(buf.Bytes())}
	}
	if files, _, err := mailSnapRead(mk("etc/postfix/main.cf")); err != nil || string(files["etc/postfix/main.cf"]) != "a=b" {
		t.Fatalf("%v %v", files, err)
	}
	for _, bad := range []string{"etc/passwd", "../etc/postfix/main.cf/../../shadow", "/etc/shadow"} {
		if _, _, err := mailSnapRead(mk(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, _, err := mailSnapRead(map[string]any{"id": "../x"}); err == nil {
		t.Error("bad id")
	}
}

func TestGeoTemplate(t *testing.T) {
	for s, ok := range map[string]bool{"https://ipinfo.example/{ip}/json": true, "https://x.test/json/{ip}": true, "http://x.test/{ip}": false, "https://x.test/": false, "https://x.test/{ip}{ip}": false, "https://user@x.test/{ip}": false} {
		if geoTemplateRE.MatchString(s) != ok {
			t.Errorf("%s", s)
		}
	}
	if statusRank("unknown") >= 0 || statusRank("fail") <= statusRank("warn") || statusRank("na") != statusRank("pass") {
		t.Error("rank")
	}
}
