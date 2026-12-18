package main

import "testing"

func TestConvertRel(t *testing.T) {
	cases := []struct {
		path, kind string
		source, ok bool
	}{
		{"public_html/addon.test", "web", true, true},
		{"public_html", "web", false, true},
		{"public_html", "web", true, false},
		{"shop/app", "web", true, true},
		{"mail/addon.test", "web", true, false},
		{".ssh", "web", false, false},
		{".otono-converted/1", "web", true, false},
		{"public_html/../etc", "web", true, false},
		{"public_html/./x", "web", true, false},
		{"/etc/passwd", "web", true, false},
		{"a b", "web", true, false},
		{"a;b", "web", true, false},
		{"mail/addon.test", "mail", true, true},
		{"mail/addon.test/x", "mail", true, false},
		{"mail/..", "mail", true, false},
		{"public_html/x", "mail", true, false},
	}
	for _, c := range cases {
		if err := convertRel(c.path, c.kind, c.source); (err == nil) != c.ok {
			t.Errorf("%s %s source=%v: err %v, want ok=%v", c.path, c.kind, c.source, err, c.ok)
		}
	}
}

func TestConvertMailKey(t *testing.T) {
	cases := []struct {
		e         convertEntry
		key       string
		msg, skip bool
	}{
		{convertEntry{typ: 'f', p: "box/cur/1700.M1P2.host,S=10:2,S"}, "box\x001700.M1P2.host,S=10", true, false},
		{convertEntry{typ: 'f', p: "box/new/1700.M1P2.host,S=10"}, "box\x001700.M1P2.host,S=10", true, false},
		{convertEntry{typ: 'f', p: "box/.Sent/cur/17.M2:2,RS"}, "box/.Sent\x0017.M2", true, false},
		{convertEntry{typ: 'f', p: "box/tmp/17.M3"}, "", false, true},
		{convertEntry{typ: 'f', p: "box/dovecot.index.log"}, "", false, true},
		{convertEntry{typ: 'f', p: "box/dovecot-uidlist.lock"}, "", false, true},
		{convertEntry{typ: 'f', p: "box/subscriptions"}, "box/subscriptions", false, false},
		{convertEntry{typ: 'd', p: "box/.Sent/cur"}, "box/.Sent/cur", false, false},
		{convertEntry{typ: 'd', p: "box/tmp"}, "box/tmp", false, false},
	}
	for _, c := range cases {
		key, msg, skip := convertMailKey(c.e)
		if key != c.key || msg != c.msg || skip != c.skip {
			t.Errorf("%s: got %q %v %v", c.e.p, key, msg, skip)
		}
	}
}
