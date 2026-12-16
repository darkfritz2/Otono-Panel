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
