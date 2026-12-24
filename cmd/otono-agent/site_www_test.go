package main

import (
	"slices"
	"strings"
	"testing"
)

func TestSiteWWW(t *testing.T) {
	for domain, want := range map[string]string{"a.test": "www.a.test", "www.a.test": "", "shop.a.test": "www.shop.a.test", strings.Repeat("a.", 125) + "test": ""} {
		if got := siteWWW(map[string]any{}, domain); got != want {
			t.Errorf("%s: %q", domain, got)
		}
	}
	if got := siteWWW(map[string]any{"noWww": true}, "a.test"); got != "" {
		t.Errorf("a www. site of its own: %q", got)
	}
	host, err := apacheSiteVhost(apacheNames("a.test", "www.a.test"), "/home/a/public_html", "a_test", "", "", "SecRuleEngine Off", "", false)
	if err != nil || !strings.Contains(host, "    ServerName a.test\n    ServerAlias www.a.test\n") {
		t.Errorf("%v\n%s", err, host)
	}
	if got := nginxApacheSite("80", nginxNames("a.test", "www.a.test"), ""); !strings.Contains(got, "server_name a.test www.a.test;") {
		t.Error(got)
	}
	if got := nginxNames("a.test", "") + "|" + apacheNames("a.test", ""); got != "a.test|a.test" {
		t.Error(got)
	}
	sites := []olsSite{{Domain: "a.test", WWW: "www.a.test"}, {Domain: "b.test", WWW: "www.b.test"}, {Domain: "www.b.test"}}
	if a, b, c := olsNames(sites[0], sites), olsNames(sites[1], sites), olsNames(sites[2], sites); a != "a.test, www.a.test" || b != "b.test" || c != "www.b.test" {
		t.Errorf("%q %q %q", a, b, c)
	}
	conf := olsVhostConf(olsSite{Domain: "a.test", WWW: "www.a.test", User: "nobody", Root: "/var/www/html", Safe: "a_test", Redirect: "https://b.test/"}, nil)
	if !strings.HasPrefix(conf, "# otono domain=a.test user=nobody root=/var/www/html\n# otono www=www.a.test\ndocRoot") {
		t.Error(conf)
	}
}

func TestCertNamesLeft(t *testing.T) {
	extra := []string{"www.a.test", "mail.a.test"}
	report := "Requesting a certificate for a.test, www.a.test and mail.a.test\n\nCertbot failed to authenticate some domains\n  Domain: www.a.test\n  Type:   dns\n  Detail: x\n"
	if left, dropped := certNamesLeft(extra, report); !slices.Equal(left, []string{"mail.a.test"}) || !slices.Equal(dropped, []string{"www.a.test"}) {
		t.Errorf("%v %v", left, dropped)
	}
	if left, dropped := certNamesLeft(extra, "  Domain: a.test\n  Type: dns\n"); len(left) != 2 || len(dropped) != 0 {
		t.Errorf("the domain itself failed: %v %v", left, dropped)
	}
	if _, dropped := certNamesLeft(extra, "hook failed for www.a.test"); !slices.Equal(dropped, []string{"www.a.test"}) {
		t.Errorf("without a report: %v", dropped)
	}
	for _, out := range []string{"Requesting a certificate for a.test, www.a.test and mail.a.test\nrequests timed out", "An error: rateLimited :: too many certificates (5) already issued for a.test,www.a.test"} {
		if left, dropped := certNamesLeft(extra, out); len(left) != 2 || len(dropped) != 0 {
			t.Errorf("%q: %v %v", out, left, dropped)
		}
	}
	if _, dropped := certNamesLeft(nil, report); len(dropped) != 0 {
		t.Errorf("no extra names: %v", dropped)
	}
}
