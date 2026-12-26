package main

import (
	"regexp"
	"strings"
	"testing"
)

func TestOLSCachedPages(t *testing.T) {
	render := func(own ...string) (contexts, rewrites string) {
		var c, w strings.Builder
		uris := map[string]bool{}
		for _, uri := range own {
			uris[uri] = true
		}
		olsCachedPages(&c, &w, uris)
		return c.String(), w.String()
	}
	served := func(contexts, uri string) bool {
		for _, m := range regexp.MustCompile(`(?m)^context exp:(.*) \{$`).FindAllStringSubmatch(contexts, -1) {
			if pcre(t, m[1], uri) {
				return true
			}
		}
		return false
	}
	contexts, rewrites := render("/blog/", "/wp-content/uploads/")
	if strings.Contains(contexts, "uploads") {
		t.Error("a folder that cannot hold the cache is in the expression")
	}
	for uri, want := range map[string]bool{
		"/wp-content/cache/page_enhanced/a.test/_index_slash_ssl.html_gzip": true,
		"/wp-content/cache/supercache/a.test/index-https.html.gz":           true,
		"/shop/wp-content/cache/minify/a.css_gzip":                          true,
		"/blog/wp-content/cache/page_enhanced/a.test/index.html_gzip":       false, // has its own access rule
		"/wp-content/cache/page_enhanced/a.test/index.html":                 false,
		"/wp-content/uploads/backup.html.gz":                                false,
		"/wp-content/cache/backup.sql.gz":                                   false,
	} {
		if got := served(contexts, uri); got != want {
			t.Errorf("%s: served = %v", uri, got)
		}
		if want && !olsDenies(t, rewrites, uri) {
			t.Errorf("%s: a visitor can ask for it by name", uri)
		}
	}
	if contexts, _ := render("/wp-content/", "/shop/", "/wp-content/x/wp-content/cache/y/"); served(contexts, "/wp-content/cache/a/index.html_gzip") || served(contexts, "/wp-content/x/wp-content/cache/y/a.html_gzip") || served(contexts, "/shop/wp-content/cache/a.css_gzip") {
		t.Error("a password on wp-content or on the shop does not cover its cache")
	}
	if contexts, _ := render("/wp-content/cache/private/"); served(contexts, "/wp-content/cache/private/index.html_gzip") || !served(contexts, "/wp-content/cache/a/index.html_gzip") {
		t.Error("a rule on one folder of the cache")
	}
	if contexts, rewrites := render("/"); contexts+rewrites != "" {
		t.Errorf("a site with a rule for its root: %s", contexts)
	}
}
