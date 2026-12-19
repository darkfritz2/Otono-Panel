package webpages

import (
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	for _, kind := range []string{NewSite, Suspended, CatchAll} {
		if err := Validate(Page{Content: Standard(kind)}); err != nil {
			t.Errorf("standard %s page: %v", kind, err)
		}
	}
	for name, p := range map[string]Page{
		"empty": {}, "php": {Content: "<?php echo 1;"}, "ssi": {Content: `<!--#exec cmd="id"-->`}, "asp": {Content: "<% x %>"},
		"large": {Content: strings.Repeat("a", MaxBytes+1)}, "binary": {Content: "a\x00b"}, "no contact": {Content: "{{contact}}"},
		"bad contact": {Content: "x", Contact: `a@b.test"><script>`}, "contact line": {Content: "x", Contact: "a@b.test\nx"},
	} {
		if Validate(p) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRender(t *testing.T) {
	got := Render(Suspended, Page{Content: "<!doctype html><html><p>{{domain}} {{contact}}", Contact: "a@b.test"}, "<x>.test")
	if !strings.Contains(got, "<p>&lt;x&gt;.test a@b.test") || strings.Count(strings.ToLower(got), "<!doctype") != 1 || !strings.Contains(got, `content="noindex, nofollow"`) {
		t.Fatalf("rendered:\n%s", got)
	}
	page := Render(NewSite, Page{Content: Standard(NewSite)}, "a.test")
	if !IsNewSite([]byte(page)) || IsNewSite([]byte(strings.Replace(page, "no content", "my content", 1))) || IsNewSite([]byte(page+"x")) {
		t.Fatal("only an unchanged page is the panel's")
	}
	if !IsNewSite([]byte("<html><p>Hosted by Otono Panel v3.</p></html>")) {
		t.Fatal("the old page is not recognised")
	}
}

func TestCatchAllDomain(t *testing.T) {
	got := Render(CatchAll, Page{Content: `<title>{{domain}}</title><a title="{{domain}}">{{domain}}</a><p`}, "ignored.test")
	for _, want := range []string{"<title>this address</title>", `<a title="this address"><span data-otono-domain>this address</span></a>`, "location.hostname", "e.textContent"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if !IsCatchAll([]byte(got)) || IsCatchAll([]byte("<h1>mine</h1>")) {
		t.Error("mark")
	}
}
