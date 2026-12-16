package worker

import (
	"reflect"
	"strings"
	"testing"
)

func TestPlanConvert(t *testing.T) {
	src, dst := "/home/src", "/home/neu"
	base := []ConvertSite{
		{ID: 1, Domain: "src.test", Type: "main", Root: src + "/public_html"},
		{ID: 2, Domain: "addon.test", Type: "addon", Root: src + "/public_html/addon.test"},
		{ID: 3, ParentID: 2, Domain: "blog.addon.test", Type: "subdomain", Root: src + "/public_html/addon.test/blog"},
		{ID: 4, ParentID: 2, Domain: "addon.example", Type: "alias", Root: src + "/public_html/addon.test"},
		{ID: 5, Domain: "shop.addon.test", Type: "subdomain", Root: src + "/shop"},
		{ID: 6, ParentID: 2, Domain: "go.addon.test", Type: "redirect", Root: ""},
		{ID: 7, Domain: "other.test", Type: "addon", Root: src + "/public_html/other.test"},
	}
	plan, err := PlanConvert(src, dst, 2, base)
	if err != nil {
		t.Fatal(err)
	}
	wantCopies := []ConvertCopy{{From: "public_html/addon.test", To: "public_html"}, {From: "shop", To: "shop"}}
	if !reflect.DeepEqual(plan.Copies, wantCopies) {
		t.Fatalf("copies %+v", plan.Copies)
	}
	roots := map[string]string{}
	for _, s := range plan.Sites {
		roots[s.Domain] = s.NewRoot
	}
	want := map[string]string{
		"addon.test": dst + "/public_html", "blog.addon.test": dst + "/public_html/blog", "addon.example": dst + "/public_html",
		"shop.addon.test": dst + "/shop", "go.addon.test": dst + "/public_html",
	}
	if !reflect.DeepEqual(roots, want) {
		t.Fatalf("roots %v", roots)
	}
	if plan.Domain != "addon.test" || len(plan.Domains) != 5 {
		t.Fatalf("plan %+v", plan)
	}

	refuse := func(name string, sites []ConvertSite, addon int64, contains string) {
		t.Helper()
		if _, err := PlanConvert(src, dst, addon, sites); err == nil || !strings.Contains(err.Error(), contains) {
			t.Errorf("%s: err %v, want %q", name, err, contains)
		}
	}
	refuse("main site", base, 1, "not an addon")
	refuse("unknown", base, 99, "not an addon")
	refuse("root is public_html", []ConvertSite{{ID: 2, Domain: "a.test", Type: "addon", Root: src + "/public_html"}}, 2, "folder of its own")
	refuse("root is the home", []ConvertSite{{ID: 2, Domain: "a.test", Type: "addon", Root: src}}, 2, "not inside")
	refuse("root in mail", []ConvertSite{{ID: 2, Domain: "a.test", Type: "addon", Root: src + "/mail/a.test"}}, 2, "folder of its own")
	refuse("other home", []ConvertSite{{ID: 2, Domain: "a.test", Type: "addon", Root: "/home/other/public_html/a"}}, 2, "not inside")
	refuse("dot dot", []ConvertSite{{ID: 2, Domain: "a.test", Type: "addon", Root: src + "/public_html/../../etc"}}, 2, "not inside")
	refuse("staying site inside", []ConvertSite{
		{ID: 2, Domain: "a.test", Type: "addon", Root: src + "/public_html/a"},
		{ID: 8, Domain: "x.test", Type: "addon", Root: src + "/public_html/a/x"},
	}, 2, "x.test stays")
	refuse("staying site same root", []ConvertSite{
		{ID: 2, Domain: "a.test", Type: "addon", Root: src + "/public_html/a"},
		{ID: 8, Domain: "x.test", Type: "alias", Root: src + "/public_html/a"},
	}, 2, "x.test stays")
	refuse("sub-site holds the addon", []ConvertSite{
		{ID: 2, Domain: "a.test", Type: "addon", Root: src + "/sites/a/inner"},
		{ID: 3, ParentID: 2, Domain: "b.a.test", Type: "subdomain", Root: src + "/sites/a"},
	}, 2, "holds the addon")

	// A sub-site nested in another sub-site's copied folder is copied once.
	nested, err := PlanConvert(src, dst, 2, []ConvertSite{
		{ID: 2, Domain: "a.test", Type: "addon", Root: src + "/public_html/a"},
		{ID: 3, ParentID: 2, Domain: "b.a.test", Type: "subdomain", Root: src + "/subs/b"},
		{ID: 4, ParentID: 2, Domain: "c.a.test", Type: "subdomain", Root: src + "/subs/b/c"},
	})
	if err != nil || len(nested.Copies) != 2 || nested.Sites[2].NewRoot != dst+"/subs/b/c" {
		t.Fatalf("nested %+v %v", nested, err)
	}
}

func TestConvertAppRoot(t *testing.T) {
	copies := []ConvertCopy{{From: "public_html/addon.test", To: "public_html"}, {From: "shop", To: "shop"}}
	for in, want := range map[string]string{
		"public_html/addon.test":             "public_html",
		"public_html/addon.test/wp":          "public_html/wp",
		"/home/src/public_html/addon.test/x": "/home/neu/public_html/x",
		"shop/app":                           "shop/app",
		"public_html/addon.test2":            "public_html/addon.test2",
		"public_html":                        "public_html",
	} {
		if got := convertAppRoot(in, "/home/src", "/home/neu", copies); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}

func TestSQLIn(t *testing.T) {
	if in, args := sqlIn(nil); in != "NULL" || len(args) != 0 {
		t.Fatal(in, args)
	}
	if in, args := sqlIn([]string{"a", "b"}); in != "?,?" || len(args) != 2 {
		t.Fatal(in, args)
	}
}
