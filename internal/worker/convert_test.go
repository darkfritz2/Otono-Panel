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

func TestPlanConvertApps(t *testing.T) {
	src, dst := "/home/src", "/home/neu"
	sites := []ConvertSite{
		{ID: 1, Domain: "src.test", Type: "main", Root: src + "/public_html"},
		{ID: 2, Domain: "addon.test", Type: "addon", Root: src + "/public_html/addon.test"},
	}
	apps := []ConvertApp{
		{ID: 10, Name: "inside", Runtime: "node", Command: "node app.js", Status: "active", Root: "public_html/addon.test/api"},
		{ID: 11, Name: "picked", Runtime: "python", Command: "venv/bin/gunicorn app:app", Status: "active", Root: "apps/picked"},
		{ID: 12, Name: "stays", Runtime: "node", Command: "node x.js", Status: "active", Root: "apps/stays"},
		{ID: 13, Name: "wp", Runtime: "wordpress", Domain: "addon.test", Status: "active", Root: "public_html/addon.test/wp"},
		{ID: 14, Name: "main-app", Runtime: "node", Command: "node m.js", Status: "active", Root: "public_html"},
		{ID: 15, Name: "nested", Runtime: "node", Command: "node n.js", Status: "stopped", Root: "apps/picked/worker"},
	}
	plan := func() ConvertPlan {
		p, err := PlanConvert(src, dst, 2, sites)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := plan()
	if err := PlanConvertApps(&p, src, dst, sites, apps, []int64{11}); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range p.Apps {
		got[a.Name] = a.NewRoot
	}
	want := map[string]string{"inside": "public_html/api", "picked": "apps/picked", "wp": "public_html/wp", "nested": "apps/picked/worker"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("apps %v", got)
	}
	if !reflect.DeepEqual(p.Copies[len(p.Copies)-1], ConvertCopy{From: "apps/picked", To: "apps/picked"}) {
		t.Fatalf("copies %+v", p.Copies)
	}

	refuse := func(name string, apps []ConvertApp, picked []int64, contains string) {
		t.Helper()
		p := plan()
		err := PlanConvertApps(&p, src, dst, sites, apps, picked)
		if err == nil || !strings.Contains(err.Error(), contains) {
			t.Errorf("%s: err %v, want %q", name, err, contains)
		}
	}
	refuse("picked holds the addon", apps, []int64{14}, "main-app (node): its folder public_html is inside public_html")
	refuse("picked in public_html", []ConvertApp{{ID: 30, Name: "pa", Runtime: "node", Command: "x", Root: "public_html/app"}}, []int64{30}, "inside public_html")
	refuse("picked dot folder", []ConvertApp{{ID: 31, Name: "dl", Runtime: "node", Command: "x", Root: ".local/app"}}, []int64{31}, "its folder is .local/app")
	refuse("picked bin", []ConvertApp{{ID: 32, Name: "bn", Runtime: "node", Command: "x", Root: "bin/app"}}, []int64{32}, "its folder is bin/app")
	refuse("picked outside home", []ConvertApp{{ID: 33, Name: "oh", Runtime: "node", Command: "x", Root: "/srv/app"}}, []int64{33}, "not a plain folder")
	refuse("picked wordpress", []ConvertApp{{ID: 20, Name: "w", Runtime: "wordpress", Root: "blog"}}, []int64{20}, "only Node.js")
	refuse("unknown pick", apps, []int64{99}, "not an app of this account")
	refuse("domain app elsewhere", []ConvertApp{{ID: 21, Name: "wp2", Runtime: "wordpress", Domain: "addon.test", Root: "public_html/wp2"}}, nil, "outside the folders that move")
	refuse("queued", []ConvertApp{{ID: 22, Name: "q", Runtime: "node", Status: "queued", Root: "public_html/addon.test/q"}}, nil, "being deployed")
	refuse("old home in command", []ConvertApp{{ID: 23, Name: "abs", Runtime: "node", Command: "node /home/src/public_html/addon.test/a.js", Root: "public_html/addon.test/a"}}, nil, "names /home/src")
	webSites := []ConvertSite{{ID: 1, Domain: "src.test", Type: "main", Root: src + "/public_html"}, {ID: 2, Domain: "addon.test", Type: "addon", Root: src + "/web/addon.test"}}
	wp, err := PlanConvert(src, dst, 2, webSites)
	if err != nil {
		t.Fatal(err)
	}
	if err := PlanConvertApps(&wp, src, dst, webSites, []ConvertApp{{ID: 24, Name: "big", Runtime: "node", Command: "x", Root: "web"}}, []int64{24}); err == nil || !strings.Contains(err.Error(), "big (node): its folder web holds web/addon.test") {
		t.Errorf("picked holds a copy: %v", err)
	}
	refuse("two problems named", []ConvertApp{
		{ID: 25, Name: "one", Runtime: "node", Status: "queued", Root: "public_html/addon.test/one"},
		{ID: 26, Name: "two", Runtime: "node", Command: "node /home/src/x", Root: "public_html/addon.test/two"},
	}, nil, "one (node): it is being deployed or installed: wait for that job; two (node)")
	staying := append([]ConvertSite{}, sites...)
	staying = append(staying, ConvertSite{ID: 3, Domain: "docs.test", Type: "addon", Root: src + "/apps/picked/docs"})
	p = plan()
	if err := PlanConvertApps(&p, src, dst, staying, apps, []int64{11}); err == nil || !strings.Contains(err.Error(), "docs.test stays") {
		t.Errorf("staying site in picked folder: %v", err)
	}
}
