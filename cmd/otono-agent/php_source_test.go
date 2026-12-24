package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"otonopanel/v3/internal/layout"
	"otonopanel/v3/internal/phprt"
)

func TestPHPSourceFiles(t *testing.T) {
	// Go has no lookahead; grep -P uses the same library as the web servers.
	refused := func(name string, phpRuns bool) bool {
		cmd := exec.Command("grep", "-qP", phpSourceFiles(phpRuns))
		cmd.Stdin = strings.NewReader(name)
		return cmd.Run() == nil
	}
	for _, name := range []string{"/a.phtml", "/a.PHTML", "/a.php8", "/a.pht", "/a.phar", "/a.PHP", "/a.Php", "/a.php.phtml"} {
		if !refused(name, true) || !refused(name, false) {
			t.Errorf("%s would be sent as source", name)
		}
	}
	for _, name := range []string{"/a.html", "/php", "/a.phps.txt", "/a.php.jpg", "/graphtml"} {
		if refused(name, true) || refused(name, false) {
			t.Errorf("%s refused", name)
		}
	}
	if refused("/index.php", true) {
		t.Error("PHP refused on a site that runs it")
	}
	if !refused("/index.php", false) {
		t.Error("PHP source sent on a site without a PHP version")
	}

	rt := phprt.Runtime{Version: "8.3"}
	if none := lswsVhostPHP("u", nil, phpSiteOpts{}, "/home/u/tmp"); !strings.Contains(none, phpSourceFiles(false)) {
		t.Errorf("lsws without PHP:\n%s", none)
	}
	if !strings.Contains(lswsVhostPHP("u", &rt, phpSiteOpts{}, "/home/u/tmp"), phpSourceFiles(true)) {
		t.Error("lsws with PHP")
	}
}

func TestPHPSourceOLS(t *testing.T) {
	for _, version := range []string{"", "8.3"} {
		var rt *phprt.Runtime
		if version != "" {
			rt = &phprt.Runtime{Version: version, Handler: phprt.LSPHP}
		}
		conf := olsVhostConf(olsSite{Domain: "a.test", User: "nobody", Root: "/home/x/public_html", Safe: "a_test"}, rt)
		_, rule, found := strings.Cut(conf, `REQUEST_URI} \.(?`)
		if rule, _, _ = strings.Cut(rule, "\n"); !found {
			t.Fatalf("PHP %q: no rule:\n%s", version, conf)
		}
		rule = `\.(?` + rule
		if php := strings.Contains(conf, "fcgi:otono-refused phtml,pht,phar,php3,php4,php5,php6,php7,php8,php9,php\n"); php != (rt == nil) || php != strings.Contains(conf, "}index.php -f\n") {
			t.Errorf("PHP %q: handler or index wrong:\n%s", version, conf)
		}
		for path, refused := range map[string]bool{"/a.phtml": true, "/a.phtml/x": true, "/A.PHP": true, "/a.php8": true, "/": false, "/a.html": false,
			"/index.php": rt == nil, "/index.php/a/b": rt == nil} {
			cmd := exec.Command("grep", "-qP", rule)
			cmd.Stdin = strings.NewReader(path)
			if (cmd.Run() == nil) != refused {
				t.Errorf("PHP %q: %s refused = %v", version, path, !refused)
			}
		}
	}
}

func TestSiteRootsBelow(t *testing.T) {
	t.Setenv("OTONO_ETC", t.TempDir())
	dir, err := layout.Default().AccountDir("zzt")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, root := range map[string]string{"main.test": "/home/zzt/public_html", "shop.test": "/home/zzt/public_html/shop", "other.test": "/home/zzt/public_html2"} {
		if err := os.WriteFile(filepath.Join(dir, "site-"+name+".conf"), []byte("document_root="+root+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := siteRootsBelow("zzt", "/home/zzt/public_html"); !slices.Equal(got, []string{"/home/zzt/public_html/shop"}) {
		t.Errorf("got %v", got)
	}
}
