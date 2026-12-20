package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"otonopanel/v3/internal/phprt"
)

func TestLSCacheLines(t *testing.T) {
	const dir = "/var/cache/otono-lscache/a_test"
	for _, c := range []struct {
		stack, dir string
		want, not  []string
	}{
		{"lsws", dir, []string{"<IfModule LiteSpeed>", "CacheRoot " + dir + "\n", "CacheEngine on\n"}, []string{"off"}},
		{"lsws", "", []string{"<IfModule LiteSpeed>", "CacheEngine off\n"}, []string{"CacheRoot", " on\n"}},
		{"openlitespeed", dir, []string{"module cache {", "ls_enabled              1\n", "storagePath             " + dir + "\n", "enableCache             0\n"}, nil},
		{"openlitespeed", "", []string{"module cache {", "ls_enabled              0\n"}, []string{"storagePath"}},
	} {
		got := lscacheLines(c.stack, c.dir)
		for _, want := range c.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s %q: missing %q in\n%s", c.stack, c.dir, want, got)
			}
		}
		for _, not := range c.not {
			if strings.Contains(got, not) {
				t.Errorf("%s %q: has %q in\n%s", c.stack, c.dir, not, got)
			}
		}
	}
	for _, stack := range []string{"apache", "nginx_apache"} { // their site configs stay as they were
		if got := lscacheLines(stack, dir); got != "" || lscacheStack(stack) {
			t.Errorf("%s: %q", stack, got)
		}
	}
}

// The block reaches the vhost of a site with and without PHP, and of an app.
func TestLSCacheInVhosts(t *testing.T) {
	block := lscacheLines("openlitespeed", "/var/cache/otono-lscache/a_test")
	rt, err := phprt.Get("8.3", phprt.LSPHP)
	if err != nil {
		t.Fatal(err)
	}
	site := olsSite{Domain: "a.test", User: "nobody", Root: "/home/x/public_html", Safe: "a_test", Cache: block}
	for name, conf := range map[string]string{"PHP": olsVhostConf(site, &rt), "no PHP": olsVhostConf(site, nil)} {
		if strings.Count(conf, block) != 1 {
			t.Errorf("%s: cache block missing or twice:\n%s", name, conf)
		}
	}
	site.AppPort, site.Cache = 31001, lscacheLines("openlitespeed", "")
	if conf := olsVhostConf(site, nil); !strings.Contains(conf, site.Cache) {
		t.Errorf("app site without the off block:\n%s", conf)
	}
	lines := lscacheLines("lsws", "/var/cache/otono-lscache/a_test")
	vhost, err := apacheSiteVhost("a.test", "/home/x/public_html", "a_test", "", lswsVhostPHP("x", nil, phpSiteOpts{}, "/home/x/tmp")+lines, "SecRuleEngine Off", "", true)
	if err != nil || !strings.Contains(vhost, lines) {
		t.Errorf("Enterprise vhost: %v\n%s", err, vhost)
	}
}

func TestLSCacheOwner(t *testing.T) {
	ols := "serverName                \nuser                      nobody\ngroup                     web-group\n\nextprocessor lsphp {\n  extUser                 other\n}\n"
	if u, g, err := lscacheOwner("openlitespeed", ols); err != nil || u != "nobody" || g != "web-group" {
		t.Errorf("OpenLiteSpeed: %q %q %v", u, g, err)
	}
	xml := "<httpServerConfig>\n  <user>nobody</user>\n  <group>nobody</group>\n  <extUser>x</extUser>\n</httpServerConfig>"
	if u, g, err := lscacheOwner("lsws", xml); err != nil || u != "nobody" || g != "nobody" {
		t.Errorf("Enterprise: %q %q %v", u, g, err)
	}
	for _, bad := range []string{"", "user root\ngroup nobody\n", "user nobody\ngroup root\n", "user ../x\ngroup nobody\n", "user nobody\n"} {
		if u, g, err := lscacheOwner("openlitespeed", bad); err == nil {
			t.Errorf("%q accepted: %q %q", bad, u, g)
		}
	}
}

func TestOLSCacheModule(t *testing.T) {
	for _, c := range []struct {
		config      string
		present, on bool
	}{
		{"user nobody\n\nmodule cache {\n  ls_enabled          1\n  checkPublicCache    1\n}\n", true, true},
		{"module cache {\n  checkPublicCache    1\n}\n", true, true},
		{"module cache {\n  ls_enabled          0\n}\nmodule other {\n  ls_enabled  1\n}\n", true, false},
		{"module other {\n  ls_enabled          1\n}\n", false, false},
		{"#module cache {\n#}\n", false, false},
	} {
		if present, on := olsCacheModule(c.config); present != c.present || on != c.on {
			t.Errorf("%q: present %v on %v", c.config, present, on)
		}
	}
}

func lscacheTestRoot(t *testing.T) string {
	t.Helper()
	old := lscacheRoot
	lscacheRoot = filepath.Join(t.TempDir(), "cache")
	t.Cleanup(func() { lscacheRoot = old })
	return lscacheRoot
}

func writeTestFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestLSCacheMakeDir(t *testing.T) {
	root := lscacheTestRoot(t)
	uid, gid := os.Getuid(), os.Getgid()
	if uid != 0 {
		t.Skip("needs root")
	}
	dir, err := lscacheDir("a.test")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // again on a folder that exists
		if err := lscacheMakeDir(dir, uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	for path, want := range map[string]os.FileMode{root: 0710 | os.ModeDir, dir: 0770 | os.ModeSetgid | os.ModeDir} {
		if info, err := os.Stat(path); err != nil || info.Mode() != want {
			t.Errorf("%s: %v, want %v (%v)", path, info.Mode(), want, err)
		}
	}
	link, _ := lscacheDir("link.test")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if err := lscacheMakeDir(link, uid, gid); err == nil {
		t.Error("a symlink was taken as the cache folder")
	}
}

func TestLSCacheEmpty(t *testing.T) {
	root := lscacheTestRoot(t)
	outside := filepath.Join(t.TempDir(), "keep")
	writeTestFile(t, outside)
	a, b := filepath.Join(root, "a_test"), filepath.Join(root, "b_test")
	for _, path := range []string{a + "/0/1/page", a + "/priv/2/page", a + "/.cacheman.shm", b + "/0/page"} {
		writeTestFile(t, path)
	}
	for link, target := range map[string]string{a + "/0/file": outside, a + "/0/dir": filepath.Dir(outside), root + "/c_test": filepath.Dir(outside)} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	n, err := lscacheEmpty("a.test")
	if err != nil || n != 4 { // two pages and the two links themselves
		t.Errorf("%d removed, %v", n, err)
	}
	for path, want := range map[string]bool{
		outside: true, a + "/0/1": true, a + "/.cacheman.shm": true, b + "/0/page": true,
		a + "/0/1/page": false, a + "/priv/2/page": false, a + "/0/file": false, a + "/0/dir": false,
	} {
		if _, err := os.Lstat(path); (err == nil) != want {
			t.Errorf("%s: there %v, want %v", path, err == nil, want)
		}
	}
	if _, err := lscacheEmpty("c.test"); err == nil {
		t.Error("a symlink in place of the folder was accepted")
	}
	if n, err := lscacheEmpty("none.test"); n != 0 || err != nil {
		t.Errorf("no folder: %d %v", n, err)
	}

	// The operation: every site, and the refusals.
	result, err := lscacheOp(map[string]any{"action": "purge", "all": true})
	if err != nil || result["files"] != 1 || !fileExists(outside) {
		t.Errorf("all: %v %v", result, err)
	}
	for _, bad := range []string{"../a.test", "a_test", "a.test/..", "", "/etc"} {
		if _, err := lscacheOp(map[string]any{"action": "purge", "domains": []any{bad}}); err == nil {
			t.Errorf("%q accepted", bad)
		}
		if err := lscacheRemove(bad); err == nil {
			t.Errorf("remove %q accepted", bad)
		}
	}

	if err := lscacheRemove("c.test"); err != nil || !fileExists(outside) { // the link goes, not its target
		t.Errorf("remove of a link: %v", err)
	}
	if err := lscacheRemove("a.test"); err != nil || fileExists(a) || !fileExists(b) {
		t.Errorf("remove: %v", err)
	}
}
