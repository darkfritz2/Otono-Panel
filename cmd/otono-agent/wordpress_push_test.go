package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestWordPressPushChecks(t *testing.T) {
	site := func(db, prefix, url string) wpPushSite {
		return wpPushSite{DB: db, Prefix: prefix, Keep: map[string]string{"siteurl": url}}
	}
	live := site("live", "wp_", "https://zz.test/")
	if err := wpPushCheck(site("copy", "wp_", "https://zz.test/staging"), live, true); err != nil {
		t.Error(err)
	}
	if err := wpPushCheck(site("copy", "x_", "https://zz.test/staging"), live, false); err != nil {
		t.Errorf("the prefix does not matter to the files: %v", err)
	}
	for want, from := range map[string]wpPushSite{
		"uses the database":     site("live", "wp_", "https://zz.test/staging"),
		"same address":          site("copy", "wp_", "https://zz.test"),
		"table prefixes":        site("copy", "x_", "https://zz.test/staging"),
		"could not be read":     site("copy", "wp_", ""),
		"uses the database of ": site("", "wp_", "https://zz.test/staging"),
	} {
		if err := wpPushCheck(from, live, true); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
	shop := site("live", "wp_", "https://zz.test")
	for _, name := range []string{"wp_options", "wp_posts", "wp_form_options", "wp_shop_posts"} {
		shop.Tables = append(shop.Tables, struct {
			Name  string `json:"name"`
			Bytes int64  `json:"bytes"`
		}{name, 1})
	}
	if other := shop.neighbour(); other != "" {
		t.Errorf("a plugin's tables taken for the site %q", other)
	}
	shop.Tables[2].Name = "wp_shop_options"
	copied := site("copy", "wp_", "https://zz.test/staging")
	if err := wpPushCheck(copied, shop, true); err == nil || !strings.Contains(err.Error(), "wp_shop_") {
		t.Errorf("a second site in the database: %v", err)
	}
	if err := wpPushCheck(copied, shop, false); err != nil {
		t.Errorf("files only, with a second site in the database: %v", err)
	}
	if text := wpPushDrops([]string{"wp_a"}, []string{"wp_a", "wp_b"}); strings.Contains(text, "wp_a") || !strings.Contains(text, "DROP TABLE IF EXISTS `wp_b`;") {
		t.Error(text)
	}
	for _, what := range []string{"", "all", "files; x"} {
		if _, err := wordpressPush(map[string]any{"what": what}); err == nil || !strings.Contains(err.Error(), "choose files") {
			t.Errorf("%q: %v", what, err)
		}
	}
	if wpURLFolder("https://zz.test") != "/" || wpURLFolder("https://zz.test/a/b") != "/a/b/" {
		t.Error("the folder of an address")
	}
}

func TestWordPressPushHtaccess(t *testing.T) {
	const own = "# BEGIN OTONO IP BLOCK\nlive\n# END OTONO IP BLOCK\n"
	got, err := wpPushHtaccess("a\n# BEGIN OTONO DIRECTORY PRIVACY\nRequire valid-user\n# END OTONO DIRECTORY PRIVACY\nb\n", "old\n"+own)
	if err != nil || got != "a\nb\n"+own {
		t.Errorf("%q %v", got, err)
	}
	if _, err := wpPushHtaccess("a\n# BEGIN OTONO HOTLINK\nb\n", ""); err == nil {
		t.Error("a block without its end is taken")
	}
}

// TestWordPressPushFiles runs the real commands of a push of files, and its restore, on a copy that
// is inside the live site.
func TestWordPressPushFiles(t *testing.T) {
	if !fileExists("/usr/bin/rsync") {
		t.Skip("no rsync here")
	}
	home := t.TempDir()
	live, from, safe := home+"/live", home+"/live/staging", home+"/safe"
	write := func(file, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(file), 0750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0640); err != nil {
			t.Fatal(err)
		}
	}
	for file, text := range map[string]string{
		"/index.php": "old", "/wp-config.php": "live", "/wp-admin/a.php": "same", "/wp-admin/gone.php": "live",
		"/shop/index.php": "another site", "/wp-content/object-cache.php": "live", "/wp-content/other/keep.txt": "live",
		"/wp-content/plugins/gone/sub/x.php": "live", "/wp-content/plugins/both/x y.php": "old",
		"/wp-content/uploads/own.jpg": "live", "/wp-content/uploads/both.jpg": "old",
	} {
		write(live+file, text)
	}
	for file, text := range map[string]string{
		"/index.php": "newer", "/wp-config.php": "copy", "/wp-admin/a.php": "changed", "/#new.php": "copy", "/-new.php": "copy",
		"/shop/index.php": "an old copy of another site", "/wp-content/object-cache.php": "copy",
		"/wp-content/plugins/both/x y.php": "newer", "/wp-content/plugins/fresh/é/x.php": "copy",
		"/wp-content/uploads/both.jpg": "newer", "/wp-content/uploads/2026/new.jpg": "copy", "/wp-content/mu-plugins/m.php": "copy",
	} {
		write(from+file, text)
	}
	tree := func() string {
		t.Helper()
		out, err := exec.Command("/bin/bash", "-c", `cd "$1" && find . -path ./staging -prune -o -type d -print -o -type f -print -exec cat {} \; -exec echo \; | sort`, "bash", live).CombinedOutput()
		if err != nil {
			t.Fatalf("%s", out)
		}
		return string(out)
	}
	run := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%q: %v: %s", args, err, out)
		}
		return string(out)
	}
	before := tree()
	parts := wpPushParts(map[string]string{}, "wp-content/uploads")
	var plan wpPushPlan
	there := func(n int) bool { _, err := os.Stat(filepath.Join(from, parts[n].dir)); return err == nil }
	for n := range parts {
		if there(n) {
			plan.read(parts[n].dir, run("", wpPushRsync(parts, n, from, live, true)...))
		}
	}
	if tree() != before {
		t.Fatal("the dry run changed the live site")
	}
	for _, name := range []string{"./index.php", "./wp-admin/a.php", "./wp-admin/gone.php", "./wp-content/plugins/gone/sub/x.php", "./wp-content/uploads/both.jpg"} {
		if !slices.Contains(plan.changed, name) {
			t.Errorf("%s is not in the safety copy: %q", name, plan.changed)
		}
	}
	if !slices.Contains(plan.added, "./#new.php") || !slices.Contains(plan.addedDirs, "./wp-content/mu-plugins") {
		t.Errorf("added: %q %q", plan.added, plan.addedDirs)
	}
	for name, names := range map[string][]string{"changed": plan.changed, "added": plan.added, "added-dirs": plan.addedDirs} {
		write(safe+"/"+name, strings.Join(append(names, ""), "\x00"))
	}
	if err := os.MkdirAll(safe+"/files", 0755); err != nil {
		t.Fatal(err)
	}
	run("", "/usr/bin/rsync", "-a", "--from0", "--files-from="+safe+"/changed", live+"/", safe+"/files/")
	for n := range parts {
		if there(n) {
			run("", wpPushRsync(parts, n, from, live, false)...)
		}
	}
	run("", "/bin/bash", "-c", wpPushReadable, "bash", safe, live)
	for file, want := range map[string]string{
		"/index.php": "newer", "/wp-config.php": "live", "/wp-admin/a.php": "changed", "/wp-admin/gone.php": "", "/-new.php": "copy",
		"/shop/index.php": "another site", "/wp-content/object-cache.php": "live", "/wp-content/other/keep.txt": "live",
		"/wp-content/plugins/gone/sub/x.php": "", "/wp-content/plugins/both/x y.php": "newer", "/wp-content/plugins/fresh/é/x.php": "copy",
		"/wp-content/uploads/own.jpg": "live", "/wp-content/uploads/both.jpg": "newer", "/wp-content/mu-plugins/m.php": "copy", "/staging/index.php": "newer",
	} {
		if raw, _ := os.ReadFile(live + file); string(raw) != want {
			t.Errorf("%s holds %q, want %q", file, raw, want)
		}
	}
	if info, err := os.Stat(live + "/-new.php"); err != nil || info.Mode().Perm() != 0644 {
		t.Errorf("the web server cannot read a new file: %v", info.Mode())
	}
	if info, _ := os.Stat(live + "/wp-config.php"); info.Mode().Perm() != 0640 {
		t.Errorf("wp-config.php has mode %v", info.Mode())
	}
	run("", "/bin/bash", "-c", wpPushRestore, "bash", safe, live)
	if after := tree(); after != before {
		t.Errorf("after the restore:\n%s\nbefore:\n%s", after, before)
	}

	// Nothing to do: empty lists are fine.
	for _, name := range []string{"changed", "added", "added-dirs"} {
		write(safe+"/"+name, "")
	}
	run("", "/bin/bash", "-c", wpPushRestore, "bash", safe, live)
}

func TestWordPressPushLinks(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(dir+"/site/a", 0755)
	links := func() string {
		out, err := exec.Command("/bin/bash", "-c", wpPushLinks, "bash", dir+"/site", dir+"/site/a").CombinedOutput()
		if err != nil {
			t.Fatalf("%v %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	_ = os.Symlink("../b", dir+"/site/a/fine")
	if out := links(); out != "" {
		t.Errorf("a link within the site: %s", out)
	}
	for _, target := range []string{"../../out", dir + "/site/b"} {
		_ = os.Symlink(target, dir+"/site/a/bad")
		if out := links(); out != dir+"/site/a/bad" {
			t.Errorf("%s: %q", target, out)
		}
		_ = os.Remove(dir + "/site/a/bad")
	}
	_ = os.Symlink("/etc/passwd", dir+"/site/a/deep")
	_ = os.Symlink("/etc/passwd", dir+"/site/top")
	out, _ := exec.Command("/bin/bash", "-c", wpPushLinks, "bash", dir+"/site", dir+"/site", "1").CombinedOutput()
	if strings.TrimSpace(string(out)) != dir+"/site/top" {
		t.Errorf("the site's own folder: %s", out)
	}
}
