package detectsched

import (
	"strings"
	"testing"
)

func TestWebshellFile(t *testing.T) {
	for path, want := range map[string]string{
		"/wp-content/uploads/x.php":       "/wp-content/uploads/x.php",
		"/wp-content/uploads/x.php/extra": "/wp-content/uploads/x.php",
		"/uploads/../wp-config.php":       "",
		"/uploads/%2e%2e/x.php":           "",
		"/uploads/x.jpg":                  "",
		"/uploads//x.php":                 "",
		"/images/a\x00.php":               "",
	} {
		if got := webshellFile(path); got != want {
			t.Errorf("webshellFile(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestTruncate(t *testing.T) {
	if got := Truncate("aé", 2); got != "a" {
		t.Errorf("Truncate = %q", got)
	}
	if got := Truncate("abc", 5); got != "abc" {
		t.Errorf("Truncate = %q", got)
	}
}

func TestDiffPlugin(t *testing.T) {
	base := map[string]string{"a.php": "1", "b.php": "2", "gone.php": "3"}
	now := map[string]string{"a.php": "1", "b.php": "9", "new.php": "4", "inc/x.php": "5"}
	changed, added := diffPlugin(base, now)
	if len(changed) != 1 || changed[0] != "b.php" {
		t.Errorf("changed = %v", changed)
	}
	if len(added) != 2 || added[0] != "inc/x.php" || added[1] != "new.php" {
		t.Errorf("added = %v", added) // sorted; a deleted file is not reported
	}
	if c, a := diffPlugin(base, base); len(c)+len(a) != 0 {
		t.Errorf("same files must give nothing: %v %v", c, a)
	}
}

func TestPluginScopeAndDir(t *testing.T) {
	dir := "/home/u/public_html/wp-content/plugins/" + strings.Repeat("x", 100)
	s1, s2 := PluginScope(7, dir), PluginScope(8, dir)
	if len(s1) > 191 || s1 == s2 || PluginScope(7, dir+"y") == s1 {
		t.Errorf("scopes %q %q", s1, s2)
	}
	root, slug, ok := splitPluginDir("/home/u/public_html/wp-content/plugins/pro-forms")
	if !ok || root != "/home/u/public_html" || slug != "pro-forms" {
		t.Errorf("split = %q %q %v", root, slug, ok)
	}
	for _, bad := range []string{"/home/u/wp-content/plugins/a/b", "wp-content/plugins/a", "/home/u/plugins/a"} {
		if _, _, ok := splitPluginDir(bad); ok {
			t.Errorf("splitPluginDir(%q) accepted", bad)
		}
	}
	if !strings.Contains(pluginBaseline{Source: "first-seen", At: "t"}.label(), "trust on first use") {
		t.Error("a first-seen baseline must say so")
	}
	if !pluginVersionRE.MatchString("2.1.0-PRO") || pluginVersionRE.MatchString("1.0\n") {
		t.Error("pluginVersionRE")
	}
}

func TestDigestOf(t *testing.T) {
	a := map[string]string{"a.php": "1", "b.php": "2"}
	if digestOf(a) != digestOf(map[string]string{"b.php": "2", "a.php": "1"}) {
		t.Error("digest must not depend on map order")
	}
	if digestOf(a) == digestOf(map[string]string{"a.php": "1", "b.php": "3"}) || digestOf(a) == digestOf(map[string]string{"a.php": "1"}) {
		t.Error("a changed or missing file must change the digest")
	}
}
