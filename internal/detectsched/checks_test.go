package detectsched

import "testing"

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
