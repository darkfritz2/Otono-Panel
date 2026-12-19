package store

import "testing"

func TestFolderOf(t *testing.T) {
	folders := []WebFolder{{Domain: "a.test", Root: "public_html"}, {Domain: "b.test", Root: "public_html/b"}, {Domain: "c.test", Root: "c.test"}}
	for path, want := range map[string]string{
		"public_html": "a.test", "public_html/wp": "a.test", "public_html/b": "b.test", "public_html/b/shop": "b.test", "public_html/blog": "a.test",
		"c.test/x": "c.test", "public_html2": "", "mail": "", "": "",
	} {
		if f, ok := FolderOf(folders, path); f.Domain != want || ok != (want != "") {
			t.Errorf("%q: %q %v, want %q", path, f.Domain, ok, want)
		}
	}
}
