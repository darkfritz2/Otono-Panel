package api

import (
	"strings"
	"testing"
)

// Every built-in language has the same texts: all of German's, and none that Romanian lacks. A new
// text is added to every file.
func TestBuiltinLocales(t *testing.T) {
	entries, err := builtinLocales.ReadDir("locales")
	if err != nil || len(entries) < 40 {
		t.Fatalf("%d languages, %v", len(entries), err)
	}
	read := func(code string) locale {
		raw, err := builtinLocales.ReadFile("locales/" + code + ".json")
		if err != nil || !localeCodeRE.MatchString(code) {
			t.Fatalf("%s: %v", code, err)
		}
		l, err := parseLocale(raw)
		if err != nil {
			t.Fatalf("%s: %v", code, err)
		}
		return l
	}
	want, all, names := read("de").Messages, read("ro").Messages, map[string]string{}
	for _, entry := range entries {
		code := strings.TrimSuffix(entry.Name(), ".json")
		l := read(code)
		if other := names[l.Name]; other != "" {
			t.Errorf("%s and %s have the same name", code, other)
		}
		names[l.Name] = code
		if code == "en" {
			continue
		}
		for key := range want {
			if strings.TrimSpace(l.Messages[key]) == "" {
				t.Errorf("%s: no text for %q", code, key)
			}
		}
		for key, text := range l.Messages {
			if all[key] == "" || strings.ContainsAny(text, "<>") {
				t.Errorf("%s: %q = %q is not in ro.json, or holds markup", code, key, text)
			}
		}
	}
}

// The list is public, so a request must not parse the built-in files again.
func TestLocaleListIsCheap(t *testing.T) {
	entries, _ := builtinLocales.ReadDir("locales")
	list := localeList()
	if len(list) < len(entries) {
		t.Fatalf("%d of %d languages listed", len(list), len(entries))
	}
	for i, info := range list {
		if info.Name == "" || (info.Code != "en" && info.Messages == 0) || (i > 0 && list[i-1].Code >= info.Code) {
			t.Errorf("wrong entry %+v", info)
		}
	}
	// Parsing all files takes hundreds of thousands of allocations; an admin's own files add some.
	if n := testing.AllocsPerRun(5, func() { localeList() }); n > 50000 {
		t.Errorf("%.0f allocations for one list", n)
	}
}
