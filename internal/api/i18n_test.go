package api

import (
	"strings"
	"testing"
)

// Every built-in language has the common texts (German's list), so a new one is added to all of them.
// Romanian has nearly every text of the interface on top of these.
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
