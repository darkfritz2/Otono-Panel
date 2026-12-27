package api

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"otonopanel/v3/internal/store"
)

var localeValueRE = regexp.MustCompile(`\{+\w+\}+`)

// localeValues returns the {name} placeholders of a text, sorted. {{name}} is not one: web/i18n.js.
func localeValues(text string) []string {
	names := localeValueRE.FindAllString(text, -1)
	names = slices.DeleteFunc(names, func(name string) bool { return strings.HasPrefix(name, "{{") || strings.HasSuffix(name, "}}") })
	slices.Sort(names)
	return names
}

// Every built-in language has the same texts: all of German's, and none that Romanian lacks. A new
// text is added to every file. A translation keeps the placeholders of the English text: the page shows
// a changed one as it is written.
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
			if !slices.Equal(localeValues(key), localeValues(text)) {
				t.Errorf("%s: %q = %q has other placeholders", code, key, text)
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

// The sign-in page reads the languages before anyone signs in: these two routes answer without a session,
// with the locale files and nothing else.
func TestLocalesWithoutSession(t *testing.T) {
	handler := (&Server{Store: &store.Store{}}).Handler()
	get := func(method, path string) (int, map[string]json.RawMessage) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		var body map[string]json.RawMessage
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body
	}
	for path, fields := range map[string][]string{"/api/i18n": {"default", "languages"}, "/api/i18n/ro": {"code", "messages", "name"}} {
		code, body := get("GET", path)
		names := []string{}
		for name := range body {
			names = append(names, name)
		}
		slices.Sort(names)
		if code != 200 || !slices.Equal(names, fields) {
			t.Errorf("%s: %d with %v, want 200 with %v", path, code, names, fields)
		}
	}
	for _, path := range []string{"/api/i18n/xx", "/api/i18n/ro.json", "/api/i18n/..%2Fro", "/api/i18n/%2Fetc%2Fotono%2Fv3"} {
		if code, _ := get("GET", path); code != 404 {
			t.Errorf("%s: %d, want 404", path, code)
		}
	}
	for _, request := range [][2]string{{"GET", "/api/me/language"}, {"PUT", "/api/me/language"}, {"POST", "/api/i18n"}, {"GET", "/api/i18nx"}} {
		if code, _ := get(request[0], request[1]); code != 401 {
			t.Errorf("%s %s: %d, want 401", request[0], request[1], code)
		}
	}
}

// Browsers get a language compressed and may keep it for a while; the second answer is the kept one.
func TestLocaleCompressed(t *testing.T) {
	handler := (&Server{Store: &store.Store{}}).Handler()
	get := func(encoding string) *httptest.ResponseRecorder {
		w, r := httptest.NewRecorder(), httptest.NewRequest("GET", "/api/i18n/ro", nil)
		r.Header.Set("Accept-Encoding", encoding)
		handler.ServeHTTP(w, r)
		return w
	}
	plain := get("").Body.String()
	for range 2 {
		w := get("gzip, br")
		zip, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(zip)
		if err != nil || string(raw) != plain || w.Header().Get("Content-Encoding") != "gzip" || w.Header().Get("Cache-Control") != "private, max-age=300" {
			t.Errorf("not the same texts (%d and %d bytes, %v), or wrong headers: %v", len(raw), len(plain), err, w.Header())
		}
	}
	if w := get(""); w.Header().Get("Content-Encoding") != "" || w.Header().Get("Vary") != "Accept-Encoding" {
		t.Errorf("headers without compression: %v", w.Header())
	}
}
