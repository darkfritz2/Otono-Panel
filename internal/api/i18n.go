package api

import (
	"bytes"
	"compress/gzip"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Interface translations. A locale is a JSON file {"name": "...", "messages": {"key":
// "text"}}: built-in ones are embedded from locales/, and an admin adds a language by
// dropping <code>.json into /etc/otono/locales (it wins over a built-in one of the
// same code). English is the source language: missing keys fall back to it in the UI.

//go:embed locales/*.json
var builtinLocales embed.FS

const localeDir = "/etc/otono/locales"
const maxLocaleBytes = 2 << 20

var localeCodeRE = regexp.MustCompile(`^[a-z]{2,3}(-[A-Z]{2})?$`)

type locale struct {
	Name     string            `json:"name"`
	Messages map[string]string `json:"messages"`
}

func parseLocale(raw []byte) (locale, error) {
	var l locale
	if len(raw) > maxLocaleBytes {
		return l, errors.New("locale file too large")
	}
	if err := json.Unmarshal(raw, &l); err != nil {
		return l, err
	}
	if strings.TrimSpace(l.Name) == "" || len(l.Name) > 64 {
		return l, errors.New("locale needs a name")
	}
	if l.Messages == nil {
		l.Messages = map[string]string{}
	}
	return l, nil
}

// adminLocale reads the file an admin added for this language.
func adminLocale(code string) (locale, bool) {
	// Public route: check the size before reading, so a huge file is never loaded.
	path := filepath.Join(localeDir, code+".json")
	if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Size() <= maxLocaleBytes {
		if raw, err := os.ReadFile(path); err == nil {
			if l, err := parseLocale(raw); err == nil {
				return l, true
			}
		}
	}
	return locale{}, false
}

// loadLocale reads one locale: the admin's file first, then the built-in one.
func loadLocale(code string) (locale, bool) {
	if !localeCodeRE.MatchString(code) {
		return locale{}, false
	}
	if l, ok := adminLocale(code); ok {
		return l, true
	}
	if raw, err := builtinLocales.ReadFile("locales/" + code + ".json"); err == nil {
		if l, err := parseLocale(raw); err == nil {
			return l, true
		}
	}
	return locale{}, false
}

type localeInfo struct {
	Code     string `json:"code"`
	Name     string `json:"name"`
	Messages int    `json:"messages"`
}

// builtinLocaleList is read once: the list is public and the files are over 30 MB together, too much to
// parse for every request. Only the names and counts are kept, not the texts.
var builtinLocaleList = sync.OnceValue(func() []localeInfo {
	list := []localeInfo{}
	entries, _ := builtinLocales.ReadDir("locales")
	for _, entry := range entries {
		code := strings.TrimSuffix(entry.Name(), ".json")
		raw, err := builtinLocales.ReadFile("locales/" + entry.Name())
		if err != nil {
			continue
		}
		if l, err := parseLocale(raw); err == nil {
			list = append(list, localeInfo{code, l.Name, len(l.Messages)})
		}
	}
	return list
})

func localeList() []localeInfo {
	byCode := map[string]localeInfo{}
	for _, info := range builtinLocaleList() {
		byCode[info.Code] = info
	}
	if entries, err := os.ReadDir(localeDir); err == nil {
		for _, entry := range entries {
			code, isJSON := strings.CutSuffix(entry.Name(), ".json")
			if !isJSON || !localeCodeRE.MatchString(code) {
				continue
			}
			if l, ok := adminLocale(code); ok {
				byCode[code] = localeInfo{code, l.Name, len(l.Messages)}
			}
		}
	}
	list := make([]localeInfo, 0, len(byCode))
	for _, info := range byCode {
		list = append(list, info)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Code < list[j].Code })
	return list
}

// listLocales is public: the sign-in page needs it before anyone signs in.
func (s *Server) listLocales(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"languages": localeList(), "default": "en"})
}

type zippedLocale struct {
	file string // the admin's file it was made with: time and size, "" without one
	body []byte
}

// zippedLocales keeps the compressed answer for each language: the route is public, and reading and
// compressing about 1 MB for every request would be a cheap way to keep the server busy.
var zippedLocales sync.Map

func localeAnswer(code string) ([]byte, bool) {
	file := ""
	if info, err := os.Stat(filepath.Join(localeDir, code+".json")); err == nil {
		file = fmt.Sprint(info.ModTime().UnixNano(), info.Size())
	}
	if kept, ok := zippedLocales.Load(code); ok && kept.(zippedLocale).file == file {
		return kept.(zippedLocale).body, true
	}
	l, ok := loadLocale(code)
	if !ok {
		return nil, false
	}
	var out bytes.Buffer
	writer := gzip.NewWriter(&out)
	_ = json.NewEncoder(writer).Encode(map[string]any{"code": code, "name": l.Name, "messages": l.Messages})
	_ = writer.Close()
	zippedLocales.Store(code, zippedLocale{file, out.Bytes()})
	return out.Bytes(), true
}

// getLocale is public like listLocales. It does not use writeJSON, which forbids the browser to keep the answer.
func (s *Server) getLocale(w http.ResponseWriter, r *http.Request) {
	if !publicLimit(w, r, "locale", localePerMinute, 0) {
		return
	}
	code := r.PathValue("code")
	if !localeCodeRE.MatchString(code) {
		writeError(w, 404, "not_found", "Unknown language")
		return
	}
	body, ok := localeAnswer(code)
	if !ok {
		writeError(w, 404, "not_found", "Unknown language")
		return
	}
	w.Header().Set("Vary", "Accept-Encoding")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "private, max-age=300")
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(body)
	} else if plain, err := gzip.NewReader(bytes.NewReader(body)); err == nil {
		_, _ = io.Copy(w, plain)
	}
}

func (s *Server) myLanguage(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		writeError(w, 401, "unauthorized", "Sign in required")
		return
	}
	if r.Method == http.MethodGet {
		language := "en"
		_ = s.Store.DB.QueryRow("SELECT language FROM users WHERE id=?", user.ID).Scan(&language)
		writeJSON(w, 200, map[string]any{"language": language})
		return
	}
	var body struct {
		Language string `json:"language"`
	}
	if !decode(w, r, &body) {
		return
	}
	if _, ok := loadLocale(body.Language); !ok {
		writeError(w, 400, "validation_failed", "Unknown language")
		return
	}
	if _, err := s.Store.DB.Exec("UPDATE users SET language=? WHERE id=?", body.Language, user.ID); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"language": body.Language})
}
