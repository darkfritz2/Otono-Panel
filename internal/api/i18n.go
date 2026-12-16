package api

import (
	"embed"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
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

// loadLocale reads one locale: the admin's file first, then the built-in one.
func loadLocale(code string) (locale, bool) {
	if !localeCodeRE.MatchString(code) {
		return locale{}, false
	}
	// Public route: check the size before reading, so a huge file is never loaded.
	path := filepath.Join(localeDir, code+".json")
	if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Size() <= maxLocaleBytes {
		if raw, err := os.ReadFile(path); err == nil {
			if l, err := parseLocale(raw); err == nil {
				return l, true
			}
		}
	}
	if raw, err := builtinLocales.ReadFile("locales/" + code + ".json"); err == nil {
		if l, err := parseLocale(raw); err == nil {
			return l, true
		}
	}
	return locale{}, false
}

func localeCodes() []string {
	seen := map[string]bool{}
	if entries, err := builtinLocales.ReadDir("locales"); err == nil {
		for _, entry := range entries {
			seen[strings.TrimSuffix(entry.Name(), ".json")] = true
		}
	}
	if entries, err := os.ReadDir(localeDir); err == nil {
		for _, entry := range entries {
			if code := strings.TrimSuffix(entry.Name(), ".json"); strings.HasSuffix(entry.Name(), ".json") && localeCodeRE.MatchString(code) {
				seen[code] = true
			}
		}
	}
	codes := []string{}
	for code := range seen {
		if _, ok := loadLocale(code); ok {
			codes = append(codes, code)
		}
	}
	sort.Strings(codes)
	return codes
}

// listLocales is public: the sign-in page needs it before anyone signs in.
func (s *Server) listLocales(w http.ResponseWriter, r *http.Request) {
	items := []map[string]any{}
	for _, code := range localeCodes() {
		l, _ := loadLocale(code)
		items = append(items, map[string]any{"code": code, "name": l.Name, "messages": len(l.Messages)})
	}
	writeJSON(w, 200, map[string]any{"languages": items, "default": "en"})
}

func (s *Server) getLocale(w http.ResponseWriter, r *http.Request) {
	code := r.PathValue("code")
	l, ok := loadLocale(code)
	if !ok {
		writeError(w, 404, "not_found", "Unknown language")
		return
	}
	w.Header().Set("Cache-Control", "private, max-age=300")
	writeJSON(w, 200, map[string]any{"code": code, "name": l.Name, "messages": l.Messages})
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
