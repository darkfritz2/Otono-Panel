package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"otonopanel/v3/internal/store"
)

// The names the page knows are the names the server stores, or a pick is refused or not drawn.
func TestDesignsMatch(t *testing.T) {
	script, err := webFS.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)const DESIGNS = \{(.*?)\n\};`).FindSubmatch(script)
	if block == nil {
		t.Fatal("DESIGNS not found in app.js")
	}
	var names []string
	for _, m := range regexp.MustCompile(`(?m)^  (\w+): \[`).FindAllSubmatch(block[1], -1) {
		names = append(names, string(m[1]))
	}
	tweak, _ := store.TweakByKey("ui.design")
	if strings.Join(names, " ") != strings.Join(tweak.Options, " ") {
		t.Errorf("app.js has %v, the tweak %v", names, tweak.Options)
	}
}

// A name that is not a design never reaches the database (there is none here: it would panic).
func TestMyDesignRefusesUnknown(t *testing.T) {
	for _, body := range []string{`{"design":"neon"}`, `{"design":"\"><script>"}`, `{"design":"Otono"}`} {
		r := httptest.NewRequest("PUT", "/api/me/design", strings.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), userKey, store.User{ID: 1}))
		w := httptest.NewRecorder()
		(&Server{}).myDesign(w, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", body, w.Code)
		}
	}
}
