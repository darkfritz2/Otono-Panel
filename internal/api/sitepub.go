package api

import (
	"bytes"
	"embed"
	"encoding/base64"
	"html/template"
	"net/http"
	"net/mail"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Site Publisher: a one-page starter site from one of Otono Panel's own templates,
// written as the site's index.html. Every field is HTML-escaped by html/template.

//go:embed sitepub/*.html
var sitePubFS embed.FS

var sitePubTemplates = map[string]string{
	"simple":      "Simple page: name, tagline, a paragraph and contact details",
	"business":    "Business card: banner header, description and a contact footer",
	"coming-soon": "Coming soon: a full-screen holding page",
}

type sitePubFields struct {
	Title   string `json:"title"`
	Tagline string `json:"tagline"`
	About   string `json:"about"`
	Email   string `json:"email"`
	Phone   string `json:"phone"`
}

func (s *Server) sitePublisherTemplates(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.accountScope(w, r, "file_manager"); !ok {
		return
	}
	items := []map[string]any{}
	for id, description := range sitePubTemplates {
		items = append(items, map[string]any{"id": id, "description": description})
	}
	sort.Slice(items, func(i, j int) bool { return items[i]["id"].(string) < items[j]["id"].(string) })
	writeJSON(w, 200, map[string]any{"templates": items})
}

// sitePublish renders a template into the site's document root. An existing index page
// is only replaced with overwrite: true.
func (s *Server) sitePublish(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "file_manager")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid site")
		return
	}
	if !s.ownedRow(w, scope, ownerSite, id) {
		return
	}
	var body struct {
		Template  string        `json:"template"`
		Fields    sitePubFields `json:"fields"`
		Overwrite bool          `json:"overwrite"`
	}
	if !decode(w, r, &body) {
		return
	}
	if _, known := sitePubTemplates[body.Template]; !known {
		writeError(w, 400, "validation_failed", "Unknown template")
		return
	}
	f := body.Fields
	for _, field := range []*string{&f.Title, &f.Tagline, &f.About, &f.Email, &f.Phone} {
		*field = strings.TrimSpace(*field)
	}
	if f.Title == "" || len(f.Title) > 120 || len(f.Tagline) > 200 || len(f.About) > 4000 || len(f.Phone) > 40 {
		writeError(w, 400, "validation_failed", "A title is required; fields are too long")
		return
	}
	if f.Email != "" {
		if addr, err := mail.ParseAddress(f.Email); err != nil || addr.Address != f.Email {
			writeError(w, 400, "validation_failed", "Invalid email address")
			return
		}
	}
	var accountID int64
	var root, home, engine string
	if err := s.Store.DB.QueryRow("SELECT s.account_id,s.document_root,a.home_dir,s.engine FROM sites s JOIN accounts a ON a.id=s.account_id WHERE s.id=?", id).Scan(&accountID, &root, &home, &engine); err != nil {
		writeError(w, 404, "not_found", "Site not found")
		return
	}
	home, root = filepath.Clean(home), filepath.Clean(root)
	if !strings.HasPrefix(root, home+"/") {
		writeError(w, 409, "invalid_site", "Document root is outside the account home")
		return
	}
	rel := strings.TrimPrefix(root, home+"/")
	if !body.Overwrite {
		listing, err := s.fileAgent(accountID, "file.list", rel, nil)
		if err != nil {
			writeError(w, 502, "agent_error", err.Error())
			return
		}
		items, _ := listing["items"].([]any)
		for _, raw := range items {
			item, _ := raw.(map[string]any)
			if name, _ := item["name"].(string); name == "index.html" || name == "index.htm" || name == "index.php" {
				writeError(w, 409, "exists", "The site already has "+name+"; send overwrite to replace index.html")
				return
			}
		}
	}
	tmpl, err := template.ParseFS(sitePubFS, "sitepub/"+body.Template+".html")
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	var page bytes.Buffer
	if err := tmpl.Execute(&page, f); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	content := base64.StdEncoding.EncodeToString(page.Bytes())
	if _, err := s.fileAgent(accountID, "file.write", rel+"/index.html", map[string]any{"content": content}); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "site.publish", "site", strconv.FormatInt(id, 10), map[string]any{"template": body.Template, "overwrite": body.Overwrite})
	note := ""
	if body.Overwrite {
		note = "An existing index.php still takes precedence over index.html on most setups; remove or rename it to show the new page."
	}
	writeJSON(w, 200, map[string]any{"written": rel + "/index.html", "template": body.Template, "note": note})
}
