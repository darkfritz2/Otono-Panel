package api

// The standard pages (docs/WEB_SERVER.md): the administrator's for the whole server, and a
// reseller's own for their customers. The same
// functions serve both; owner is 0 for the administrator, else the reseller's id.

import (
	"fmt"
	"net/http"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/webpages"
	"otonopanel/v3/internal/worker"
)

// The administrator's routes, /api/server/web-pages.
func (s *Server) adminWebPageList(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	s.webPageList(w, r, 0)
}

func (s *Server) adminWebPagePreview(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	s.webPagePreview(w, r, 0)
}

func (s *Server) adminWebPageSave(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	s.webPageSave(w, r, 0)
}

func (s *Server) adminWebPageReset(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	s.webPageReset(w, r, 0)
}

// webPageReseller is the id of the signed-in reseller, the owner of their own pages.
func (s *Server) webPageReseller(w http.ResponseWriter, r *http.Request) (int64, bool) {
	reseller, err := s.resellerByUser(currentUser(r).ID)
	if err != nil || reseller.Status != "active" {
		writeError(w, 403, "forbidden", "Active reseller profile required")
		return 0, false
	}
	return reseller.ID, true
}

// A reseller's routes, /api/reseller/web-pages.
func (s *Server) resellerWebPageList(w http.ResponseWriter, r *http.Request) {
	if owner, ok := s.webPageReseller(w, r); ok {
		s.webPageList(w, r, owner)
	}
}

func (s *Server) resellerWebPagePreview(w http.ResponseWriter, r *http.Request) {
	if owner, ok := s.webPageReseller(w, r); ok {
		s.webPagePreview(w, r, owner)
	}
}

func (s *Server) resellerWebPageSave(w http.ResponseWriter, r *http.Request) {
	if owner, ok := s.webPageReseller(w, r); ok {
		s.webPageSave(w, r, owner)
	}
}

func (s *Server) resellerWebPageReset(w http.ResponseWriter, r *http.Request) {
	if owner, ok := s.webPageReseller(w, r); ok {
		s.webPageReset(w, r, owner)
	}
}

// webPageKinds are the pages an owner may set. The catch-all is the administrator's alone: it
// shares its address with webmail and phpMyAdmin, so its scripts could reach them.
func webPageKinds(owner int64) []string {
	if owner == 0 {
		return []string{webpages.NewSite, webpages.Suspended, webpages.CatchAll}
	}
	return []string{webpages.NewSite, webpages.Suspended}
}

// webPageKind checks the {kind} of the path.
func webPageKind(w http.ResponseWriter, owner int64, kind string) bool {
	for _, k := range webPageKinds(owner) {
		if k == kind {
			return true
		}
	}
	writeError(w, 404, "not_found", "Page not found")
	return false
}

// webPageList: GET /api/{server,reseller}/web-pages. Each page with the text it starts from.
func (s *Server) webPageList(w http.ResponseWriter, r *http.Request, owner int64) {
	pages := []map[string]any{}
	for _, kind := range webPageKinds(owner) {
		p, set, err := s.Store.WebPage(owner, kind)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		pages = append(pages, map[string]any{"kind": kind, "set": set, "content": p.Content, "contact": p.Contact, "standard": webpages.Standard(kind)})
	}
	var suspended int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM accounts WHERE status='suspended' AND (?=0 OR reseller_id=?)", owner, owner).Scan(&suspended); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"pages": pages, "suspendedAccounts": suspended, "maxBytes": webpages.MaxBytes})
}

// webPagePreview: POST .../web-pages/preview {kind, content, contact}. Answers the page as a
// visitor gets it; the UI shows it in a sandboxed frame without scripts.
func (s *Server) webPagePreview(w http.ResponseWriter, r *http.Request, owner int64) {
	var body struct {
		Kind string
		webpages.Page
	}
	if !decode(w, r, &body) || !webPageKind(w, owner, body.Kind) {
		return
	}
	if err := webpages.Validate(body.Page); err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"html": webpages.Render(body.Kind, body.Page, "example.com")})
}

// webPageSave: PUT .../web-pages/{kind} {content, contact, showNow}. showNow also puts a
// suspended page onto the sites of accounts that are suspended already, which rewrites the
// configs of those sites; without it only sites that show a page get the new text.
func (s *Server) webPageSave(w http.ResponseWriter, r *http.Request, owner int64) {
	kind := r.PathValue("kind")
	if !webPageKind(w, owner, kind) {
		return
	}
	var body struct {
		webpages.Page
		ShowNow bool
	}
	if !decode(w, r, &body) {
		return
	}
	if err := webpages.Validate(body.Page); err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	// The agent first: it refuses when an index.html that is not the panel's is in the way.
	if kind == webpages.CatchAll && !s.setCatchAll(w, body.Page) {
		return
	}
	if err := s.Store.SaveWebPage(owner, kind, body.Page); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	s.webPageChanged(w, r, owner, kind, "web.page.save", body.ShowNow)
}

// webPageReset: DELETE .../web-pages/{kind}. Back to what the server does without a page.
func (s *Server) webPageReset(w http.ResponseWriter, r *http.Request, owner int64) {
	kind := r.PathValue("kind")
	if !webPageKind(w, owner, kind) {
		return
	}
	if kind == webpages.CatchAll && !s.setCatchAll(w, nil) {
		return
	}
	if err := s.Store.DeleteWebPage(owner, kind); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	s.webPageChanged(w, r, owner, kind, "web.page.reset", false)
}

// webPageChanged records a change, queues the job that renews pages on show, and answers.
func (s *Server) webPageChanged(w http.ResponseWriter, r *http.Request, owner int64, kind, action string, showNow bool) {
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, action, "web_page", kind, map[string]any{"reseller": owner, "showNow": showNow, "ip": clientIP(r)})
	if kind == webpages.Suspended {
		mode := "files"
		if showNow {
			mode = "all"
		}
		if _, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('web.pages','queued',?)`, fmt.Sprintf(`{"mode":%q,"resellerId":%s}`, mode, security.Itoa(owner))); err != nil {
			writeError(w, 500, "internal_error", "The page is saved, but it was not sent to the sites: "+err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// setCatchAll writes (or with nil removes) the catch-all page on every server.
func (s *Server) setCatchAll(w http.ResponseWriter, page any) bool {
	const op = "web.pages"
	payload := map[string]any{"catchall": page}
	_, endpoint, err := worker.SettingServer(s.Store, op, op, payload)
	if err != nil {
		writeError(w, 409, "no_server", err.Error())
		return false
	}
	// Kept first, as in setting(): a server that is away gets it when it is back, and the Servers page says so.
	kept, undo, err := worker.KeepFirst(s.Store, op, op, payload)
	if err != nil {
		writeError(w, 500, "internal_error", "Not saved: the panel could not keep the page for its servers. "+err.Error())
		return false
	}
	if _, err := s.Agent.Call(endpoint, op, payload); err != nil {
		undo()
		writeError(w, 502, "agent_error", err.Error())
		return false
	}
	worker.SendKept(s.Store, s.Agent, op, op, kept)
	return true
}
