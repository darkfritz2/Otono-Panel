package api

// Per-site web settings: MIME types and Apache handlers, compression, custom error pages.
// The settings are stored on the site and rendered by site.apply; error pages are files
// in <document root>/otono-errors/, written through the agent's file operations.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"otonopanel/v3/internal/security"
)

var (
	webExtRE      = regexp.MustCompile(`^[a-z0-9]{1,15}$`)
	webMimeRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,63}$`)
	webPHPExtRE   = regexp.MustCompile(`^(php[0-9]?|phtml|phar|pht|phps)$`)
	webHandlers   = map[string]bool{"default-handler": true, "server-parsed": true, "send-as-is": true, "type-map": true}
	webErrorCodes = map[int]bool{400: true, 401: true, 403: true, 404: true, 500: true, 502: true, 503: true, 504: true}
)

type webExtItem struct {
	Ext     string `json:"ext"`
	Type    string `json:"type,omitempty"`
	Handler string `json:"handler,omitempty"`
}

// webSite loads the site a settings request acts on.
func (s *Server) webSite(w http.ResponseWriter, r *http.Request, feature string) (accountID, siteID int64, engine string, ok bool) {
	accountID, ok = s.scopedAccount(w, r, feature)
	if !ok {
		return 0, 0, "", false
	}
	siteID, ok = parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid site")
		return 0, 0, "", false
	}
	var redirect string
	if err := s.Store.DB.QueryRow("SELECT engine,COALESCE(redirect_to,'') FROM sites WHERE id=? AND account_id=? AND status<>'terminated'", siteID, accountID).Scan(&engine, &redirect); err != nil {
		writeError(w, 404, "not_found", "Site not found")
		return 0, 0, "", false
	}
	if redirect != "" {
		writeError(w, 409, "not_available", "This site is a redirect")
		return 0, 0, "", false
	}
	return accountID, siteID, engine, true
}

// queueSiteApply queues one site.apply, or returns the one already waiting: repeated
// saves must not flood the shared queue with reloads.
func (s *Server) queueSiteApply(siteID int64) int64 {
	payload := fmt.Sprintf(`{"siteId":%d}`, siteID)
	var id int64
	if s.Store.DB.QueryRow(`SELECT id FROM jobs WHERE type='site.apply' AND status='queued' AND payload=? ORDER BY id LIMIT 1`, payload).Scan(&id) == nil {
		return id
	}
	res, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('site.apply','queued',?)`, payload)
	if err != nil {
		return 0
	}
	id, _ = res.LastInsertId()
	return id
}

func jsonList(raw string) []webExtItem {
	items := []webExtItem{}
	_ = json.Unmarshal([]byte(raw), &items)
	return items
}

// siteMimeTypes reads (GET) or replaces (PUT) a site's MIME types and handlers.
func (s *Server) siteMimeTypes(w http.ResponseWriter, r *http.Request) {
	accountID, siteID, engine, ok := s.webSite(w, r, "mime_types")
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		var mimeTypes, handlers string
		_ = s.Store.DB.QueryRow("SELECT COALESCE(mime_types,'[]'),COALESCE(handlers,'[]') FROM sites WHERE id=?", siteID).Scan(&mimeTypes, &handlers)
		writeJSON(w, 200, map[string]any{"engine": engine, "mimeTypes": jsonList(mimeTypes), "handlers": jsonList(handlers), "allowedHandlers": []string{"default-handler", "server-parsed", "send-as-is", "type-map"}})
		return
	}
	var body struct {
		MimeTypes []webExtItem `json:"mimeTypes"`
		Handlers  []webExtItem `json:"handlers"`
	}
	if !decode(w, r, &body) {
		return
	}
	if refuseProgramTypes(w, r, body.MimeTypes) {
		return
	}
	if len(body.MimeTypes) > 50 || len(body.Handlers) > 50 {
		writeError(w, 400, "validation_failed", "At most 50 MIME types and 50 handlers")
		return
	}
	if engine != "apache" && engine != "nginx" && len(body.MimeTypes) > 0 {
		writeError(w, 409, "not_available", "MIME types need the Apache or nginx engine")
		return
	}
	if engine != "apache" && len(body.Handlers) > 0 {
		writeError(w, 409, "not_available", "Handlers need the Apache engine")
		return
	}
	check := func(item *webExtItem) string {
		item.Ext = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(item.Ext), "."))
		if !webExtRE.MatchString(item.Ext) {
			return "Invalid extension: " + item.Ext
		}
		if webPHPExtRE.MatchString(item.Ext) {
			return "." + item.Ext + " runs PHP and cannot be remapped"
		}
		return ""
	}
	seen := map[string]bool{}
	for i := range body.MimeTypes {
		item := &body.MimeTypes[i]
		if message := check(item); message != "" {
			writeError(w, 400, "validation_failed", message)
			return
		}
		item.Type, item.Handler = strings.ToLower(strings.TrimSpace(item.Type)), ""
		if !webMimeRE.MatchString(item.Type) {
			writeError(w, 400, "validation_failed", "Invalid MIME type: "+item.Type)
			return
		}
		if seen[item.Ext] {
			writeError(w, 400, "validation_failed", "Duplicate extension: "+item.Ext)
			return
		}
		seen[item.Ext] = true
	}
	seen = map[string]bool{}
	for i := range body.Handlers {
		item := &body.Handlers[i]
		if message := check(item); message != "" {
			writeError(w, 400, "validation_failed", message)
			return
		}
		item.Handler, item.Type = strings.TrimSpace(item.Handler), ""
		if !webHandlers[item.Handler] {
			writeError(w, 400, "validation_failed", "Handler not allowed: "+item.Handler)
			return
		}
		if seen[item.Ext] {
			writeError(w, 400, "validation_failed", "Duplicate extension: "+item.Ext)
			return
		}
		seen[item.Ext] = true
	}
	mimeJSON, _ := json.Marshal(body.MimeTypes)
	handlerJSON, _ := json.Marshal(body.Handlers)
	if _, err := s.Store.DB.Exec("UPDATE sites SET mime_types=?, handlers=? WHERE id=?", string(mimeJSON), string(handlerJSON), siteID); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "site.mime_types", "site", security.Itoa(siteID), map[string]any{"accountId": accountID, "mimeTypes": body.MimeTypes, "handlers": body.Handlers})
	writeJSON(w, 202, map[string]any{"ok": true, "jobId": s.queueSiteApply(siteID)})
}

// siteCompression reads (GET) or sets (PUT) compression of a site's responses.
func (s *Server) siteCompression(w http.ResponseWriter, r *http.Request) {
	accountID, siteID, _, ok := s.webSite(w, r, "optimize_website")
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		var mode, types string
		_ = s.Store.DB.QueryRow("SELECT compression,COALESCE(compression_types,'[]') FROM sites WHERE id=?", siteID).Scan(&mode, &types)
		list := []string{}
		_ = json.Unmarshal([]byte(types), &list)
		writeJSON(w, 200, map[string]any{"mode": mode, "types": list})
		return
	}
	var body struct {
		Mode  string   `json:"mode"`
		Types []string `json:"types"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Mode != "on" && body.Mode != "off" {
		writeError(w, 400, "validation_failed", "Mode must be on or off")
		return
	}
	if len(body.Types) > 50 {
		writeError(w, 400, "validation_failed", "At most 50 types")
		return
	}
	types := []string{}
	for _, value := range body.Types {
		value = strings.ToLower(strings.TrimSpace(value))
		if !webMimeRE.MatchString(value) || len(value) > 40 {
			writeError(w, 400, "validation_failed", "Invalid MIME type (at most 40 characters): "+value)
			return
		}
		types = append(types, value)
	}
	raw, _ := json.Marshal(types)
	if _, err := s.Store.DB.Exec("UPDATE sites SET compression=?, compression_types=? WHERE id=?", body.Mode, string(raw), siteID); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "site.compression", "site", security.Itoa(siteID), map[string]any{"accountId": accountID, "mode": body.Mode})
	writeJSON(w, 202, map[string]any{"ok": true, "jobId": s.queueSiteApply(siteID)})
}

// errorPagePath is the page's path relative to the account home ("" code: the folder).
func (s *Server) errorPagePath(w http.ResponseWriter, accountID, siteID int64, code string) (string, bool) {
	_, home, _, docroot, _, ok := s.siteAgentTarget(w, accountID, siteID)
	if !ok {
		return "", false
	}
	if !strings.HasPrefix(docroot, home+"/") {
		writeError(w, 409, "conflict", "Site document root is outside the account home")
		return "", false
	}
	dir := strings.TrimPrefix(docroot, home+"/") + "/otono-errors"
	if code == "" {
		return dir, true
	}
	number, err := strconv.Atoi(code)
	if err != nil || !webErrorCodes[number] {
		writeError(w, 400, "validation_failed", "Error code must be 400, 401, 403, 404, 500, 502, 503 or 504")
		return "", false
	}
	return dir + "/" + strconv.Itoa(number) + ".html", true
}

// siteErrorPages lists the codes that have a custom page.
func (s *Server) siteErrorPages(w http.ResponseWriter, r *http.Request) {
	accountID, siteID, engine, ok := s.webSite(w, r, "error_pages")
	if !ok {
		return
	}
	dir, ok := s.errorPagePath(w, accountID, siteID, "")
	if !ok {
		return
	}
	codes := []int{}
	if result, err := s.fileAgent(accountID, "file.list", dir, nil); err == nil {
		items, _ := result["items"].([]any)
		for _, raw := range items {
			item, _ := raw.(map[string]any)
			name, _ := item["name"].(string)
			number, err := strconv.Atoi(strings.TrimSuffix(name, ".html"))
			if err == nil && webErrorCodes[number] && strings.HasSuffix(name, ".html") && item["type"] == "file" {
				codes = append(codes, number)
			}
		}
	}
	note := ""
	if engine == "openlitespeed" || engine == "litespeed" {
		note = "On OpenLiteSpeed only the 502, 503 and 504 pages apply."
	}
	if s.nodeStack(s.siteNode(siteID)) == "openlitespeed" {
		note = "The OpenLiteSpeed web stack does not apply custom error pages."
	}
	writeJSON(w, 200, map[string]any{"codes": codes, "note": note})
}

// siteErrorPage reads (GET), writes (PUT) or removes (DELETE) one error page.
func (s *Server) siteErrorPage(w http.ResponseWriter, r *http.Request) {
	accountID, siteID, _, ok := s.webSite(w, r, "error_pages")
	if !ok {
		return
	}
	path, ok := s.errorPagePath(w, accountID, siteID, r.PathValue("code"))
	if !ok {
		return
	}
	code := strings.TrimSuffix(path[strings.LastIndex(path, "/")+1:], ".html")
	switch r.Method {
	case http.MethodGet:
		result, err := s.fileAgent(accountID, "file.read", path, nil)
		if err != nil {
			writeError(w, 404, "not_found", "No custom page for this code")
			return
		}
		raw, _ := base64.StdEncoding.DecodeString(fmt.Sprint(result["content"]))
		writeJSON(w, 200, map[string]any{"code": code, "content": string(raw)})
	case http.MethodPut:
		var body struct {
			Content string `json:"content"`
		}
		if !decode(w, r, &body) {
			return
		}
		if body.Content == "" || len(body.Content) > 256<<10 {
			writeError(w, 400, "validation_failed", "The page must be 1 byte to 256 KB of HTML")
			return
		}
		if _, err := s.fileAgent(accountID, "file.write", path, map[string]any{"content": base64.StdEncoding.EncodeToString([]byte(body.Content))}); err != nil {
			writeError(w, 400, "agent_error", err.Error())
			return
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "site.error_page.save", "site", security.Itoa(siteID), map[string]any{"code": code})
		writeJSON(w, 202, map[string]any{"ok": true, "jobId": s.queueSiteApply(siteID)})
	case http.MethodDelete:
		// A panel-made file: deleted at once, never to the trash.
		if _, err := s.fileAgent(accountID, "file.delete", path, map[string]any{"trashDays": 0}); err != nil {
			writeError(w, 400, "agent_error", err.Error())
			return
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "site.error_page.delete", "site", security.Itoa(siteID), map[string]any{"code": code})
		writeJSON(w, 202, map[string]any{"ok": true, "jobId": s.queueSiteApply(siteID)})
	}
}
