package api

// Addon domains, subdomains, aliases and redirects of an account. Each one is a row in
// sites; site.apply and site.delete jobs change the web server.

import (
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// domainNameRE is a lower-case domain name with labels of at most 63 characters.
var domainNameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// listDomains returns the sites of one account.
func (s *Server) listDomains(w http.ResponseWriter, r *http.Request, accountID int64) {
	rows, err := s.Store.DB.Query(`SELECT s.id,s.domain,IF(s.domain=(SELECT a.domain FROM accounts a WHERE a.id=s.account_id),'main',IF(s.site_type='main','addon',s.site_type)),COALESCE(s.document_root,''),COALESCE(s.redirect_to,''),s.status,COALESCE(s.parent_id,0),s.created_at
		FROM sites s WHERE s.account_id=? ORDER BY s.domain`, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	// The main site is the one named like the account (deleteDomain): site_type defaults to
	// 'main' for every site an administrator adds on the Sites page.
	// parent_id is NULL for main sites and for sites imported from a cPanel backup: a NULL
	// scanned into an int64 dropped the row, which left the Domains tab empty.
	items := []map[string]any{}
	for rows.Next() {
		var id, parent int64
		var domain, typ, root, redirect, status string
		var created any
		if rows.Scan(&id, &domain, &typ, &root, &redirect, &status, &parent, &created) == nil {
			items = append(items, map[string]any{"id": id, "domain": domain, "type": typ, "documentRoot": root, "redirectTo": redirect, "status": status, "parentId": parent, "createdAt": created})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// createDomain adds a site of type addon, subdomain, alias or redirect. The document
// root must stay inside the account home.
func (s *Server) createDomain(w http.ResponseWriter, r *http.Request, accountID int64) {
	var body struct{ Type, Domain, Parent, Path, RedirectTo, Engine string }
	if !decode(w, r, &body) {
		return
	}
	body.Type = strings.ToLower(strings.TrimSpace(body.Type))
	body.Domain = strings.ToLower(strings.TrimSpace(body.Domain))
	if body.Type == "" {
		body.Type = "addon"
	}
	if body.Type != "addon" && body.Type != "subdomain" && body.Type != "alias" && body.Type != "redirect" {
		writeError(w, 400, "validation_failed", "Type must be addon, subdomain, alias or redirect")
		return
	}
	if !domainNameRE.MatchString(body.Domain) {
		writeError(w, 400, "validation_failed", "Invalid domain")
		return
	}
	if u := currentUser(r); u == nil || u.Role != "admin" {
		// Only administrators pick engines; account users inherit the account's main site
		// engine while the web stack still offers it.
		body.Engine = ""
		_ = s.Store.DB.QueryRow("SELECT engine FROM sites WHERE account_id=? ORDER BY id LIMIT 1", accountID).Scan(&body.Engine)
		if _, ok := s.siteEngine(s.accountNode(accountID), body.Engine); !ok {
			body.Engine = ""
		}
	}
	engine, ok := s.siteEngine(s.accountNode(accountID), body.Engine)
	if !ok {
		s.engineRefused(w, s.accountNode(accountID))
		return
	}
	body.Engine = engine
	if body.Type == "redirect" && !safeRedirectURL(body.RedirectTo) {
		writeError(w, 400, "validation_failed", "Redirect target must be a plain http(s) URL")
		return
	}
	if body.Engine != "apache" && body.Engine != "nginx" && body.Engine != "openlitespeed" && body.Engine != "litespeed" && body.Engine != "lsws" {
		writeError(w, 400, "validation_failed", "Unsupported web engine")
		return
	}
	if body.Type != "redirect" && !s.phpAvailable(s.accountNode(accountID), "8.3", body.Engine) {
		writeError(w, 400, "validation_failed", phpUnavailableMessage("8.3", body.Engine))
		return
	}
	var home, username string
	if err := s.Store.DB.QueryRow("SELECT home_dir,username FROM accounts WHERE id=?", accountID).Scan(&home, &username); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	if body.Type != "redirect" {
		body.RedirectTo = "" // the agent redirects any site that has one
	}
	if u := currentUser(r); u == nil || u.Role != "admin" {
		taken, err := s.Store.DomainBelongsToOther(accountID, body.Domain)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if taken {
			writeError(w, 409, "conflict", "This name is inside a domain of another account: ask the administrator")
			return
		}
	}
	var count, maxDomains int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM sites WHERE account_id=?", accountID).Scan(&count)
	_ = s.Store.DB.QueryRow(`SELECT p.max_domains FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?`, accountID).Scan(&maxDomains)
	if maxDomains > 0 && count >= maxDomains {
		writeError(w, 400, "limit_reached", "Package domain limit reached")
		return
	}
	ownFolder := lacksFiles(r) && (body.Type == "addon" || body.Type == "subdomain")
	if ownFolder && body.Path != "" {
		areaDenied(w, "Your access does not include the choice of a folder: leave it empty for a new folder in public_html")
		return
	}
	root := body.Path
	parentID := int64(0)
	switch body.Type {
	case "alias":
		if body.Parent == "" {
			body.Parent = body.Domain
		}
		if err := s.Store.DB.QueryRow("SELECT id,document_root FROM sites WHERE account_id=? AND domain=? AND site_type NOT IN ('alias','redirect')", accountID, body.Parent).Scan(&parentID, &root); err != nil {
			writeError(w, 400, "invalid_parent", "Alias parent site not found")
			return
		}
	case "redirect":
		if !strings.HasPrefix(body.RedirectTo, "http://") && !strings.HasPrefix(body.RedirectTo, "https://") {
			writeError(w, 400, "validation_failed", "Redirect target must be http(s)")
			return
		}
		root = home + "/public_html"
	case "subdomain":
		if root == "" {
			label := strings.SplitN(body.Domain, ".", 2)[0]
			root = home + "/public_html/" + label
		}
	default:
		if root == "" {
			root = home + "/public_html/" + body.Domain
		}
	}
	if !strings.HasPrefix(root, "/") {
		root = home + "/" + strings.TrimPrefix(root, "/")
	}
	root = path.Clean(root)
	// Checked after path.Clean, so ".." cannot leave the home.
	if !strings.HasPrefix(root, home+"/") || !docRootRE.MatchString(root) {
		writeError(w, 400, "validation_failed", "Document root escapes account home")
		return
	}
	// Tweak setting: a chosen folder must sit inside ~/public_html (alias and redirect roots are not chosen).
	inPublic := s.Store.TweakBool("domains.docroot_in_public_html")
	if body.Path != "" && body.Type != "alias" && body.Type != "redirect" && inPublic && root != home+"/public_html" && !strings.HasPrefix(root, home+"/public_html/") {
		writeError(w, 400, "validation_failed", "The document root must be a folder inside public_html")
		return
	}
	// A site over a folder with files would show them without the password or the rules in the
	// .htaccess of the folders above it: whoever has no access to the files gets a new folder.
	if ownFolder {
		free, err := s.folderFree(accountID, path.Base(root))
		if err != nil {
			writeError(w, 502, "agent_error", "The folder of the new site could not be checked")
			return
		}
		if !free {
			areaDenied(w, "The folder public_html/"+path.Base(root)+" already exists and has files in it: ask the account owner to add this domain")
			return
		}
	}
	res, err := s.Store.DB.Exec(`INSERT INTO sites(account_id,node_id,domain,type,document_root,php_version,engine,status,site_type,parent_id,redirect_to)
		SELECT ?,node_id,?,?,?,?,?, 'pending',?,?,? FROM accounts WHERE id=?`, accountID, body.Domain, body.Type, root, "8.3", body.Engine, body.Type, parentID, body.RedirectTo, accountID)
	if err != nil {
		writeError(w, 409, "conflict", "Domain already exists")
		return
	}
	id, _ := res.LastInsertId()
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('site.apply','queued',?)`, fmt.Sprintf(`{"siteId":%d}`, id))
	writeJSON(w, 201, map[string]any{"id": id, "domain": body.Domain, "type": body.Type, "documentRoot": root})
}

// deleteDomain queues the removal of a site. accountID 0 (admin) skips the owner check.
func (s *Server) deleteDomain(w http.ResponseWriter, r *http.Request, accountID int64) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid domain")
		return
	}
	var owner int64
	var domain, kind string
	var children, queued int
	if err := s.Store.DB.QueryRow(`SELECT account_id,domain,IF(domain=(SELECT a.domain FROM accounts a WHERE a.id=sites.account_id),'main',''),(SELECT COUNT(*) FROM sites c WHERE c.parent_id=sites.id),
		(SELECT COUNT(*) FROM jobs WHERE type='site.delete' AND status IN ('queued','running') AND CAST(JSON_VALUE(payload,'$.siteId') AS UNSIGNED)=sites.id)
		FROM sites WHERE id=?`, id).Scan(&owner, &domain, &kind, &children, &queued); err != nil || (accountID > 0 && owner != accountID) {
		writeError(w, 404, "not_found", "Domain not found")
		return
	}
	// The main site goes with the account (terminate); without it the account has no vhost.
	// By the account's domain, not site_type: that column's default is 'main' for every site
	// an administrator adds on the Sites page.
	if kind == "main" {
		writeError(w, 409, "conflict", "The main domain of an account cannot be deleted")
		return
	}
	// sites.parent_id has no foreign key: aliases would stay behind, pointing at nothing.
	if children > 0 {
		writeError(w, 409, "conflict", "Remove the aliases of this domain first")
		return
	}
	if queued == 0 && s.queueJob("site.delete", map[string]any{"siteId": id}) == 0 {
		writeError(w, 500, "internal_error", "The removal could not be queued")
		return
	}
	writeJSON(w, 202, map[string]any{"status": "deleting", "domain": domain})
}

// adminDomains is the admin entry: the account comes from ?accountId=.
func (s *Server) adminDomains(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, err := parseInt64(r.URL.Query().Get("accountId"))
	if err != nil {
		writeError(w, 400, "invalid_account", "Invalid account")
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.listDomains(w, r, accountID)
	case http.MethodPost:
		s.createDomain(w, r, accountID)
	case http.MethodDelete:
		s.deleteDomain(w, r, accountID)
	}
}

// accountDomains is the account entry (feature subdomains).
func (s *Server) accountDomains(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "subdomains")
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.listDomains(w, r, accountID)
	case http.MethodPost:
		s.createDomain(w, r, accountID)
	case http.MethodDelete:
		s.deleteDomain(w, r, accountID)
	}
}

// docRootRE keeps document roots to characters every web server config takes unquoted.
var docRootRE = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

// safeRedirectURL accepts an absolute http(s) URL with nothing a web server config
// could read as syntax (whitespace, quotes, braces, semicolons, variables).
func safeRedirectURL(raw string) bool {
	if len(raw) > 2000 || strings.ContainsAny(raw, " \t\r\n;{}'\"$\\`") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}
