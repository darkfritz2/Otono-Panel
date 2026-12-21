package api

// Limited access to one hosting account: its extra users (account_users.go) and its API tokens
// (account_tokens.go). Both are closed by default: accountRoutes (access_routes.go) names every
// route they may call and the area it belongs to, and the middleware refuses any other route. The
// account owner, resellers and administrators carry no grant and are not affected.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// accessArea is one part of an account that can be given to a user or a token.
type accessArea struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Help  string `json:"help"`
	// Full: the area runs programs as the account's Linux user, or reads and writes any file of
	// the home. Whoever has it can reach the whole account, whatever other areas say.
	Full bool `json:"full"`
	// NoToken: needs a person at a browser.
	NoToken bool `json:"noToken"`
}

var accessAreas = []accessArea{
	{Key: "mail", Label: "Email", Help: "Mailboxes, forwarders, filters, mailing lists and spam settings. Can open and read every mailbox."},
	{Key: "databases", Label: "Databases", Help: "Databases, their users and phpMyAdmin. Can change everything a site stores. With WordPress and similar programs that is enough to sign in as the site's administrator and run code: give it only to people you trust with the whole account."},
	{Key: "dns", Label: "DNS", Help: "DNS records. Can send the visitors and the mail of a domain elsewhere."},
	{Key: "websites", Label: "Domains and websites", Help: "Domains, certificates, PHP settings, error pages and site protection. Can send visitors elsewhere, show own pages with scripts on a site, and delete a site's settings."},
	{Key: "stats", Label: "Statistics", Help: "Visitors, resource use, disk use and error logs."},
	{Key: "files", Label: "Files", Help: "File manager, FTP accounts, Web Disk and protected folders.", Full: true},
	{Key: "backups", Label: "Backups", Help: "Make, download and restore backups of everything.", Full: true},
	{Key: "apps", Label: "Applications", Help: "WordPress, Node.js, Python, Git deploy and modules.", Full: true},
	{Key: "cron", Label: "Cron jobs", Help: "Commands that run on a schedule.", Full: true},
	{Key: "terminal", Label: "Terminal and SSH", Help: "A command line, and SSH keys.", Full: true, NoToken: true},
}

func areaByKey(key string) (accessArea, bool) {
	for _, a := range accessAreas {
		if a.Key == key {
			return a, true
		}
	}
	return accessArea{}, false
}

// areaFeatures: the features of the account's feature list in each area, so a limited user sees
// only what it can use. A feature that is missing here shows as off to limited users.
var areaFeatures = map[string]string{
	areaSelf:    "two_factor",
	"files":     "file_manager ftp_accounts directory_privacy web_disk",
	"backups":   "backup_manager",
	"cron":      "cron_jobs",
	"terminal":  "browser_terminal ssh_access",
	"apps":      "nodejs_apps python_apps wordpress_installer app_manager app_catalog containers perl_modules pear_packages redis",
	"databases": "databases",
	"dns":       "advanced_zone_editor zone_editor network_tools",
	"mail": "mail_accounts spamassassin boxtrapper email_archiving email_routing forwarders greylisting default_address " +
		"mailing_lists email_encryption calendar_delegation",
	"websites": "ip_blocker ssl_certificates autossl addon_domains alias_domains subdomains redirects modsecurity_waf " +
		"malware_scanner php_selectors nginx_cache lscache hotlink_protection error_pages indexes mime_types optimize_website",
	"stats": "metrics disk_usage awstats analog_stats bandwidth raw_access",
}

// jobAreas maps the first part of a job type to its area (GET /api/activity). Jobs of any other
// type are not shown to limited users: their log may name what they must not see.
var jobAreas = map[string]string{
	"app": "apps", "catalog": "apps", "container": "apps", "git": "apps", "software": "apps", "wordpress": "apps",
	"backup": "backups", "database": "databases", "dns": "dns", "ftp": "files", "webdisk": "files",
	"mail": "mail", "lscache": "websites", "php": "websites", "site": "websites", "ssl": "websites",
}

// accountGrant is what an extra user or a token may do. No grant in the request context: the
// account owner, a reseller or an administrator. Handlers see a limited caller with the role
// "account": the account comes from the grant (currentAccount), the user stays the person's own.
type accountGrant struct {
	accountID int64
	areas     map[string]bool
	readOnly  bool
	token     bool
}

const grantKey contextKey = "grant"

func grantOf(r *http.Request) *accountGrant {
	g, _ := r.Context().Value(grantKey).(*accountGrant)
	return g
}

// has reports whether the grant covers an area, areaBase and areaSelf included.
func (g *accountGrant) has(area string) bool {
	switch area {
	case areaBase:
		return true
	case areaSelf:
		return !g.token
	}
	return area != "" && g.areas[area]
}

// full: the grant can change the whole account anyway.
func (g *accountGrant) full() bool {
	for _, a := range accessAreas {
		if a.Full && g.areas[a.Key] && !g.readOnly {
			return true
		}
	}
	return false
}

// programTypeRE: MIME types that a web server may take for "run this as a program".
var programTypeRE = regexp.MustCompile(`(?i)php|x-httpd|lsapi|cgi`)

// refuseProgramTypes keeps a limited user or token without access to the files from mapping an
// extension to a program: LiteSpeed runs a type such as application/x-httpd-php, and an error page
// holds whatever its author writes. settings is the decoded request. True: refused and answered.
func refuseProgramTypes(w http.ResponseWriter, r *http.Request, settings any) bool {
	if !lacksFiles(r) {
		return false
	}
	if raw, err := json.Marshal(settings); err == nil && !programTypeRE.Match(raw) {
		return false
	}
	writeError(w, http.StatusForbidden, "area_denied", "Your access does not include file types that run programs")
	return true
}

// allows decides one route. listed is false for a route that is not in accountRoutes.
func (g *accountGrant) allows(rule routeRule, listed bool, method string) bool {
	if !listed || (g.token && rule.session) || (g.readOnly && rule.changes(method)) {
		return false
	}
	return g.has(rule.area) && (rule.and == "" || g.has(rule.and))
}

// changes reports whether a call of the route changes something.
func (rule routeRule) changes(method string) bool {
	return rule.write || (isUnsafe(method) && !rule.read)
}

// areaList is the grant's areas in the order of accessAreas.
func (g *accountGrant) areaList() []string {
	out := []string{}
	for _, a := range accessAreas {
		if g.areas[a.Key] {
			out = append(out, a.Key)
		}
	}
	return out
}

// accessView is a grant for the UI: null for an account owner.
func accessView(g *accountGrant) any {
	if g == nil {
		return nil
	}
	return map[string]any{"areas": g.areaList()}
}

// withGrant makes the request one of a limited user or token of an account.
func withGrant(r *http.Request, user store.User, g *accountGrant) *http.Request {
	user.Role = "account"
	return r.WithContext(context.WithValue(context.WithValue(r.Context(), userKey, user), grantKey, g))
}

// gateAccess refuses a limited user or token every route outside its areas. mux is the route table
// the request goes to next: its own matching names the route, so the two cannot disagree about a
// path. A change is written to the audit log here too, because not every handler writes one.
func (s *Server) gateAccess(w http.ResponseWriter, r *http.Request, mux http.Handler) bool {
	g := grantOf(r)
	if g == nil {
		return true
	}
	pattern := ""
	if routes, ok := mux.(routed); ok { // the mux, or the audit wrapper around it
		_, pattern = routes.Handler(r)
	}
	rule, listed := accountRoutes[pattern]
	if !g.allows(rule, listed, r.Method) {
		writeError(w, http.StatusForbidden, "area_denied", "Your access to this account does not include this")
		return false
	}
	if rule.area != areaSelf && rule.changes(r.Method) {
		u := currentUser(r)
		_ = s.Store.Audit(u.ID, u.Username, "account.delegate_change", "account", security.Itoa(g.accountID), map[string]any{"request": r.Method + " " + r.URL.Path, "ip": clientIP(r)})
	}
	return true
}

// cleanAreas checks the areas of a request: known, at least one, and for a token only areas a token
// may have. The result has the order of accessAreas.
func cleanAreas(areas []string, token bool) ([]string, bool) {
	for _, key := range areas {
		if a, ok := areaByKey(key); !ok || (token && a.NoToken) {
			return nil, false
		}
	}
	out := (&accountGrant{areas: areaSet(areas)}).areaList()
	return out, len(out) > 0
}

func areaSet(areas []string) map[string]bool {
	set := map[string]bool{}
	for _, key := range areas {
		set[key] = true
	}
	return set
}

// subuserGrant loads what an extra user may do now. It fails when the account or its owner's login
// is not active, or the account's feature list has no extra users. It is read on every request, so
// a change holds at once.
func (s *Server) subuserGrant(userID int64) (*accountGrant, error) {
	var accountID int64
	var raw []byte
	if err := s.Store.DB.QueryRow(`SELECT a.id,s.permissions FROM subuser_accounts s JOIN accounts a ON a.id=s.account_id JOIN users o ON o.id=a.user_id
		WHERE s.user_id=? AND a.status='active' AND o.status='active'`, userID).Scan(&accountID, &raw); err != nil {
		return nil, err
	}
	if !s.accountHasFeature(accountID, "subusers") {
		return nil, errors.New("extra users are off for this account")
	}
	// NULL or anything unreadable: no areas (logins made by an old version have NULL).
	var areas []string
	_ = json.Unmarshal(raw, &areas)
	return &accountGrant{accountID: accountID, areas: areaSet(areas)}, nil
}

// accountHasFeature fails closed: an error is "no".
func (s *Server) accountHasFeature(accountID int64, key string) bool {
	features, err := s.effectiveFeatures(accountID)
	return err == nil && features[key]
}

// visibleFeatures is the account's feature list as the caller may use it.
func (s *Server) visibleFeatures(r *http.Request, accountID int64) (map[string]bool, error) {
	features, err := s.effectiveFeatures(accountID)
	g := grantOf(r)
	if g == nil || err != nil {
		return features, err
	}
	visible := map[string]bool{}
	for key := range features {
		visible[key] = false
	}
	for area, keys := range areaFeatures {
		for _, key := range strings.Fields(keys) {
			visible[key] = features[key] && g.has(area)
		}
	}
	return visible, nil
}

// jobVisible reports whether the caller may follow a job of this type.
func jobVisible(r *http.Request, jobType string) bool {
	g := grantOf(r)
	if g == nil {
		return true
	}
	topic, _, _ := strings.Cut(jobType, ".")
	return g.has(jobAreas[topic])
}

// accountOwner returns the caller's account for the owner-only pages (users and tokens): the
// owner's own browser session, with the feature on. The gate refuses an extra user or a token
// before this; here is the second lock.
func (s *Server) accountOwner(w http.ResponseWriter, r *http.Request, feature string) (int64, bool) {
	u := currentUser(r)
	if u == nil || u.Role != "account" || sessionFrom(r) == nil || grantOf(r) != nil {
		writeError(w, http.StatusForbidden, "forbidden", "Only the account owner can do this, signed in to the panel")
		return 0, false
	}
	return s.requireAccountFeature(w, r, feature)
}

// mailboxExposed reports whether someone else could read a one-time link sent to email: the address
// is on a domain of the user's own account, and another user or a token of that account can reach
// its mail, DNS or files, or its databases (through them a site can be made to run code, which reads
// every mailbox). A password link sent there would hand over the login. Errors count as yes.
func (s *Server) mailboxExposed(userID int64, email string) bool {
	_, domain, _ := strings.Cut(strings.ToLower(email), "@")
	rows, err := s.Store.DB.Query(`SELECT COALESCE(s.permissions,'[]'),a.id FROM accounts a JOIN subuser_accounts s ON s.account_id=a.id JOIN users u ON u.id=s.user_id
			WHERE u.status='active' AND s.user_id<>? AND (a.user_id=? OR a.id IN (SELECT account_id FROM subuser_accounts WHERE user_id=?))
		UNION ALL SELECT JSON_ARRAY(t.scopes),a.id FROM accounts a JOIN api_tokens t ON t.account_id=a.id
			WHERE t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at>UTC_TIMESTAMP(3)) AND (a.user_id=? OR a.id IN (SELECT account_id FROM subuser_accounts WHERE user_id=?))`,
		userID, userID, userID, userID, userID)
	if err != nil {
		return true
	}
	accounts := map[int64]bool{}
	for rows.Next() {
		var raw []byte
		var id int64
		var areas []string
		if rows.Scan(&raw, &id) != nil || json.Unmarshal(raw, &areas) != nil {
			rows.Close()
			return true
		}
		for _, key := range strings.Split(strings.Join(areas, ","), ",") {
			if a, _ := areaByKey(key); a.Full || key == "mail" || key == "dns" || key == "databases" {
				accounts[id] = true
			}
		}
	}
	rows.Close()
	if rows.Err() != nil {
		return true
	}
	for id := range accounts {
		var local int
		if err := s.Store.DB.QueryRow(`SELECT COUNT(*) FROM (SELECT domain FROM accounts WHERE id=? UNION SELECT domain FROM sites WHERE account_id=?
			UNION SELECT domain FROM mail_domains WHERE account_id=? UNION SELECT domain FROM dns_zones WHERE account_id=?) d
			WHERE d.domain=? OR RIGHT(?,LENGTH(d.domain)+1)=CONCAT('.',d.domain)`, id, id, id, id, domain, domain).Scan(&local); err != nil || local > 0 {
			return true
		}
	}
	return false
}
