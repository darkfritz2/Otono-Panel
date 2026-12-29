package api

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
	"otonopanel/v3/internal/updatesched"
	"otonopanel/v3/internal/worker"
)

// Phase 3 administrator/reseller tools: password policy, forced password change, Security
// Advisor, MariaDB tuning, OWASP CRS management and reseller-owned packages.

// nullID stores 0 as NULL so optional foreign keys stay valid.
func nullID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

// ---- password policy ------------------------------------------------------------

// applyPasswordPolicy loads the policy into the security package. The floor (12 chars,
// 2 classes) cannot be lowered from the panel.
func (s *Server) applyPasswordPolicy() {
	length := settingInt(s, "security.password_min_length", 12)
	classes := settingInt(s, "security.password_min_classes", 3)
	if length < 12 {
		length = 12
	}
	if length > 64 {
		length = 64
	}
	if classes < 2 {
		classes = 2
	}
	if classes > 4 {
		classes = 4
	}
	security.PolicyMinLength.Store(int32(length))
	security.PolicyMinClasses.Store(int32(classes))
}

// passwordPolicyMessage describes the current password rules for error messages.
func passwordPolicyMessage() string {
	return fmt.Sprintf("Password must be at least %d characters with %d of: lower case, upper case, digits, symbols; and must not contain the username or domain",
		security.PolicyMinLength.Load(), security.PolicyMinClasses.Load())
}

// passwordPolicy: GET/PATCH /api/security/password-policy (admin).
func (s *Server) passwordPolicy(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodPatch {
		var body struct{ MinLength, MinClasses int }
		if !decode(w, r, &body) {
			return
		}
		if body.MinLength < 12 || body.MinLength > 64 || body.MinClasses < 2 || body.MinClasses > 4 {
			writeError(w, 400, "validation_failed", "Minimum length must be 12-64 and character classes 2-4")
			return
		}
		if err := s.Store.SetSetting("security.password_min_length", body.MinLength); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if err := s.Store.SetSetting("security.password_min_classes", body.MinClasses); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		s.applyPasswordPolicy()
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "security.password_policy", "settings", "password", map[string]any{"minLength": body.MinLength, "minClasses": body.MinClasses})
	}
	writeJSON(w, 200, map[string]any{"minLength": security.PolicyMinLength.Load(), "minClasses": security.PolicyMinClasses.Load(), "message": passwordPolicyMessage()})
}

// passwordChangeRequired blocks every API call except the ones needed to change the
// password while users.must_change_password is set.
func (s *Server) passwordChangeRequired(r *http.Request) bool {
	u := currentUser(r)
	if u == nil {
		return false
	}
	switch r.URL.Path {
	case "/api/me", "/api/auth/logout", "/api/account/password", "/api/security/password-policy/me":
		return false
	}
	var must bool
	if err := s.Store.DB.QueryRow("SELECT must_change_password FROM users WHERE id=?", u.ID).Scan(&must); err != nil {
		return true
	} // fail closed
	return must
}

// passwordPolicyMe: GET /api/security/password-policy/me — any signed-in user; tells the
// UI whether a password change is pending and what the rules are.
func (s *Server) passwordPolicyMe(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u == nil {
		writeError(w, 401, "unauthorized", "Sign in required")
		return
	}
	var must bool
	_ = s.Store.DB.QueryRow("SELECT must_change_password FROM users WHERE id=?", u.ID).Scan(&must)
	writeJSON(w, 200, map[string]any{"mustChangePassword": must, "message": passwordPolicyMessage()})
}

// forcePasswordChange: POST /api/accounts/{id}/force-password — admin, or the owning
// reseller with suspend_accounts. The owner must set a new password at next request.
func (s *Server) forcePasswordChange(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	if !s.authorizeAccountAction(w, r, id, "force_password") {
		return
	}
	var userID sql.NullInt64
	if err := s.Store.DB.QueryRow("SELECT user_id FROM accounts WHERE id=? AND status<>'terminated'", id).Scan(&userID); err != nil || !userID.Valid {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	res, err := s.Store.DB.Exec("UPDATE users SET must_change_password=1 WHERE id=? AND role='account' AND must_change_password=0", userID.Int64)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	changed, _ := res.RowsAffected()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.force_password", "account", security.Itoa(id), nil)
	if changed > 0 {
		notify.User(s.Store.DB, "password_must_change", userID.Int64, "Please set a new Otono Panel password", "Your provider requires a new password. Sign in to the panel and you will be asked to choose one.")
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---- server tools (admin) ---------------------------------------------------------

// extendUploadDeadlines gives an upload another 2 minutes for its next 1 MB chunk, past the
// server's 30 s read and 60 s write timeouts: called per chunk, a large backup can take as
// long as it needs, while a client that stops sending is cut off.
func extendUploadDeadlines(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(2 * time.Minute))
	_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Minute))
}

// extendWriteDeadline gives a slow handler more time than the server's write timeout.
func extendWriteDeadline(w http.ResponseWriter, d time.Duration) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d))
}

// securityAdvisor: GET /api/server/security-advisor
func (s *Server) securityAdvisor(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	extendWriteDeadline(w, 3*time.Minute)
	result, ok := s.chosenCall(w, r, "security.advisor", map[string]any{})
	if !ok {
		return
	}
	checks, _ := result["checks"].([]any)
	// The rest is about the panel: with the panel's own server only.
	if c, ok := s.chosenServer(w, r); !ok || !c.local {
		if ok {
			writeJSON(w, 200, map[string]any{"checks": checks})
		}
		return
	}
	add := func(id, severity, title, detail, fix string) {
		checks = append(checks, map[string]any{"id": id, "severity": severity, "title": title, "detail": detail, "fix": fix})
	}
	if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") != "https" {
		add("panel_tls", "high", "Panel is served over plain HTTP", "Logins and session cookies cross the network unencrypted.", "Put the panel behind TLS (reverse proxy with a certificate) before production use.")
	}
	if security.PolicyMinLength.Load() <= 12 && security.PolicyMinClasses.Load() <= 3 {
		add("password_policy", "info", "Default password policy", "12 characters, 3 character classes.", "Raise it under Security > Password policy if your users accept it.")
	}
	var admins2fa, admins int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM users WHERE role='admin' AND status='active'").Scan(&admins)
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM users u JOIN user_totp t ON t.user_id=u.id WHERE u.role='admin' AND u.status='active' AND t.enabled=1").Scan(&admins2fa); err == nil && admins2fa < admins {
		add("admin_2fa", "high", fmt.Sprintf("%d of %d administrators have no two-factor authentication", admins-admins2fa, admins), "A stolen password is enough to take over the server.", "Enable two-factor authentication for every administrator.")
	}
	writeJSON(w, 200, map[string]any{"checks": checks})
}

// mariadbTuning: GET/PATCH /api/server/mariadb. PATCH restarts MariaDB and needs confirm:true.
func (s *Server) mariadbTuning(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	extendWriteDeadline(w, 6*time.Minute) // restarts and dnf can outlast the server's 60 s write timeout
	payload := map[string]any{}
	if r.Method == http.MethodPatch {
		var body struct {
			Settings map[string]string `json:"settings"`
			Confirm  bool              `json:"confirm"`
		}
		if !decode(w, r, &body) {
			return
		}
		if !body.Confirm {
			writeError(w, 400, "confirm_required", "Saving restarts MariaDB; send confirm:true")
			return
		}
		settings := map[string]any{}
		for k, v := range body.Settings {
			settings[k] = v
		}
		payload["settings"] = settings
	}
	result, ok := s.chosenCall(w, r, "mariadb.tuning", payload)
	if !ok {
		return
	}
	if settings, write := payload["settings"].(map[string]any); write {
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "server.mariadb.tune", "server", "mariadb", onNode(r, settings))
	}
	writeJSON(w, 200, result)
}

// wafCRS: GET/POST /api/security/crs
//
//	{action: install|update|newline|previous|enable|disable, confirm: true}  reloads Apache
//	{action: check}                                                          looks for a newer version
//	{action: settings, channel: lts|latest, auto: bool}
func (s *Server) wafCRS(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	extendWriteDeadline(w, 11*time.Minute) // dnf, the download and the test outlast the server's 60 s write timeout
	action := "status"                     // what the agent is asked to do
	if r.Method == http.MethodPost {
		var body struct {
			Action  string `json:"action"`
			Confirm bool   `json:"confirm"`
			Channel string `json:"channel"`
			Auto    *bool  `json:"auto"`
		}
		if !decode(w, r, &body) {
			return
		}
		switch body.Action {
		case "install", "update", "newline", "previous", "enable", "disable":
			if !body.Confirm {
				writeError(w, 400, "confirm_required", "Changing the rule set reloads Apache; send confirm:true")
				return
			}
			action = body.Action
		case "check":
			if _, err := updatesched.CheckCRS(s.Store.DB); err != nil {
				writeError(w, 502, "agent_error", err.Error())
				return
			}
		case "settings":
			if s.ownValue(r) {
				writeError(w, 409, "all_servers", "Version and automatic updates are one choice for every server: choose All servers above the page to change them")
				return
			}
			if body.Channel != "lts" && body.Channel != "latest" || body.Auto == nil {
				writeError(w, 400, "validation_failed", "send channel (lts or latest) and auto (true or false)")
				return
			}
			// "next" is emptied so that the chosen line is looked at soon.
			for key, value := range map[string]any{"waf.crs.channel": body.Channel, "waf.crs.auto": *body.Auto, "waf.crs.next": ""} {
				if err := s.Store.SetSetting(key, value); err != nil {
					writeError(w, 500, "database_error", err.Error())
					return
				}
			}
			_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "security.crs.settings", "server", "modsecurity", map[string]any{"channel": body.Channel, "auto": *body.Auto})
		default:
			writeError(w, 400, "validation_failed", "action must be install, update, newline, previous, enable, disable, check or settings")
			return
		}
	}
	result, ok := s.crsServers(w, r, action)
	if !ok {
		return
	}
	if action == "previous" {
		// Or the next check would bring the unwanted version back.
		if err := s.Store.SetSetting("waf.crs.auto", false); err != nil {
			writeError(w, 500, "database_error", "the earlier version is loaded, but automatic updates are still on: "+err.Error())
			return
		}
	}
	if action != "status" {
		forgetWAFStatus()
		var node int64 // the sites to write again: of every server, or of the chosen one
		_ = s.Store.SetSetting("waf.crs.checkError", "")
		if on := action != "disable"; !s.ownValue(r) { // a server that joins later gets the same
			_ = s.Store.SetSetting(store.CommonCRSKey, on)
		} else if c, ok := s.chosenServer(w, r); !ok {
			return
		} else if err := s.keepCRSOff(c.id, !on); err != nil {
			writeError(w, 500, "database_error", "The server did it, but the panel could not keep it as this server's own: "+err.Error())
			return
		} else {
			node = c.id
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "security.crs."+action, "server", "modsecurity", onNode(r, map[string]any{"version": result["version"]}))
		// Every account without a choice of its own gets the firewall with the rules, and loses it with
		// them. Another version of the rules changes nothing in the sites.
		if action == "install" || action == "enable" || action == "disable" {
			if err := worker.QueueWAFSites(s.Store, node); err != nil {
				writeError(w, 500, "database_error", "The rules were changed, but the sites were not told: "+err.Error())
				return
			}
		}
	}
	result["channel"], result["auto"] = updatesched.CRSChannel(s.Store), updatesched.CRSAuto(s.Store)
	result["latest"], result["newLine"] = updatesched.LatestCRS(s.Store)
	result["checkedAt"], result["checkError"] = s.Store.Setting("waf.crs.checkedAt", ""), s.Store.Setting("waf.crs.checkError", "")
	writeJSON(w, 200, result)
}

// crsOff lists the servers where the rules were turned off for that server alone.
func (s *Server) crsOff() []int64 {
	list, _ := s.Store.Setting(store.OwnCRSOffKey, nil).([]any)
	ids := []int64{}
	for _, v := range list {
		if id, ok := v.(float64); ok {
			ids = append(ids, int64(id))
		}
	}
	return ids
}

func (s *Server) keepCRSOff(id int64, off bool) error {
	before := s.crsOff()
	ids := slices.DeleteFunc(slices.Clone(before), func(v int64) bool { return v == id })
	if off {
		ids = append(ids, id)
	}
	if slices.Equal(ids, before) {
		return nil
	}
	return s.Store.SetSetting(store.OwnCRSOffKey, ids)
}

// crsServer is one server on the OWASP rule set page.
type crsServer struct {
	Name    string         `json:"name"`
	Label   string         `json:"label"` // its web server
	Problem string         `json:"problem"`
	Status  map[string]any `json:"status"`
}

// crsServers asks every server for accounts, or the one of ?node=, for an action on the rule set,
// all at once. The answer is the first server's status with all of them in "servers"; it fails
// only when no server did it.
func (s *Server) crsServers(w http.ResponseWriter, r *http.Request, action string) (map[string]any, bool) {
	targets, ok := s.accountServers(w, r)
	if !ok {
		return nil, false
	}
	payload := map[string]any{"action": action, "channel": updatesched.CRSChannel(s.Store)}
	off := []int64{}
	if action != "status" && !s.ownValue(r) {
		off = s.crsOff()
	}
	list := make([]crsServer, len(targets))
	var wait sync.WaitGroup
	for i, target := range targets {
		list[i] = crsServer{Name: target.Name, Label: target.Label}
		if slices.Contains(off, target.ID) {
			list[i].Problem = "turned off for this server alone: choose it above the page to change it"
			continue
		}
		wait.Add(1)
		go func() {
			defer wait.Done()
			status, err := s.Agent.Call(target.endpoint, "waf.crs", payload)
			if list[i].Status = status; err != nil {
				list[i].Problem = err.Error()
			}
		}()
	}
	wait.Wait()
	result, problems := map[string]any{"installed": false, "enabled": false}, []string{}
	first := true
	for _, server := range list {
		if server.Problem != "" {
			problems = append(problems, server.Name+": "+server.Problem)
		} else if first {
			result, first = maps.Clone(server.Status), false
		}
	}
	if first && action != "status" {
		writeError(w, 502, "agent_error", strings.Join(problems, "; "))
		return nil, false
	}
	if action != "status" {
		result["otherServers"] = problems
	}
	result["servers"], result["noServer"] = list, first
	return result, true
}

// ---- reseller packages ---------------------------------------------------------------

// resellerPackageWrite: POST /api/reseller/packages and DELETE /api/reseller/packages/{id}.
// Packages are named "<reseller>_<name>" and capped by the reseller's own limits.
func (s *Server) resellerPackageWrite(w http.ResponseWriter, r *http.Request) {
	reseller, err := s.resellerByUser(currentUser(r).ID)
	if err != nil || reseller.Status != "active" {
		writeError(w, 403, "forbidden", "Active reseller profile required")
		return
	}
	if !hasPrivilege(reseller, "manage_packages") {
		writeError(w, 403, "forbidden", "manage_packages privilege required")
		return
	}
	if r.Method == http.MethodDelete {
		id, ok := parseID(r)
		if !ok {
			writeError(w, 400, "invalid_id", "Invalid package")
			return
		}
		var used int
		_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.package_id=? AND p.reseller_id=? AND a.status<>'terminated'", id, reseller.ID).Scan(&used)
		if used > 0 {
			writeError(w, 409, "conflict", "Package is in use")
			return
		}
		res, err := s.Store.DB.Exec("DELETE FROM packages WHERE id=? AND reseller_id=?", id, reseller.ID)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if n, _ := res.RowsAffected(); n == 0 {
			writeError(w, 404, "not_found", "Package not found")
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	var p store.Package
	if !decode(w, r, &p) {
		return
	}
	name := strings.ToLower(strings.TrimSpace(p.Name))
	if !isSafeName(name) || len(reseller.Username)+1+len(name) > 80 {
		writeError(w, 400, "validation_failed", "Package name: lower-case letters, digits and _ only")
		return
	}
	if p.DiskMB <= 0 || p.BandwidthMB <= 0 {
		writeError(w, 400, "validation_failed", "Disk and bandwidth must be set")
		return
	}
	if reseller.MaxDiskMB > 0 && p.DiskMB > reseller.MaxDiskMB {
		writeError(w, 400, "limit_reached", "Disk exceeds your reseller limit")
		return
	}
	if reseller.MaxBandwidthMB > 0 && p.BandwidthMB > reseller.MaxBandwidthMB {
		writeError(w, 400, "limit_reached", "Bandwidth exceeds your reseller limit")
		return
	}
	for _, v := range []int{p.MaxDomains, p.MaxEmail, p.MaxDatabases, p.MaxFTP, p.MaxCron, p.MaxInodes} {
		if v < 0 || v > 100000000 {
			writeError(w, 400, "validation_failed", "Invalid limit")
			return
		}
	}
	// Resource-control fields (PHP memory, LVE) stay at server defaults for reseller packages.
	res, err := s.Store.DB.Exec(`INSERT INTO packages(name,description,disk_mb,bandwidth_mb,max_domains,max_email,max_databases,max_ftp,max_cron,max_inodes,reseller_id)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`, reseller.Username+"_"+name, p.Description, p.DiskMB, p.BandwidthMB, p.MaxDomains, p.MaxEmail, p.MaxDatabases, p.MaxFTP, p.MaxCron, p.MaxInodes, reseller.ID)
	if err != nil {
		if isUnique(err) {
			writeError(w, 409, "conflict", "Package exists")
		} else {
			writeError(w, 500, "internal_error", err.Error())
		}
		return
	}
	id, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "reseller.package.create", "package", security.Itoa(id), map[string]any{"name": reseller.Username + "_" + name})
	writeJSON(w, 201, map[string]any{"id": id, "name": reseller.Username + "_" + name})
}

// resellerPackageFits rejects unlimited (0) sizes under a limited reseller: they would add nothing to the budget.
func resellerPackageFits(reseller store.Reseller, diskMB, bandwidthMB int64) bool {
	return !(reseller.MaxDiskMB > 0 && diskMB <= 0) && !(reseller.MaxBandwidthMB > 0 && bandwidthMB <= 0)
}

// resellerActionWithinLimits keeps reseller changes inside what the admin delegated:
// packages they may use, their disk budget, and their IP pool. Admins pass through.
func (s *Server) resellerActionWithinLimits(w http.ResponseWriter, r *http.Request, accountID int64, action string, packageID int64, quotaMB *int64, ip string) bool {
	if u := currentUser(r); u == nil || u.Role != "reseller" {
		return true
	}
	reseller, err := s.resellerByUser(currentUser(r).ID)
	if err != nil {
		writeError(w, 403, "forbidden", "Reseller profile required")
		return false
	}
	a, denied := s.loadAccountRow(accountID)
	if denied != nil {
		denied.write(w)
		return false
	}
	switch action {
	case "change_package":
		// Usage counts a queued change with the larger package; still, allow one at a time.
		denied = s.resellerPackagePending(reseller.ID)
		var pkg store.Package
		if denied == nil {
			pkg, denied = s.packageByID(packageID)
		}
		if denied == nil {
			denied = resellerPackageDenied(reseller, a, pkg)
		}
	case "change_quota":
		// The package defines the reseller's budget, so a quota may only lower it.
		if quotaMB != nil && (*quotaMB == 0 || *quotaMB > a.DiskMB) {
			denied = &actionError{400, "limit_reached", fmt.Sprintf("Quota must be between 1 and %d MB (the package disk size)", a.DiskMB)}
		}
	case "change_ip":
		denied = resellerIPDenied(reseller, strings.TrimSpace(ip))
	}
	if denied != nil {
		denied.write(w)
		return false
	}
	return true
}

// ---- Phase 4: branding, notifications, software ------------------------------------------

var (
	brandColorRE = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	brandLogoRE  = regexp.MustCompile(`^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$`)
)

// brandingPerMinute is how often one address may ask for the branding: a page asks once when it
// loads. It is the one answer with database queries that needs no session.
const brandingPerMinute = 120

// The other answers that need no session, per address and minute. Mail programs ask for their
// settings once per mailbox they set up; a sign-in start asks the identity provider.
const (
	healthPerMinute    = 120
	mailSetupPerMinute = 60
	localePerMinute    = 120
	oidcStartPerMinute = 30
	// From all addresses together, for the two answers that cost queries or a call to the identity
	// provider: a flood from many addresses is cut here. It then also refuses honest callers for the
	// rest of the minute, so the numbers are far above normal use; stopping the flood itself is the
	// firewall's work.
	mailSetupAllPerMinute = 1200
	oidcStartAllPerMinute = 600
)

var publicAsked = struct {
	sync.Mutex
	since time.Time
	by    map[string]int
	// From all addresses together, per answer. Apart from by: a flood from many addresses empties by.
	allSince time.Time
	all      map[string]int
}{}

// publicAllowed counts the requests of one address for one public answer within the running minute.
func publicAllowed(what, ip string, perMinute int) bool {
	publicAsked.Lock()
	defer publicAsked.Unlock()
	// 20000 entries in one minute is an attack from many: the count starts again, and memory stays bounded.
	if time.Since(publicAsked.since) > time.Minute || len(publicAsked.by) > 20000 {
		publicAsked.since, publicAsked.by = time.Now(), map[string]int{}
	}
	publicAsked.by[what+" "+ip]++
	return publicAsked.by[what+" "+ip] <= perMinute
}

// publicAllAllowed counts one answer's requests from all addresses together within the running minute.
func publicAllAllowed(what string, perMinute int) bool {
	publicAsked.Lock()
	defer publicAsked.Unlock()
	if time.Since(publicAsked.allSince) > time.Minute {
		publicAsked.allSince, publicAsked.all = time.Now(), map[string]int{}
	}
	publicAsked.all[what]++
	return publicAsked.all[what] <= perMinute
}

func brandingAllowed(ip string) bool { return publicAllowed("branding", ip, brandingPerMinute) }

// publicLimit answers 429 when the caller's address asked for this public answer too often, or all
// addresses together more than all (0: no such limit). An address over its own limit does not count
// against the others. The machine itself has no limit of its own: the updater, the deploy script and
// the nodes' checks ask from it. It counts towards all, though: a web server in front (NGINX for the
// mail setup files) passes everyone's requests on from 127.0.0.1, with its own limit per address.
func publicLimit(w http.ResponseWriter, r *http.Request, what string, perMinute, all int) bool {
	ip := clientIP(r)
	parsed := net.ParseIP(ip)
	local := parsed != nil && parsed.IsLoopback()
	if (local || publicAllowed(what, ip, perMinute)) && (all <= 0 || publicAllAllowed(what, all)) {
		return true
	}
	w.Header().Set("Retry-After", "60")
	writeError(w, 429, "rate_limited", "Too many requests; try again in a minute")
	return false
}

// branding: GET /api/branding is public (the login page needs it); PATCH is admin-only.
func (s *Server) branding(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPatch {
		if !requireAdmin(w, r) {
			return
		}
		var body struct{ Name, Color, Logo string }
		if !decode(w, r, &body) {
			return
		}
		body.Name = strings.TrimSpace(body.Name)
		if len(body.Name) > 40 || strings.ContainsAny(body.Name, "\r\n<>") {
			writeError(w, 400, "validation_failed", "Name: up to 40 characters")
			return
		}
		if body.Color != "" && !brandColorRE.MatchString(body.Color) {
			writeError(w, 400, "validation_failed", "Colour must look like #1a2b3c")
			return
		}
		if body.Logo != "" && (len(body.Logo) > 96<<10 || !brandLogoRE.MatchString(body.Logo)) {
			writeError(w, 400, "validation_failed", "Logo must be a PNG, JPEG or WebP under 70 KB")
			return
		}
		for key, value := range map[string]string{"branding.name": body.Name, "branding.color": body.Color, "branding.logo": body.Logo} {
			if err := s.Store.SetSetting(key, value); err != nil {
				writeError(w, 500, "internal_error", err.Error())
				return
			}
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "branding.update", "settings", "branding", map[string]any{"name": body.Name, "color": body.Color, "logo": body.Logo != ""})
	}
	if r.Method == http.MethodGet && !brandingAllowed(clientIP(r)) {
		w.Header().Set("Retry-After", "60")
		writeError(w, 429, "rate_limited", "Too many requests; try again in a minute")
		return
	}
	// tweaks: the few Tweak settings the login page and every role need (store.Tweak.Public).
	tweaks, brand := s.Store.PublicTweaksWith("branding.name", "branding.color", "branding.logo")
	get := func(key string) string { v, _ := brand[key].(string); return v }
	body, err := json.Marshal(map[string]any{"name": get("branding.name"), "color": get("branding.color"), "logo": get("branding.logo"), "tweaks": tweaks, "oidc": s.oidcPublic()})
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	// Asked without a session on every visit, with a logo of up to 96 KB in it: the browser keeps
	// its copy and only asks whether it still holds (writeJSON would say no-store).
	sum := sha256.Sum256(body)
	tag := `"` + hex.EncodeToString(sum[:8]) + `"`
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", tag)
	if r.Method == http.MethodGet && r.Header.Get("If-None-Match") == tag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(body)
}

// notificationSettings: GET/PATCH /api/notifications/settings (admin) {events:{key:bool}, from}
func (s *Server) notificationSettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodPatch {
		var body struct {
			Events map[string]bool `json:"events"`
			From   string          `json:"from"`
		}
		if !decode(w, r, &body) {
			return
		}
		for key := range body.Events {
			if _, ok := notify.Events[key]; !ok {
				writeError(w, 400, "validation_failed", "Unknown event "+key)
				return
			}
		}
		body.From = strings.TrimSpace(body.From)
		if body.From != "" && !notify.AddrRE.MatchString(body.From) {
			writeError(w, 400, "validation_failed", "Invalid sender address")
			return
		}
		if err := s.Store.SetSetting("notify.events", body.Events); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if err := s.Store.SetSetting("notify.from", body.From); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "notifications.update", "settings", "notify", map[string]any{"events": body.Events, "from": body.From})
	}
	events := []map[string]any{}
	for key, label := range notify.Events {
		events = append(events, map[string]any{"key": key, "label": label, "enabled": notify.Enabled(s.Store.DB, key)})
	}
	sort.Slice(events, func(i, j int) bool { return events[i]["label"].(string) < events[j]["label"].(string) })
	from, _ := s.Store.Setting("notify.from", "").(string)
	var adminEmail string
	_ = s.Store.DB.QueryRow("SELECT alert_email FROM monitor_settings WHERE id=1").Scan(&adminEmail)
	writeJSON(w, 200, map[string]any{"events": events, "from": from, "effectiveFrom": notify.From(s.Store.DB), "adminEmail": adminEmail})
}

// notificationTest: POST /api/notifications/test {to}
func (s *Server) notificationTest(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		To string `json:"to"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !notify.AddrRE.MatchString(strings.TrimSpace(body.To)) {
		writeError(w, 400, "validation_failed", "Invalid address")
		return
	}
	if err := notify.Test(s.Store.DB, strings.TrimSpace(body.To)); err != nil {
		writeError(w, 502, "send_failed", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// serverSoftware: GET/POST /api/server/software {package, action: install|remove, confirm}
func (s *Server) serverSoftware(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	extendWriteDeadline(w, 11*time.Minute)
	payload := map[string]any{"action": "list", "version": r.URL.Query().Get("version"), "handler": r.URL.Query().Get("handler")}
	if r.Method == http.MethodPost {
		var body struct {
			Package, Action string
			Confirm         bool
		}
		if !decode(w, r, &body) {
			return
		}
		if body.Action != "install" && body.Action != "remove" {
			writeError(w, 400, "validation_failed", "action must be install or remove")
			return
		}
		if !body.Confirm {
			writeError(w, 400, "confirm_required", "Installing or removing software restarts PHP-FPM or reloads Apache; send confirm:true")
			return
		}
		payload = map[string]any{"action": body.Action, "package": body.Package}
		// Audit the attempt: a refused or failed change is still worth a record.
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "software."+body.Action, "package", body.Package, onNode(r, nil))
	}
	result, ok := s.chosenCall(w, r, "software.packages", payload)
	if !ok {
		return
	}
	writeJSON(w, 200, result)
}
