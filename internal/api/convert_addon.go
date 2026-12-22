package api

// Convert Addon Domain to Account (admin). GET lists what can move; POST checks the form,
// stores the new user and account rows and queues account.convert, which does the rest
// (worker/convert.go, docs/ACCOUNT_TOOLS.md).

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/worker"
)

// convertAddonInfo: GET /api/accounts/{id}/convert-addon. The account's addon domains with
// the sites that move with each, its databases and database users.
func (s *Server) convertAddonInfo(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var home string
	if err := s.Store.DB.QueryRow("SELECT home_dir FROM accounts WHERE id=?", id).Scan(&home); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	rows, err := s.Store.DB.Query("SELECT id,domain,document_root FROM sites WHERE account_id=? AND site_type='addon' ORDER BY domain", id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	type addon struct {
		id           int64
		domain, root string
	}
	list := []addon{}
	for rows.Next() {
		var a addon
		if rows.Scan(&a.id, &a.domain, &a.root) == nil {
			list = append(list, a)
		}
	}
	rows.Close()
	addons := []map[string]any{}
	for _, a := range list {
		item := map[string]any{"id": a.id, "domain": a.domain, "root": a.root}
		// The new home is not known yet: plan against a placeholder, the POST plans again.
		if plan, err := worker.LoadConvertPlan(s.Store.DB, id, a.id, home, "/home/new", nil); err != nil {
			item["error"] = err.Error()
		} else {
			item["domains"] = plan.Domains
			apps := []string{} // the apps that move with it on their own (their folder moves)
			for _, app := range plan.Apps {
				apps = append(apps, app.Name)
			}
			item["apps"] = apps
		}
		addons = append(addons, item)
	}
	databases := []map[string]any{}
	if rows, err := s.Store.DB.Query("SELECT id,name,username,engine FROM account_databases WHERE account_id=? AND engine<>'postgres' ORDER BY name", id); err == nil {
		for rows.Next() {
			var dbID int64
			var name, user, engine string
			if rows.Scan(&dbID, &name, &user, &engine) == nil {
				databases = append(databases, map[string]any{"id": dbID, "name": name, "username": user, "engine": engine})
			}
		}
		rows.Close()
	}
	// Node.js, Python and Ruby apps the administrator may move as well (folder copied as is).
	apps := []map[string]any{}
	if rows, err := s.Store.DB.Query("SELECT id,name,runtime,app_root,port FROM app_services WHERE account_id=? AND runtime IN ('node','python','ruby') ORDER BY name", id); err == nil {
		for rows.Next() {
			var appID int64
			var name, runtime, root string
			var port int
			if rows.Scan(&appID, &name, &runtime, &root, &port) == nil {
				apps = append(apps, map[string]any{"id": appID, "name": name, "runtime": runtime, "root": root, "port": port})
			}
		}
		rows.Close()
	}
	writeJSON(w, 200, map[string]any{"addons": addons, "databases": databases, "dbUsers": s.convertDBUsers(id), "apps": apps})
}

func (s *Server) convertDBUsers(accountID int64) []string {
	users := []string{}
	if rows, err := s.Store.DB.Query("SELECT username FROM account_database_users WHERE account_id=? ORDER BY username", accountID); err == nil {
		for rows.Next() {
			var u string
			if rows.Scan(&u) == nil {
				users = append(users, u)
			}
		}
		rows.Close()
	}
	return users
}

// convertUserRE is the agent's account name pattern (usernameRE).
var convertUserRE = regexp.MustCompile(`^[a-z][a-z0-9_]{2,31}$`)

// convertAddonForm is the POST body.
type convertAddonForm struct {
	SiteID    int64    `json:"siteId"`
	Username  string   `json:"username"`
	Email     string   `json:"email"`
	Password  string   `json:"password"`
	PackageID int64    `json:"packageId"`
	Databases []int64  `json:"databases"`
	DBUsers   []string `json:"dbUsers"`
	Apps      []int64  `json:"apps"` // Node.js, Python, Ruby apps that move as well
}

// convertDatabases checks the chosen databases and users against the source's rows
// (dbUsers: database id to its user; allUsers: the extra database users) and returns the
// users that move: the chosen ones plus the user of each chosen database. A user that is
// also the user of a database that stays is refused: it would keep access to the other
// account's data, or lose its own.
func convertDatabases(dbUsers map[int64]string, allUsers []string, pickDBs []int64, pickUsers []string) ([]string, string) {
	moving := map[string]bool{}
	for _, id := range pickDBs {
		user, ok := dbUsers[id]
		if !ok {
			return nil, "A chosen database is not this account's"
		}
		moving[user] = true
	}
	for _, u := range pickUsers {
		if !slices.Contains(allUsers, u) {
			return nil, "Database user " + u + " is not this account's"
		}
		moving[u] = true
	}
	for id, user := range dbUsers {
		if moving[user] && !slices.Contains(pickDBs, id) {
			return nil, "Database user " + user + " also has a database that stays: move both or neither"
		}
	}
	out := []string{}
	for _, u := range allUsers {
		if moving[u] {
			out = append(out, u)
		}
	}
	return out, ""
}

// convertAddon: POST /api/accounts/{id}/convert-addon.
func (s *Server) convertAddon(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var body convertAddonForm
	if !decode(w, r, &body) {
		return
	}
	body.Username = strings.ToLower(strings.TrimSpace(body.Username))
	body.Email = strings.TrimSpace(body.Email)
	var srcUser, srcHome, status, ip string
	var nodeID int64
	var resellerID sql.NullInt64
	if err := s.Store.DB.QueryRow("SELECT username,home_dir,status,node_id,ip_address,reseller_id FROM accounts WHERE id=?", id).Scan(&srcUser, &srcHome, &status, &nodeID, &ip, &resellerID); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	if status != "active" {
		writeError(w, 409, "conflict", "The account must be active")
		return
	}
	if denied := s.reservedIP(ip); denied != nil { // the new account gets the same address
		denied.write(w)
		return
	}
	var busy int
	_ = s.Store.DB.QueryRow(`SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running') AND type IN ('account.move','account.convert') AND JSON_VALUE(payload,'$.accountId')=?`, id).Scan(&busy)
	if busy > 0 {
		writeError(w, 409, "conflict", "A move or conversion of this account is queued or running")
		return
	}
	var domain string
	if err := s.Store.DB.QueryRow("SELECT domain FROM sites WHERE id=? AND account_id=? AND site_type='addon'", body.SiteID, id).Scan(&domain); err != nil {
		writeError(w, 400, "validation_failed", "Choose an addon domain of this account")
		return
	}
	if !convertUserRE.MatchString(body.Username) {
		writeError(w, 400, "validation_failed", "User name: a lower-case letter, then 2 to 31 lower-case letters, digits or _")
		return
	}
	if s.reservedAccountName(w, body.Username) {
		return
	}
	if !strings.Contains(body.Email, "@") {
		writeError(w, 400, "validation_failed", "Owner email is required")
		return
	}
	if !security.StrongPassword(body.Password, body.Username, domain) {
		writeError(w, 400, "weak_password", passwordPolicyMessage())
		return
	}
	home := "/home/" + body.Username
	body.Databases = slices.Compact(slices.Sorted(slices.Values(body.Databases))) // an id twice would fail the job's row checks
	body.Apps = slices.Compact(slices.Sorted(slices.Values(body.Apps)))
	plan, err := worker.LoadConvertPlan(s.Store.DB, id, body.SiteID, srcHome, home, body.Apps)
	if err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	dbUsers := map[int64]string{}
	if rows, err := s.Store.DB.Query("SELECT id,username FROM account_databases WHERE account_id=? AND engine<>'postgres'", id); err == nil {
		for rows.Next() {
			var dbID int64
			var u string
			if rows.Scan(&dbID, &u) == nil {
				dbUsers[dbID] = u
			}
		}
		rows.Close()
	}
	moveUsers, problem := convertDatabases(dbUsers, s.convertDBUsers(id), body.Databases, body.DBUsers)
	if problem != "" {
		writeError(w, 400, "validation_failed", problem)
		return
	}
	// The new package must hold what moves (0 = unlimited).
	var pkgName string
	var maxDomains, maxEmail, maxDatabases int
	if err := s.Store.DB.QueryRow("SELECT name,max_domains,max_email,max_databases FROM packages WHERE id=?", body.PackageID).Scan(&pkgName, &maxDomains, &maxEmail, &maxDatabases); err != nil {
		writeError(w, 400, "invalid_package", "Select a valid package")
		return
	}
	in := strings.TrimSuffix(strings.Repeat("?,", len(plan.Domains)), ",")
	args := []any{id}
	for _, d := range plan.Domains {
		args = append(args, d)
	}
	var mailboxes int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=? AND m.domain IN ("+in+")", args...).Scan(&mailboxes)
	switch {
	case maxDomains > 0 && len(plan.Domains) > maxDomains:
		writeError(w, 400, "package_limit", "The package allows fewer domains than move")
		return
	case maxEmail > 0 && mailboxes > maxEmail:
		writeError(w, 400, "package_limit", "The package allows fewer mailboxes than move")
		return
	case maxDatabases > 0 && len(body.Databases) > maxDatabases:
		writeError(w, 400, "package_limit", "The package allows fewer databases than move")
		return
	}
	if reason := s.preHook(r, "pre.account.create", map[string]any{"domain": domain, "username": body.Username, "email": body.Email, "package": pkgName}); reason != "" {
		writeError(w, 403, "hook_denied", reason)
		return
	}
	hash, err := security.HashPassword(body.Password)
	if err != nil {
		writeError(w, 500, "internal_error", "Password hashing failed")
		return
	}
	tx, err := s.Store.DB.Begin()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,?,'account','active')`, body.Username, body.Email, hash)
	if err != nil {
		if isUnique(err) {
			writeError(w, 409, "conflict", "Username or email already exists")
		} else {
			writeError(w, 500, "internal_error", err.Error())
		}
		return
	}
	userID, _ := res.LastInsertId()
	var featureListID sql.NullInt64
	_ = tx.QueryRow("SELECT feature_list_id FROM packages WHERE id=?", body.PackageID).Scan(&featureListID)
	if !featureListID.Valid {
		_ = tx.QueryRow("SELECT id FROM feature_lists WHERE name='default'").Scan(&featureListID)
	}
	// Same node, address and reseller as the source: the domain keeps resolving to it.
	res, err = tx.Exec(`INSERT INTO accounts(user_id,package_id,node_id,feature_list_id,reseller_id,domain,username,home_dir,status,ip_address) VALUES (?,?,?,?,?,?,?,?,'pending',?)`,
		userID, body.PackageID, nodeID, featureListID, resellerID, domain, body.Username, home, ip)
	if err != nil {
		if isUnique(err) {
			writeError(w, 409, "conflict", "An account with this domain or user name exists")
		} else {
			writeError(w, 500, "internal_error", err.Error())
		}
		return
	}
	newID, _ := res.LastInsertId()
	if body.Databases == nil {
		body.Databases = []int64{}
	}
	if body.Apps == nil {
		body.Apps = []int64{}
	}
	payload, _ := json.Marshal(map[string]any{"accountId": id, "newAccountId": newID, "siteId": body.SiteID, "databases": body.Databases, "dbUsers": moveUsers, "apps": body.Apps})
	res, err = tx.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.convert','queued',?)`, payload)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	jobID, _ := res.LastInsertId()
	if err := tx.Commit(); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	u := currentUser(r)
	_ = s.Store.Audit(u.ID, u.Username, "account.convert", "account", security.Itoa(newID), map[string]any{"from": srcUser, "domain": domain, "domains": plan.Domains, "package": pkgName, "databases": body.Databases, "dbUsers": moveUsers, "apps": convertAppNames(plan)})
	writeJSON(w, 202, map[string]any{"newAccountId": newID, "jobId": jobID, "domains": plan.Domains, "apps": convertAppNames(plan)})
}

func convertAppNames(plan worker.ConvertPlan) []string {
	names := []string{}
	for _, a := range plan.Apps {
		names = append(names, a.Name)
	}
	return names
}
