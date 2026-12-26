package api

// Account panel basics: which hosting account the signed-in user works on, its overview,
// sites, databases, backups and the user's own password.

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/worker"
)

// currentAccount returns the hosting account of the signed-in user: the account the user
// owns, or the one an extra user or API token belongs to. Terminated accounts do not count.
func (s *Server) currentAccount(r *http.Request) (int64, string, string, error) {
	var id int64
	var domain, status string
	// An extra user or a token: the one account of its grant.
	if g := grantOf(r); g != nil {
		err := s.Store.DB.QueryRow("SELECT id,domain,status FROM accounts WHERE id=? AND status='active'", g.accountID).Scan(&id, &domain, &status)
		return id, domain, status, err
	}
	err := s.Store.DB.QueryRow("SELECT id,domain,status FROM accounts WHERE user_id=? AND status<>'terminated' ORDER BY id LIMIT 1", currentUser(r).ID).Scan(&id, &domain, &status)
	return id, domain, status, err
}

// accountOverview: GET /api/account/overview. Account id, status, features and counts.
func (s *Server) accountOverview(w http.ResponseWriter, r *http.Request) {
	accountID, domain, status, err := s.currentAccount(r)
	if err != nil {
		writeError(w, 404, "no_account", "No hosting account is attached to this user")
		return
	}
	var sites, databases, backups int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM sites WHERE account_id=?", accountID).Scan(&sites)
	_ = s.Store.DB.QueryRow(databaseCountQuery, accountID).Scan(&databases)
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM backups WHERE account_id=?", accountID).Scan(&backups)
	features, _ := s.visibleFeatures(r, accountID)
	out := map[string]any{"accountId": accountID, "domain": domain, "status": status, "features": features, "counts": map[string]int{"sites": sites, "databases": databases, "backups": backups}}
	if s.Store.TweakBool("ui.stats_inodes") {
		if n, max, ok := s.accountInodes(accountID); ok {
			out["inodes"], out["maxInodes"] = n, max
		}
	}
	writeJSON(w, 200, out)
}

// Inode counts per account, cached 10 minutes: du over a large home is slow, and the home page
// is opened often.
var inodeCache struct {
	sync.Mutex
	m map[int64]inodeCount
}

type inodeCount struct {
	n  int64
	at time.Time
}

// accountInodes returns the file count of the account's home and the package limit. The
// last value is false when the count is not known.
func (s *Server) accountInodes(accountID int64) (int64, int64, bool) {
	var username, home, endpoint string
	var max int64
	if err := s.Store.DB.QueryRow(`SELECT a.username,a.home_dir,n.endpoint,p.max_inodes FROM accounts a JOIN nodes n ON n.id=a.node_id JOIN packages p ON p.id=a.package_id WHERE a.id=?`, accountID).Scan(&username, &home, &endpoint, &max); err != nil {
		return 0, 0, false
	}
	inodeCache.Lock()
	c, ok := inodeCache.m[accountID]
	if ok && time.Since(c.at) < 10*time.Minute {
		inodeCache.Unlock()
		return c.n, max, c.n >= 0
	}
	// Marked before the call: other page loads meanwhile show no card instead of starting du.
	if inodeCache.m == nil {
		inodeCache.m = map[int64]inodeCount{}
	}
	inodeCache.m[accountID] = inodeCount{-1, time.Now()}
	inodeCache.Unlock()
	n := -1.0 // a failure (du timed out on a huge home) is cached too, so the page does not wait each time
	if res, err := s.Agent.Call(endpoint, "account.inodes", map[string]any{"username": username, "homeDir": home}); err == nil {
		if v, ok := res["inodes"].(float64); ok {
			n = v
		}
	}
	inodeCache.Lock()
	if inodeCache.m == nil {
		inodeCache.m = map[int64]inodeCount{}
	}
	inodeCache.m[accountID] = inodeCount{int64(n), time.Now()}
	inodeCache.Unlock()
	return int64(n), max, n >= 0
}

// accountFeatureList: GET /api/account/features.
func (s *Server) accountFeatureList(w http.ResponseWriter, r *http.Request) {
	accountID, _, _, err := s.currentAccount(r)
	if err != nil {
		writeError(w, 404, "no_account", "No account")
		return
	}
	features, err := s.visibleFeatures(r, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	off := stackModulesOff(s.nodeStack(s.accountNode(accountID)))
	if !worker.ContainersOn(s.Store, accountID) {
		off["containers"] = containersOffText
	}
	if features["mail_accounts"] && s.mailFilterOff(accountID) {
		off["mailfilter"] = mailFilterOffText
	}
	writeJSON(w, 200, map[string]any{"features": features, "unavailable": off})
}

// accountSites: GET /api/account/sites.
func (s *Server) accountSites(w http.ResponseWriter, r *http.Request) {
	accountID, _, _, err := s.currentAccount(r)
	if err != nil {
		writeError(w, 404, "no_account", "No account")
		return
	}
	rows, err := s.Store.DB.Query("SELECT id,domain,document_root,php_version,engine,status FROM sites WHERE account_id=? ORDER BY id", accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var domain, root, php, engine, status string
		if rows.Scan(&id, &domain, &root, &php, &engine, &status) == nil {
			items = append(items, map[string]any{"id": id, "domain": domain, "documentRoot": root, "phpVersion": php, "engine": engine, "status": status})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// requireAccountFeature returns the user's account id when the account's feature list
// enables key. A user with no account gets a 404. A reseller gets the customer's account it
// names, if its privileges allow the feature (resellerScope).
func (s *Server) requireAccountFeature(w http.ResponseWriter, r *http.Request, key string) (int64, bool) {
	if u := currentUser(r); u != nil && u.Role == "reseller" {
		return s.resellerScope(w, r, key)
	}
	accountID, _, _, err := s.currentAccount(r)
	if err != nil {
		writeError(w, 404, "no_account", "No account")
		return 0, false
	}
	features, err := s.effectiveFeatures(accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return 0, false
	}
	if !features[key] {
		writeError(w, 403, "feature_disabled", "Feature is disabled for this account: "+key)
		return 0, false
	}
	return accountID, true
}

// accountDatabases: GET /api/account/databases.
func (s *Server) accountDatabases(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "databases")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query("SELECT id,name,username,status FROM account_databases WHERE account_id=? ORDER BY id", accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var name, username, status string
		if rows.Scan(&id, &name, &username, &status) == nil {
			items = append(items, map[string]any{"id": id, "name": name, "username": username, "status": status})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// accountBackups: GET /api/account/backups. The latest 50.
func (s *Server) accountBackups(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "backup_manager")
	if !ok {
		return
	}
	s.syncHomeBackups(accountID)
	rows, err := s.Store.DB.Query("SELECT id,type,status,size_mb,path,error,checksum,created_at,archive_format='offsite' FROM backups WHERE account_id=? ORDER BY created_at DESC, id DESC LIMIT 50", accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var typ, status, path, message, checksum string
		var size float64
		var created time.Time
		var offsite bool
		if rows.Scan(&id, &typ, &status, &size, &path, &message, &checksum, &created, &offsite) == nil {
			item := map[string]any{"id": id, "type": typ, "status": status, "sizeMb": size, "createdAt": created, "error": message}
			if typ == "home" && path != "" {
				item["file"] = "backups/" + filepath.Base(path) // as the File Manager shows it
				item["uploaded"] = status == "completed" && checksum == ""
			}
			// A provider's snapshot can be browsed and restored in part (restore by date).
			item["browsable"] = !offsite && typ == "account" && status == "completed" && strings.HasPrefix(path, "/var/backups/otono/snapshots/")
			items = append(items, item)
		}
	}
	writeJSON(w, 200, map[string]any{"items": items, "byDate": s.restoreByDate()})
}

// restoreByDate: the provider's scheduled backups are incremental snapshots, so the account
// may restore files, folders and databases from any of them by date.
func (s *Server) restoreByDate() bool {
	var mode string
	_ = s.Store.DB.QueryRow("SELECT mode FROM backup_settings WHERE id=1").Scan(&mode)
	return mode == "incremental"
}

// accountSnapshot returns the account's username, node and the path of one of its
// completed provider snapshots, or answers the error itself.
func (s *Server) accountSnapshot(w http.ResponseWriter, r *http.Request, accountID int64) (string, string, string, bool) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid backup")
		return "", "", "", false
	}
	var username, endpoint, path string
	if err := s.Store.DB.QueryRow(`SELECT a.username,n.endpoint,b.path FROM backups b JOIN accounts a ON a.id=b.account_id JOIN nodes n ON n.id=COALESCE(b.node_id,a.node_id)
		WHERE b.id=? AND b.account_id=? AND b.type='account' AND b.status='completed' AND b.path LIKE '/var/backups/otono/snapshots/%'`, id, accountID).Scan(&username, &endpoint, &path); err != nil {
		writeError(w, 404, "not_found", "Backup not found")
		return "", "", "", false
	}
	return username, endpoint, path, true
}

// accountBrowseBackup lists one folder of the home in a provider backup, and at the top
// the databases in it (current: the account still has it, so it can be restored).
func (s *Server) accountBrowseBackup(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "backup_manager")
	if !ok {
		return
	}
	if !s.restoreByDate() {
		writeError(w, 403, "not_available", "Restore by date needs incremental backups")
		return
	}
	username, endpoint, path, ok := s.accountSnapshot(w, r, accountID)
	if !ok {
		return
	}
	result, err := s.Agent.Call(endpoint, "backup.browse", map[string]any{"username": username, "path": path, "dir": r.URL.Query().Get("dir")})
	if err != nil {
		// restic's error names the repository path: the tenant gets the gist only.
		log.Printf("backup browse %s: %v", username, err)
		msg := "This folder cannot be read from the backup"
		if strings.Contains(err.Error(), "try again") {
			msg = "Another listing of this backup is running; try again"
		}
		writeError(w, 502, "agent_error", msg)
		return
	}
	current := map[string]bool{}
	if rows, err := s.Store.DB.Query("SELECT name FROM account_databases WHERE account_id=? AND status='active' UNION SELECT db_name FROM app_services WHERE account_id=? AND db_name<>''", accountID, accountID); err == nil {
		for rows.Next() {
			var name string
			if rows.Scan(&name) == nil {
				current[name] = true
			}
		}
		rows.Close()
	}
	databases := []map[string]any{}
	list, _ := result["databases"].([]any)
	for _, raw := range list {
		if name, ok := raw.(string); ok {
			databases = append(databases, map[string]any{"name": name, "current": current[name]})
		}
	}
	result["databases"] = databases
	writeJSON(w, 200, result)
}

// homeBackupBusy answers 409 when a backup or restore of the account is queued or running:
// one at a time per account.
func (s *Server) homeBackupBusy(w http.ResponseWriter, accountID int64) bool {
	var busy int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM backups WHERE account_id=? AND status IN ('queued','running','restoring')", accountID).Scan(&busy)
	if busy > 0 {
		writeError(w, 409, "backup_running", "A backup or restore of this account is already running; wait for it to finish")
		return true
	}
	return false
}

// accountCreateBackup: POST /api/account/backups. Queues a backup into the account's own
// ~/backups (type home, agent backup_home.go): it counts toward the account's disk space,
// and the agent stops it when it would not fit.
func (s *Server) accountCreateBackup(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "backup_manager")
	if !ok {
		return
	}
	if s.homeBackupBusy(w, accountID) {
		return
	}
	// The agent measures the home before it writes and refuses a full one; disk_used_mb can be
	// hours old.
	res, err := s.Store.DB.Exec("INSERT INTO backups(account_id,type,status) VALUES (?,'home','queued')", accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	id, _ := res.LastInsertId()
	if s.queueJob("backup.create", map[string]any{"backupId": id}) == 0 {
		// A row left 'queued' without a job would block every later backup of the account.
		_, _ = s.Store.DB.Exec("UPDATE backups SET status='failed' WHERE id=?", id)
		writeError(w, 500, "internal_error", "The backup could not be queued")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "backup.create", "backup", security.Itoa(id), nil)
	writeJSON(w, 202, map[string]any{"id": id})
}

// accountRestoreBackup: POST /api/account/backups/{id}/restore. Restores one of the account's
// own backups in ~/backups: its files over the home (files not in it stay) and the account's
// current databases. Backups the administrator made are restored by the administrator.
func (s *Server) accountRestoreBackup(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "backup_manager")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid backup")
		return
	}
	var status string
	if err := s.Store.DB.QueryRow("SELECT status FROM backups WHERE id=? AND account_id=?", id, accountID).Scan(&status); err != nil {
		writeError(w, 404, "not_found", "Backup not found")
		return
	}
	// A backup made by the provider is restored too, files and databases only (agent
	// backupAccountRestore); mail outside the home, certificates and zones stay as they are.
	if status != "completed" {
		writeError(w, 409, "not_restorable", "Only a completed backup can be restored")
		return
	}
	// Restore by date: a body naming paths and databases restores only those (agent
	// backupAccountRestore checks the paths again). No body: the whole backup, as before.
	var body struct {
		Paths     []string `json:"paths"`
		Databases []string `json:"databases"`
	}
	selective := false
	// A chunked body has no length: it still asks for a selective restore.
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		if !decode(w, r, &body) {
			return
		}
		selective = true
		if !s.restoreByDate() {
			writeError(w, 403, "not_available", "Restore by date needs incremental backups")
			return
		}
		if len(body.Paths) > 500 || len(body.Databases) > 500 || len(body.Paths)+len(body.Databases) == 0 {
			writeError(w, 400, "validation_failed", "Choose 1 to 500 files, folders or databases")
			return
		}
		for _, db := range body.Databases {
			if !databaseNameRE.MatchString(db) {
				writeError(w, 400, "validation_failed", "Invalid database name")
				return
			}
		}
		for _, p := range body.Paths {
			if !cleanBackupRel(p) {
				writeError(w, 400, "validation_failed", "Invalid path: "+p)
				return
			}
		}
		if _, _, _, ok := s.accountSnapshot(w, r, accountID); !ok {
			return
		}
	}
	if s.homeBackupBusy(w, accountID) {
		return
	}
	// One statement, so two requests cannot both pass the busy check above.
	res, err := s.Store.DB.Exec(`UPDATE backups SET status='restoring', error='' WHERE id=? AND status='completed'
		AND NOT EXISTS (SELECT 1 FROM (SELECT id FROM backups WHERE account_id=? AND status IN ('queued','running','restoring')) busy)`, id, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, 409, "backup_running", "A backup or restore of this account is running")
		return
	}
	job := map[string]any{"backupId": id}
	if selective {
		job["selective"], job["paths"], job["databases"] = true, body.Paths, body.Databases
	}
	raw, _ := json.Marshal(job)
	if _, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('backup.restore','queued',?)`, string(raw)); err != nil {
		// Back to 'completed': a row left 'restoring' without a job would block the account.
		_, _ = s.Store.DB.Exec("UPDATE backups SET status='completed' WHERE id=? AND status='restoring'", id)
		writeError(w, 500, "internal_error", "The restore could not be queued")
		return
	}
	var detail map[string]any
	if selective {
		detail = map[string]any{"paths": body.Paths, "databases": body.Databases}
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "backup.restore", "backup", security.Itoa(id), detail)
	writeJSON(w, 202, map[string]any{"id": id, "status": "restoring"})
}

var databaseNameRE = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)

// cleanBackupRel: a path below the home as restore by date takes it (no leading /, no
// empty, . or .. parts, no newline).
func cleanBackupRel(p string) bool {
	p = strings.Trim(p, "/")
	if p == "" || len(p) > 1024 || strings.ContainsAny(p, "\x00\n") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// accountPassword: POST /api/account/password. Any signed-in user changes the own password,
// with the current one. It ends every session of the user and all open reset links, and removes the
// linked external logins unless keepLogins is true: whoever changes a password wants others out, and
// a login that somebody else linked would still open the panel.
func (s *Server) accountPassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Current, Password string
		KeepLogins        bool
	}
	// A sign-in password is more than any token's scope: only a panel session changes it.
	if sessionFrom(r) == nil {
		writeError(w, http.StatusForbidden, "session_required", "Sign in to the panel to change the password")
		return
	}
	if !decode(w, r, &body) {
		return
	}
	var hash string
	if err := s.Store.DB.QueryRow("SELECT password_hash FROM users WHERE id=?", currentUser(r).ID).Scan(&hash); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if !s.confirmPassword(w, r, currentUser(r), body.Current) { // counted: a stolen session cannot guess it
		return
	}
	if !security.StrongPassword(body.Password, currentUser(r).Username, "") {
		writeError(w, 400, "weak_password", passwordPolicyMessage())
		return
	}
	if security.VerifyPassword(body.Password, hash) {
		writeError(w, 400, "weak_password", "The new password must differ from the current one")
		return
	}
	newHash, err := security.HashPassword(body.Password)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if _, err := s.Store.DB.Exec("UPDATE users SET password_hash=?, must_change_password=0 WHERE id=?", newHash, currentUser(r).ID); err != nil {
		writeError(w, 500, "internal_error", "The password could not be changed")
		return
	}
	s.endSessions(currentUser(r).ID)
	s.spendResets(currentUser(r).ID)
	logins := s.loginsAfterPassword(currentUser(r).ID, body.KeepLogins)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.password", "user", security.Itoa(currentUser(r).ID), map[string]any{"keepLogins": body.KeepLogins})
	notify.User(s.Store.DB, "password_changed", currentUser(r).ID, "Your Otono Panel password was changed", "The password for panel user "+currentUser(r).Username+" was changed from "+clientIP(r)+". If this was not you, contact your provider now."+logins+s.accessLeft(currentUser(r).ID))
	writeJSON(w, 200, map[string]any{"ok": true, "reauthenticate": true})
}

// homeBackupFileRE is a backup file the account area lists from ~/backups: the panel's own
// names and a downloaded copy uploaded again (a browser may add " (1)").
var homeBackupFileRE = regexp.MustCompile(`^backup-[A-Za-z0-9._() -]{1,100}\.tar\.gz$`)

// syncHomeBackups makes the account's list match ~/backups: a finished backup whose file
// was deleted (File Manager) leaves the list, and a backup file put there (an upload)
// joins it without a checksum, so its restore treats the dumps as untrusted (agent
// backupHomeRestore). When the folder cannot be read the list stays as it is.
func (s *Server) syncHomeBackups(accountID int64) {
	var home string
	if err := s.Store.DB.QueryRow("SELECT home_dir FROM accounts WHERE id=?", accountID).Scan(&home); err != nil {
		return
	}
	result, err := s.fileAgent(accountID, "file.list", "backups", nil)
	if err != nil {
		return
	}
	type file struct {
		size     float64
		modified time.Time
	}
	files := map[string]file{}
	list, _ := result["items"].([]any)
	for _, raw := range list {
		item, _ := raw.(map[string]any)
		name, _ := item["name"].(string)
		if item["type"] != "file" || !homeBackupFileRE.MatchString(name) {
			continue
		}
		size, _ := item["size"].(float64)
		modified, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(item["modified"]))
		files[name] = file{size, modified}
	}
	rows, err := s.Store.DB.Query("SELECT id,path,status FROM backups WHERE account_id=? AND type='home'", accountID)
	if err != nil {
		return
	}
	known := map[string]bool{}
	var gone []int64
	for rows.Next() {
		var id int64
		var path, status string
		if rows.Scan(&id, &path, &status) != nil {
			continue
		}
		name := filepath.Base(path)
		known[name] = true
		if _, ok := files[name]; !ok && status == "completed" && filepath.Dir(path) == home+"/backups" {
			gone = append(gone, id)
		}
	}
	rows.Close()
	for _, id := range gone {
		_, _ = s.Store.DB.Exec("DELETE FROM backups WHERE id=? AND status='completed'", id)
	}
	// While a backup runs its file appears before its row gets the path: no new rows then.
	var running int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM backups WHERE account_id=? AND status IN ('queued','running')", accountID).Scan(&running)
	for name, f := range files {
		if known[name] || running > 0 {
			continue
		}
		if f.modified.IsZero() {
			f.modified = time.Now()
		}
		_, _ = s.Store.DB.Exec(`INSERT INTO backups(account_id,type,status,size_mb,path,checksum,kind,created_at,finished_at) VALUES (?,'home','completed',?,?,'','uploaded',?,UTC_TIMESTAMP(3))`,
			accountID, f.size/1048576, home+"/backups/"+name, f.modified.UTC())
	}
}
