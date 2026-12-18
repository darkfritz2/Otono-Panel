package api

import (
	"fmt"
	"net/http"
	"strings"

	"otonopanel/v3/internal/security"
)

// whmcs implements a compact WHMCS server-module style endpoint. Authenticate
// it with a Bearer token carrying the "whmcs" scope.
func (s *Server) whmcs(w http.ResponseWriter, r *http.Request) {
	// The middleware checks the "whmcs" scope only for tokens; a cookie session of
	// any role reaches here too, and these actions change any account.
	if !requireAdmin(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, 405, "method_not_allowed", "POST required")
		return
	}
	var body map[string]any
	if strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil {
			writeError(w, 400, "validation_failed", "Invalid form body")
			return
		}
		body = map[string]any{}
		for key, values := range r.PostForm {
			if len(values) > 0 {
				body[key] = values[0]
			}
		}
	} else if !decode(w, r, &body) {
		return
	}
	// field returns a body value as text; a missing or null value is "", not "<nil>".
	field := func(key string) string {
		if v, ok := body[key]; ok && v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	action := strings.ToLower(field("action"))
	domain := strings.ToLower(strings.TrimSpace(field("domain")))
	username := strings.ToLower(strings.TrimSpace(field("username")))
	accountID := int64(0)
	if domain != "" {
		_ = s.Store.DB.QueryRow("SELECT id FROM accounts WHERE domain=?", domain).Scan(&accountID)
	}
	if accountID == 0 && username != "" {
		_ = s.Store.DB.QueryRow("SELECT id FROM accounts WHERE username=?", username).Scan(&accountID)
	}
	// WHMCS reads the result field: errors are HTTP 200 with result=error.
	fail := func(message string) { writeJSON(w, 200, map[string]any{"result": "error", "message": message}) }
	switch action {
	case "getusage":
		if accountID == 0 {
			fail("account not found")
			return
		}
		var disk, bandwidth int64
		var status string
		_ = s.Store.DB.QueryRow("SELECT disk_used_mb,bandwidth_used_mb,status FROM accounts WHERE id=?", accountID).Scan(&disk, &bandwidth, &status)
		writeJSON(w, 200, map[string]any{"result": "success", "accountid": accountID, "diskused": disk, "disklimit": 0, "bwused": bandwidth, "bwlimit": 0, "status": status})
	case "suspendaccount":
		if accountID == 0 {
			fail("account not found")
			return
		}
		if reason := s.preHook(r, "pre.account.suspend", map[string]any{"accountId": accountID, "domain": domain, "username": username, "source": "whmcs"}); reason != "" {
			fail(reason)
			return
		}
		_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.suspend','queued',?)`, fmt.Sprintf(`{"accountId":%d,"previousStatus":"active"}`, accountID))
		writeJSON(w, 200, map[string]any{"result": "success", "accountid": accountID})
	case "unsuspendaccount":
		if accountID == 0 {
			fail("account not found")
			return
		}
		if reason := s.preHook(r, "pre.account.unsuspend", map[string]any{"accountId": accountID, "domain": domain, "username": username, "source": "whmcs"}); reason != "" {
			fail(reason)
			return
		}
		_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.unsuspend','queued',?)`, fmt.Sprintf(`{"accountId":%d}`, accountID))
		writeJSON(w, 200, map[string]any{"result": "success", "accountid": accountID})
	case "terminateaccount":
		// Terminated accounts are deleted, so a repeated terminate finds nothing: report success.
		if accountID == 0 {
			writeJSON(w, 200, map[string]any{"result": "success", "message": "account not found (already terminated)"})
			return
		}
		if reason := s.preHook(r, "pre.account.terminate", map[string]any{"accountId": accountID, "domain": domain, "username": username, "source": "whmcs"}); reason != "" {
			fail(reason)
			return
		}
		_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.terminate','queued',?)`, fmt.Sprintf(`{"accountId":%d}`, accountID))
		writeJSON(w, 200, map[string]any{"result": "success", "accountid": accountID})
	case "changepassword":
		if accountID == 0 {
			fail("account not found")
			return
		}
		password := field("password")
		if !security.StrongPassword(password, username, domain) {
			fail("weak password")
			return
		}
		hash, err := security.HashPassword(password)
		if err != nil {
			fail("password hashing failed")
			return
		}
		_, err = s.Store.DB.Exec("UPDATE users u JOIN accounts a ON a.user_id=u.id SET u.password_hash=? WHERE a.id=?", hash, accountID)
		if err != nil {
			fail(err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"result": "success", "accountid": accountID})
	case "changepackage":
		if accountID == 0 {
			fail("account not found")
			return
		}
		packageName := field("package")
		var packageID int64
		if packageName != "" {
			_ = s.Store.DB.QueryRow("SELECT id FROM packages WHERE name=?", packageName).Scan(&packageID)
		}
		if packageID == 0 {
			fail("package not found")
			return
		}
		_, _ = s.Store.DB.Exec("UPDATE accounts SET package_id=? WHERE id=?", packageID, accountID)
		s.Store.QueuePHPSiteApply(accountID)
		_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.package','queued',?)`, fmt.Sprintf(`{"accountId":%d,"packageId":%d}`, accountID, packageID))
		writeJSON(w, 200, map[string]any{"result": "success", "accountid": accountID})
	case "createbackup":
		if accountID == 0 {
			fail("account not found")
			return
		}
		res, err := s.Store.DB.Exec("INSERT INTO backups(account_id,type,kind,status) VALUES (?,'account','full','queued')", accountID)
		if err != nil {
			fail(err.Error())
			return
		}
		id, _ := res.LastInsertId()
		_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('backup.create','queued',?)`, fmt.Sprintf(`{"backupId":%d,"snapshot":true,"incremental":false}`, id))
		writeJSON(w, 200, map[string]any{"result": "success", "accountid": accountID, "backupid": id})
	case "createaccount":
		if domain == "" || username == "" || field("password") == "" {
			fail("domain, username and password are required")
			return
		}
		email := field("email")
		if email == "" {
			email = "hostmaster@" + domain
		}
		if !security.StrongPassword(field("password"), username, domain) {
			fail("weak password")
			return
		}
		var packageID, nodeID int64
		packageName := field("package")
		_ = s.Store.DB.QueryRow("SELECT id FROM packages WHERE name=?", packageName).Scan(&packageID)
		if packageID == 0 {
			_ = s.Store.DB.QueryRow("SELECT id FROM packages ORDER BY id LIMIT 1").Scan(&packageID)
		}
		_ = s.Store.DB.QueryRow("SELECT id FROM nodes ORDER BY id LIMIT 1").Scan(&nodeID)
		if packageID == 0 || nodeID == 0 {
			fail("package or node missing")
			return
		}
		if reservedUsername(username) {
			fail("username is reserved")
			return
		}
		if reason := s.preHook(r, "pre.account.create", map[string]any{"domain": domain, "username": username, "package": packageName, "source": "whmcs"}); reason != "" {
			fail(reason)
			return
		}
		hash, err := security.HashPassword(field("password"))
		if err != nil {
			fail("hash failed")
			return
		}
		tx, err := s.Store.DB.Begin()
		if err != nil {
			fail(err.Error())
			return
		}
		defer tx.Rollback()
		res, err := tx.Exec("INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,?,'account','active')", username, email, hash)
		if err != nil {
			fail("username or email exists")
			return
		}
		userID, _ := res.LastInsertId()
		home := "/home/" + username
		var featureListID int64
		_ = tx.QueryRow("SELECT COALESCE(feature_list_id,0) FROM packages WHERE id=?", packageID).Scan(&featureListID)
		if featureListID == 0 {
			_ = tx.QueryRow("SELECT id FROM feature_lists WHERE name='default'").Scan(&featureListID)
		}
		res, err = tx.Exec("INSERT INTO accounts(user_id,package_id,node_id,feature_list_id,domain,username,home_dir,status,ip_address) VALUES (?,?,?,?,?,?,?,'pending','127.0.0.1')", userID, packageID, nodeID, featureListID, domain, username, home)
		if err != nil {
			fail("domain or username exists")
			return
		}
		newAccountID, _ := res.LastInsertId()
		if _, err := tx.Exec("INSERT INTO sites(account_id,node_id,domain,type,document_root,php_version,engine,status) VALUES (?,?,?,'main',?,'8.3','apache','pending')", newAccountID, nodeID, domain, home+"/public_html"); err != nil {
			fail(err.Error())
			return
		}
		if err := tx.Commit(); err != nil {
			fail(err.Error())
			return
		}
		_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.provision','queued',?)`, fmt.Sprintf(`{"accountId":%d}`, newAccountID))
		writeJSON(w, 200, map[string]any{"result": "success", "accountid": newAccountID, "username": username, "domain": domain})
	default:
		fail("unknown action")
	}
}
