package api

import (
	"fmt"
	"net/http"
	"strings"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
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
	if action != "getusage" { // that one only reads, once a day for every account
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "whmcs."+firstRunes(action, 40), "account", security.Itoa(accountID), map[string]any{"domain": firstRunes(domain, 200), "username": firstRunes(username, 40)})
	}
	// WHMCS reads the result field: errors are HTTP 200 with result=error.
	fail := func(message string) { writeJSON(w, 200, map[string]any{"result": "error", "message": message}) }
	switch action {
	case "getusage":
		if accountID == 0 {
			fail("account not found")
			return
		}
		var disk, bandwidth, diskLimit, bandwidthLimit int64
		var status string
		_ = s.Store.DB.QueryRow("SELECT a.disk_used_mb,a.bandwidth_used_mb,"+store.AccountLimitsSQL+",a.status FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?", accountID).Scan(&disk, &bandwidth, &diskLimit, &bandwidthLimit, &status)
		writeJSON(w, 200, map[string]any{"result": "success", "accountid": accountID, "diskused": disk, "disklimit": diskLimit, "bwused": bandwidth, "bwlimit": bandwidthLimit, "status": status})
	case "suspendaccount", "unsuspendaccount":
		if accountID == 0 {
			fail("account not found")
			return
		}
		if message := s.whmcsAccountJob(r, accountID, strings.TrimSuffix(action, "account")); message != "" {
			fail(message)
			return
		}
		writeJSON(w, 200, map[string]any{"result": "success", "accountid": accountID})
	case "terminateaccount":
		// Terminated accounts are deleted, so a repeated terminate finds nothing: report success.
		if accountID == 0 {
			writeJSON(w, 200, map[string]any{"result": "success", "message": "account not found (already terminated)"})
			return
		}
		if message := s.whmcsAccountJob(r, accountID, "terminate"); message != "" {
			fail(message)
			return
		}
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
		// As a password reset: whoever is signed in with the old password, or linked a login, is out.
		var ownerID int64
		if err := s.Store.DB.QueryRow("SELECT user_id FROM accounts WHERE id=?", accountID).Scan(&ownerID); err != nil {
			fail("the password was changed, but open sessions could not be ended")
			return
		}
		s.endSessions(ownerID)
		s.spendResets(ownerID)
		s.dropIdentities(ownerID)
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
		var packageID int64
		packageName := field("package")
		_ = s.Store.DB.QueryRow("SELECT id FROM packages WHERE name=?", packageName).Scan(&packageID)
		if packageID == 0 {
			_ = s.Store.DB.QueryRow("SELECT id FROM packages ORDER BY id LIMIT 1").Scan(&packageID)
		}
		if packageID == 0 {
			fail("package missing")
			return
		}
		nodeID, address, err := s.defaultAccountNode()
		if err != nil {
			fail(err.Error())
			return
		}
		if message := newAccountNameError(username, domain); message != "" {
			fail(message)
			return
		}
		if s.reservedUsername(username) {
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
		res, err = tx.Exec("INSERT INTO accounts(user_id,package_id,node_id,feature_list_id,domain,username,home_dir,status,ip_address) VALUES (?,?,?,?,?,?,?,'pending',?)", userID, packageID, nodeID, featureListID, domain, username, home, address)
		if err != nil {
			fail("domain or username exists")
			return
		}
		newAccountID, _ := res.LastInsertId()
		if _, err := tx.Exec("INSERT INTO sites(account_id,node_id,domain,type,document_root,php_version,engine,status) VALUES (?,?,?,'main',?,'8.3',?,'pending')", newAccountID, nodeID, domain, home+"/public_html", s.defaultEngine(nodeID)); err != nil {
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

// whmcsReason is accounts.suspend_reason of an account that WHMCS suspended.
const whmcsReason = "Suspended by WHMCS"

// whmcsAccountJob queues suspend, unsuspend or terminate with the status rules of
// accountAction. It returns an error text, or "" (also when the account is already there:
// WHMCS repeats its calls).
func (s *Server) whmcsAccountJob(r *http.Request, accountID int64, action string) string {
	var username, home, domain, status string
	var prevent bool
	if err := s.Store.DB.QueryRow("SELECT username,home_dir,domain,status,prevent_unsuspend FROM accounts WHERE id=?", accountID).Scan(&username, &home, &domain, &status, &prevent); err != nil {
		return "account not found"
	}
	pending := map[string]string{"suspend": "suspending", "unsuspend": "unsuspending", "terminate": "terminating"}[action]
	if action == "suspend" && (status == pending || status == "suspended") {
		// Its own reason also on an account that is suspended already: one suspended for its bandwidth
		// would else come back by itself (metricssched/bandwidth.go).
		if _, err := s.Store.DB.Exec("UPDATE accounts SET suspend_reason=? WHERE id=?", whmcsReason, accountID); err != nil {
			return err.Error()
		}
	}
	switch {
	case status == pending, action == "suspend" && status == "suspended", action == "unsuspend" && status == "active":
		return ""
	case status == "suspending", status == "unsuspending", status == "terminating", status == "transferring":
		return "another operation is running on the account"
	case action == "suspend" && status != "active", action == "unsuspend" && status != "suspended":
		return "the account is " + status
	case action == "unsuspend" && prevent:
		return "unsuspend protection is enabled"
	}
	if reason := s.preHook(r, "pre.account."+action, map[string]any{"accountId": accountID, "domain": domain, "username": username, "source": "whmcs"}); reason != "" {
		return reason
	}
	if _, err := s.Store.DB.Exec("UPDATE accounts SET status=?, suspend_reason=IF(?='suspend',?,suspend_reason), updated_at=UTC_TIMESTAMP(3) WHERE id=?", pending, action, whmcsReason, accountID); err != nil {
		return err.Error()
	}
	if err := s.queueAccountJob("account."+action, accountID, map[string]any{"accountId": accountID, "username": username, "homeDir": home, "domain": domain, "previousStatus": status}, false); err != nil {
		_, _ = s.Store.DB.Exec("UPDATE accounts SET status=? WHERE id=?", status, accountID)
		return err.Error()
	}
	return ""
}
