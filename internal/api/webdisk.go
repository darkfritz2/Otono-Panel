package api

// Web Disk: WebDAV logins of an account, each limited to a folder of the home. A
// webdisk.sync job writes the logins to the node.

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"otonopanel/v3/internal/security"
)

// webdiskLoginRE is a Web Disk login name.
var webdiskLoginRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

const ownerWebdisk = "SELECT account_id FROM webdisk_accounts WHERE id=?"

// validWebdiskDir accepts "" (the home) or a clean relative path inside it.
func validWebdiskDir(dir string) bool {
	if dir == "" {
		return true
	}
	if len(dir) > 255 || strings.HasPrefix(dir, "/") || strings.ContainsAny(dir, "\x00\r\n\\") {
		return false
	}
	clean := filepath.ToSlash(filepath.Clean(dir))
	return clean == dir && clean != "." && clean != ".." && !strings.HasPrefix(clean, "../")
}

// listWebdisk returns the account's Web Disk logins and the addresses to connect to.
func (s *Server) listWebdisk(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "web_disk")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query("SELECT id,login,directory,read_only,created_at FROM webdisk_accounts WHERE account_id=? ORDER BY login", accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var login, dir string
		var readOnly bool
		var created time.Time
		if rows.Scan(&id, &login, &dir, &readOnly, &created) == nil {
			items = append(items, map[string]any{"id": id, "login": login, "directory": dir, "readOnly": readOnly, "createdAt": created})
		}
	}
	urls := []string{}
	if siteRows, err := s.Store.DB.Query("SELECT domain FROM sites WHERE account_id=? AND status NOT IN ('suspended','terminated') ORDER BY domain", accountID); err == nil {
		for siteRows.Next() {
			var domain string
			if siteRows.Scan(&domain) == nil {
				urls = append(urls, "https://"+domain+"/.webdisk/")
			}
		}
		siteRows.Close()
	}
	writeJSON(w, 200, map[string]any{"items": items, "urls": urls})
}

type webdiskBody struct {
	Login     string  `json:"login"`
	Password  *string `json:"password"`
	Directory *string `json:"directory"`
	ReadOnly  *bool   `json:"readOnly"`
}

// createWebdisk adds a login (at most 20 per account) and queues the sync.
func (s *Server) createWebdisk(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "web_disk")
	if !ok {
		return
	}
	if s.moduleOff(w, accountID, "web_disk") {
		return
	}
	var body webdiskBody
	if !decode(w, r, &body) {
		return
	}
	body.Login = strings.ToLower(strings.TrimSpace(body.Login))
	if !webdiskLoginRE.MatchString(body.Login) {
		writeError(w, 400, "validation_failed", "Login: lowercase letters, digits, dot, dash, underscore (max 64)")
		return
	}
	if body.Password == nil {
		writeError(w, 400, "validation_failed", "Password is required")
		return
	}
	dir, readOnly := "", false
	if body.Directory != nil {
		dir = strings.Trim(strings.TrimSpace(*body.Directory), "/")
	}
	if body.ReadOnly != nil {
		readOnly = *body.ReadOnly
	}
	if !validWebdiskDir(dir) {
		writeError(w, 400, "validation_failed", "Directory must be a folder inside the home")
		return
	}
	hash, ok := webdiskHash(w, *body.Password)
	if !ok {
		return
	}
	var count int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM webdisk_accounts WHERE account_id=?", accountID).Scan(&count)
	if count >= 20 {
		writeError(w, 409, "limit_reached", "At most 20 Web Disk logins per account")
		return
	}
	if err := s.ensureWebdiskPort(accountID); err != nil {
		writeError(w, 503, "no_port", err.Error())
		return
	}
	res, err := s.Store.DB.Exec("INSERT INTO webdisk_accounts(account_id,login,password_hash,directory,read_only) VALUES (?,?,?,?,?)", accountID, body.Login, hash, dir, readOnly)
	if err != nil {
		writeError(w, 409, "conflict", "This login exists")
		return
	}
	id, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "webdisk.create", "webdisk", security.Itoa(id), map[string]any{"accountId": accountID, "login": body.Login, "directory": dir, "readOnly": readOnly})
	writeJSON(w, 202, map[string]any{"id": id, "jobId": s.queueWebdiskSync(accountID)})
}

// updateWebdisk changes the password, folder or read-only flag of a login the caller owns.
func (s *Server) updateWebdisk(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "web_disk")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid Web Disk login")
		return
	}
	if !s.ownedRow(w, scope, ownerWebdisk, id) {
		return
	}
	var body webdiskBody
	if !decode(w, r, &body) {
		return
	}
	var accountID int64
	_ = s.Store.DB.QueryRow(ownerWebdisk, id).Scan(&accountID)
	// Everything is checked before anything is written.
	dir, hash := "", ""
	if body.Directory != nil {
		dir = strings.Trim(strings.TrimSpace(*body.Directory), "/")
		if !validWebdiskDir(dir) {
			writeError(w, 400, "validation_failed", "Directory must be a folder inside the home")
			return
		}
	}
	if body.Password != nil {
		if hash, ok = webdiskHash(w, *body.Password); !ok {
			return
		}
	}
	changes := map[string]any{}
	if body.Directory != nil {
		_, _ = s.Store.DB.Exec("UPDATE webdisk_accounts SET directory=? WHERE id=?", dir, id)
		changes["directory"] = dir
	}
	if body.ReadOnly != nil {
		_, _ = s.Store.DB.Exec("UPDATE webdisk_accounts SET read_only=? WHERE id=?", *body.ReadOnly, id)
		changes["readOnly"] = *body.ReadOnly
	}
	if hash != "" {
		_, _ = s.Store.DB.Exec("UPDATE webdisk_accounts SET password_hash=? WHERE id=?", hash, id)
		changes["password"] = "changed"
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "webdisk.update", "webdisk", security.Itoa(id), changes)
	writeJSON(w, 202, map[string]any{"ok": true, "jobId": s.queueWebdiskSync(accountID)})
}

// deleteWebdisk removes a login the caller owns and queues the sync.
func (s *Server) deleteWebdisk(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "web_disk")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid Web Disk login")
		return
	}
	if !s.ownedRow(w, scope, ownerWebdisk, id) {
		return
	}
	var accountID int64
	_ = s.Store.DB.QueryRow(ownerWebdisk, id).Scan(&accountID)
	_, _ = s.Store.DB.Exec("DELETE FROM webdisk_accounts WHERE id=?", id)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "webdisk.delete", "webdisk", security.Itoa(id), nil)
	writeJSON(w, 202, map[string]any{"ok": true, "jobId": s.queueWebdiskSync(accountID)})
}

// webdiskHash checks the password length and returns its bcrypt hash. bcrypt reads at
// most 72 bytes, hence the upper limit.
func webdiskHash(w http.ResponseWriter, password string) (string, bool) {
	if len(password) < 8 || len(password) > 72 {
		writeError(w, 400, "validation_failed", "Password must be 8 to 72 characters")
		return "", false
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return "", false
	}
	return string(hash), true
}

// ensureWebdiskPort gives the account a free port in 29000..29999 (a unique index decides).
func (s *Server) ensureWebdiskPort(accountID int64) error {
	var port sql.NullInt64
	if err := s.Store.DB.QueryRow("SELECT webdisk_port FROM accounts WHERE id=?", accountID).Scan(&port); err != nil {
		return err
	}
	if port.Valid {
		return nil
	}
	for i := int64(0); i < 1000; i++ {
		candidate := 29000 + (accountID+i)%1000
		if _, err := s.Store.DB.Exec("UPDATE accounts SET webdisk_port=? WHERE id=? AND webdisk_port IS NULL", candidate, accountID); err == nil {
			return nil
		}
	}
	return errors.New("no free Web Disk port")
}

// queueWebdiskSync queues the job that writes the account's logins to the node.
func (s *Server) queueWebdiskSync(accountID int64) int64 {
	res, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('webdisk.sync','queued',?)`, fmt.Sprintf(`{"accountId":%d}`, accountID))
	if err != nil {
		return 0
	}
	id, _ := res.LastInsertId()
	return id
}
