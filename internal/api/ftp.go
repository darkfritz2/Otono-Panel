package api

// FTP: server-wide settings (admin) and the FTP logins of accounts.

import (
	"fmt"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/worker"
)

// getFTPSettings returns the FTP limits and banner: of every server, or of the one in ?node=.
func (s *Server) getFTPSettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var maxClients, maxPerIP, passiveMin, passiveMax int
	var banner string
	var requireTLS bool
	if err := s.Store.DB.QueryRow("SELECT max_clients,max_per_ip,passive_min,passive_max,banner,require_tls FROM ftp_settings WHERE id=1").Scan(&maxClients, &maxPerIP, &passiveMin, &passiveMax, &banner, &requireTLS); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if s.ownValue(r) {
		c, ok := s.chosenServer(w, r)
		if !ok {
			return
		}
		own, has, err := worker.OwnValue(s.Store, c.id, "ftp.settings")
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if has { // the agent's form: numbers as text
			for key, dst := range map[string]*int{"maxClients": &maxClients, "maxPerIP": &maxPerIP, "passiveMin": &passiveMin, "passiveMax": &passiveMax} {
				*dst, _ = strconv.Atoi(fmt.Sprint(own[key]))
			}
			banner, _ = own["banner"].(string)
			requireTLS = own["tls"] != "optional"
		}
	}
	writeJSON(w, 200, map[string]any{"maxClients": maxClients, "maxPerIP": maxPerIP, "passiveMin": passiveMin, "passiveMax": passiveMax, "banner": banner, "requireTls": requireTLS})
}

// saveFTPSettings stores the limits and queues the FTP server reconfiguration. With ?node= they
// are that server's own, kept once it took them.
func (s *Server) saveFTPSettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		MaxClients, MaxPerIP, PassiveMin, PassiveMax int
		Banner                                       string
		RequireTLS                                   *bool
	}
	if !decode(w, r, &body) {
		return
	}
	if body.MaxClients < 1 || body.MaxPerIP < 1 || body.PassiveMin < 1024 || body.PassiveMax <= body.PassiveMin || body.PassiveMax > 65535 {
		writeError(w, 400, "validation_failed", "Invalid FTP limits or passive port range")
		return
	}
	body.Banner = strings.TrimSpace(body.Banner)
	if len(body.Banner) > 255 || body.Banner == "%" || strings.ContainsFunc(body.Banner, unicode.IsControl) {
		writeError(w, 400, "validation_failed", "The banner is one line of at most 255 bytes")
		return
	}
	var requireTLS bool // as it was, for a caller that does not send it
	if body.RequireTLS != nil {
		requireTLS = *body.RequireTLS
	} else if err := s.Store.DB.QueryRow("SELECT require_tls FROM ftp_settings WHERE id=1").Scan(&requireTLS); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	job := map[string]any{"maxClients": body.MaxClients, "maxPerIP": body.MaxPerIP, "passiveMin": body.PassiveMin, "passiveMax": body.PassiveMax, "banner": body.Banner, "tlsOptional": !requireTLS}
	if s.ownValue(r) {
		c, ok := s.settingServer(w, r, "ftp.settings", "ftp.settings", nil, true)
		if !ok {
			return
		}
		job["nodeId"] = c.id
	} else if _, err := s.Store.DB.Exec(`UPDATE ftp_settings SET max_clients=?,max_per_ip=?,passive_min=?,passive_max=?,banner=?,require_tls=? WHERE id=1`, body.MaxClients, body.MaxPerIP, body.PassiveMin, body.PassiveMax, body.Banner, requireTLS); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if s.queueJob("ftp.settings", job) == 0 {
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	writeJSON(w, 202, map[string]any{"ok": true})
}

// deleteFTP removes an FTP login the caller owns.
func (s *Server) deleteFTP(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "ftp_accounts")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid FTP account")
		return
	}
	if !s.ownedRow(w, scope, ownerFTP, id) {
		return
	}
	var username string
	var nodeID int64
	if err := s.Store.DB.QueryRow("SELECT f.username,a.node_id FROM ftp_accounts f JOIN accounts a ON a.id=f.account_id WHERE f.id=?", id).Scan(&username, &nodeID); err != nil {
		writeError(w, 404, "not_found", "FTP account not found")
		return
	}
	// The job first: without it the login would keep working with no row in the panel.
	// The server, not the account: its row is gone when the job runs, and with an account id the
	// job would wait behind that account's backup while the login still works.
	if s.queueJob("ftp.delete", map[string]any{"username": username, "nodeId": nodeID}) == 0 {
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	if _, err := s.Store.DB.Exec("DELETE FROM ftp_accounts WHERE id=?", id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// listFTP returns FTP logins: all for an admin, own for an account.
func (s *Server) listFTP(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "ftp_accounts")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT f.id,f.account_id,a.domain,f.username,f.home_dir,f.status,f.created_at FROM ftp_accounts f JOIN accounts a ON a.id=f.account_id
		WHERE (?=0 OR f.account_id=?) ORDER BY f.id DESC`, scope, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, accountID int64
		var domain, username, home, status string
		var created any
		if rows.Scan(&id, &accountID, &domain, &username, &home, &status, &created) == nil {
			items = append(items, map[string]any{"id": id, "accountId": accountID, "domain": domain, "username": username, "homeDir": home, "status": status, "createdAt": created})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// createFTP creates the account's main FTP user or an extra virtual login. The
// password is returned once, in this response.
func (s *Server) createFTP(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "ftp_accounts")
	if !ok {
		return
	}
	var body struct {
		AccountID                  int64 `json:"accountId"`
		Login, Directory, Password string
	}
	if !decode(w, r, &body) {
		return
	}
	if scope != 0 {
		body.AccountID = scope
	}
	if strings.TrimSpace(body.Login) != "" && !s.underLimitFor(w, body.AccountID, "max_ftp", "SELECT COUNT(*) FROM ftp_accounts WHERE account_id=?") {
		return
	}
	var username, home, domain string
	if err := s.Store.DB.QueryRow("SELECT username,home_dir,domain FROM accounts WHERE id=? AND status<>'terminated'", body.AccountID).Scan(&username, &home, &domain); err != nil {
		writeError(w, 400, "invalid_account", "Account not found")
		return
	}
	// No login: the account's main FTP user (Linux username, whole home).
	// With a login: an extra virtual user login@domain jailed to a home subdirectory.
	ftpUser, ftpHome := username, home
	if login := strings.ToLower(strings.TrimSpace(body.Login)); login != "" {
		if !ftpLoginRE.MatchString(login) {
			writeError(w, 400, "validation_failed", "Login may use a-z, 0-9, dot, dash and underscore")
			return
		}
		dir := strings.Trim(strings.TrimSpace(body.Directory), "/")
		if dir == "" {
			dir = login
		}
		if strings.Contains(dir, "..") || strings.ContainsAny(dir, "\r\n\x00") || !safeFilePath(dir) {
			writeError(w, 400, "validation_failed", "Invalid directory")
			return
		}
		ftpUser, ftpHome = login+"@"+domain, home+"/"+path.Clean(dir)
	}
	password := body.Password
	if password == "" {
		password = security.RandomToken(18)
	}
	// The agent gives the password to pure-pw as one line on stdin, and refuses ":" too.
	if len(password) < 12 || strings.ContainsAny(password, ":\r\n") {
		writeError(w, 400, "weak_password", "Password must be at least 12 characters without ':'")
		return
	}
	res, err := s.Store.DB.Exec(`INSERT INTO ftp_accounts(account_id,username,home_dir,status) VALUES (?,?,?,'pending')`, body.AccountID, ftpUser, ftpHome)
	if err != nil {
		writeError(w, 409, "conflict", "FTP account exists")
		return
	}
	id, _ := res.LastInsertId()
	if s.queueJob("ftp.create", map[string]any{"ftpId": id, "password": password}) == 0 {
		_, _ = s.Store.DB.Exec("DELETE FROM ftp_accounts WHERE id=?", id)
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	writeJSON(w, 202, map[string]any{"id": id, "username": ftpUser, "homeDir": ftpHome, "password": password})
}

// ftpLoginRE is the local part of a virtual FTP login (login@domain).
var ftpLoginRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
