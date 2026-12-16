package api

import (
	"net/http"
	"net/mail"
	"path"
	"strings"

	"otonopanel/v3/internal/security"
)

// leechMaxPerAccount bounds the scan: each folder reads up to 32 MB of every site log.
const leechMaxPerAccount = 10

// Leech protection settings per protected directory. The scan itself runs in
// securitysched every five minutes.

// cleanLeechPath normalises a protected folder path relative to the home.
func cleanLeechPath(value string) (string, bool) {
	value = strings.Trim(strings.TrimSpace(value), "/")
	if value == "" || len(value) > 500 || !safeFilePath(value) || strings.ContainsAny(value, "\r\n\x00") {
		return "", false
	}
	return path.Clean(value), true
}

// leech lists (GET), sets (PUT) or removes (DELETE) leech protection of a folder.
// A folder can be protected only after directory privacy is on for it.
func (s *Server) leech(w http.ResponseWriter, r *http.Request, accountID int64) {
	switch r.Method {
	case http.MethodGet:
		rows, err := s.Store.DB.Query("SELECT id,path,max_logins,notify_email FROM leech_protection WHERE account_id=? ORDER BY path", accountID)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		items := []map[string]any{}
		for rows.Next() {
			var id int64
			var p, email string
			var max int
			if rows.Scan(&id, &p, &max, &email) == nil {
				items = append(items, map[string]any{"id": id, "path": p, "maxLogins": max, "notifyEmail": email})
			}
		}
		rows.Close()
		events := []map[string]any{}
		if rows, err := s.Store.DB.Query("SELECT path,login,addresses,created_at FROM leech_events WHERE account_id=? ORDER BY id DESC LIMIT 50", accountID); err == nil {
			for rows.Next() {
				var p, login string
				var addresses int
				var created any
				if rows.Scan(&p, &login, &addresses, &created) == nil {
					events = append(events, map[string]any{"path": p, "login": login, "addresses": addresses, "createdAt": created})
				}
			}
			rows.Close()
		}
		writeJSON(w, 200, map[string]any{"items": items, "events": events, "windowHours": 2})
	case http.MethodPut:
		var body struct {
			Path        string `json:"path"`
			MaxLogins   int    `json:"maxLogins"`
			NotifyEmail string `json:"notifyEmail"`
		}
		if !decode(w, r, &body) {
			return
		}
		p, ok := cleanLeechPath(body.Path)
		if !ok {
			writeError(w, 400, "validation_failed", "Invalid path")
			return
		}
		if body.MaxLogins < 1 || body.MaxLogins > 10000 {
			writeError(w, 400, "validation_failed", "Logins must be between 1 and 10000")
			return
		}
		email := strings.TrimSpace(body.NotifyEmail)
		if email != "" {
			if addr, err := mail.ParseAddress(email); err != nil || addr.Address != email || len(email) > 255 {
				writeError(w, 400, "validation_failed", "Invalid email address")
				return
			}
		}
		var existing, same int
		_ = s.Store.DB.QueryRow("SELECT COUNT(*),COALESCE(SUM(path=?),0) FROM leech_protection WHERE account_id=?", p, accountID).Scan(&existing, &same)
		if same == 0 && existing >= leechMaxPerAccount {
			writeError(w, 409, "limit_reached", "At most 10 folders per account can have leech protection")
			return
		}
		// The directory must be protected already: status comes from the agent.
		status, err := s.fileAgent(accountID, "directory.privacy", p, map[string]any{"action": "status"})
		if err != nil {
			writeError(w, 502, "agent_error", err.Error())
			return
		}
		if enabled, _ := status["enabled"].(bool); !enabled {
			writeError(w, 409, "not_protected", "Enable directory privacy on this folder first")
			return
		}
		if _, err := s.Store.DB.Exec(`INSERT INTO leech_protection(account_id,path,max_logins,notify_email) VALUES (?,?,?,?)
			ON DUPLICATE KEY UPDATE max_logins=VALUES(max_logins),notify_email=VALUES(notify_email)`, accountID, p, body.MaxLogins, email); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "leech.set", "account", security.Itoa(accountID), map[string]any{"path": p, "maxLogins": body.MaxLogins})
		writeJSON(w, 200, map[string]any{"path": p, "maxLogins": body.MaxLogins, "notifyEmail": email})
	case http.MethodDelete:
		p, ok := cleanLeechPath(r.URL.Query().Get("path"))
		if !ok {
			writeError(w, 400, "validation_failed", "Invalid path")
			return
		}
		if _, err := s.Store.DB.Exec("DELETE FROM leech_protection WHERE account_id=? AND path=?", accountID, p); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "leech.remove", "account", security.Itoa(accountID), map[string]any{"path": p})
		writeJSON(w, 200, map[string]any{"removed": true})
	default:
		writeError(w, 405, "method_not_allowed", "Method not allowed")
	}
}

// leechReenable lets a login that leech protection disabled sign in again.
func (s *Server) leechReenable(w http.ResponseWriter, r *http.Request, accountID int64) {
	var body struct {
		Path string `json:"path"`
		User string `json:"user"`
	}
	if !decode(w, r, &body) {
		return
	}
	p, ok := cleanLeechPath(body.Path)
	if !ok {
		writeError(w, 400, "validation_failed", "Invalid path")
		return
	}
	result, err := s.fileAgent(accountID, "leech.reenable", p, map[string]any{"privacyUser": body.User})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	if enabled, _ := result["enabled"].(bool); enabled {
		_, _ = s.Store.DB.Exec(`INSERT INTO leech_reenables(account_id,path,login,reenabled_at) VALUES (?,?,?,UTC_TIMESTAMP(3))
			ON DUPLICATE KEY UPDATE reenabled_at=VALUES(reenabled_at)`, accountID, p, body.User)
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "leech.reenable", "account", security.Itoa(accountID), map[string]any{"path": p, "user": body.User})
	writeJSON(w, 200, result)
}

// accountLeech is the account entry (feature directory_privacy).
func (s *Server) accountLeech(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "directory_privacy")
	if !ok {
		return
	}
	s.leech(w, r, accountID)
}

// accountLeechReenable re-enables a login in the caller's own account.
func (s *Server) accountLeechReenable(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "directory_privacy")
	if !ok {
		return
	}
	s.leechReenable(w, r, accountID)
}

// adminLeech is the admin entry: the account comes from ?accountId=.
func (s *Server) adminLeech(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, err := parseInt64(r.URL.Query().Get("accountId"))
	if err != nil {
		writeError(w, 400, "invalid_account", "Invalid account")
		return
	}
	s.leech(w, r, accountID)
}

// adminLeechReenable re-enables a login in the account from ?accountId=.
func (s *Server) adminLeechReenable(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, err := parseInt64(r.URL.Query().Get("accountId"))
	if err != nil {
		writeError(w, 400, "invalid_account", "Invalid account")
		return
	}
	s.leechReenable(w, r, accountID)
}
