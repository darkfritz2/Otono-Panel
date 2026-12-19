package api

// Directory privacy (password-protected folders) and the IP blocker. Both write
// .htaccess rules through the agent, so neither works on OpenLiteSpeed.

import (
	"fmt"
	"net/http"
	"net/netip"
)

// directoryPrivacyStatus reports whether a folder is password-protected.
func (s *Server) directoryPrivacyStatus(w http.ResponseWriter, r *http.Request, accountID int64) {
	if path := r.URL.Query().Get("path"); path != "" && !safeFilePath(path) {
		writeError(w, 400, "validation_failed", "Invalid path")
		return
	}
	result, err := s.fileAgent(accountID, "directory.privacy", r.URL.Query().Get("path"), map[string]any{"action": "status"})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// directoryPrivacyEnable protects a folder with a user name and password.
func (s *Server) directoryPrivacyEnable(w http.ResponseWriter, r *http.Request, accountID int64) {
	var body struct{ Path, Username, Password string }
	if !decode(w, r, &body) {
		return
	}
	if body.Path == "" || !safeFilePath(body.Path) {
		writeError(w, 400, "validation_failed", "Invalid path")
		return
	}
	// On OpenLiteSpeed the agent turns the .htaccess password into vhost config within
	// about 30 seconds (ols_access.go, olsHtaccessWatch).
	result, err := s.fileAgent(accountID, "directory.privacy", body.Path, map[string]any{"action": "enable", "privacyUser": body.Username, "password": body.Password})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// directoryPrivacyDisable removes the protection of a folder.
func (s *Server) directoryPrivacyDisable(w http.ResponseWriter, r *http.Request, accountID int64) {
	var body struct{ Path string }
	if !decode(w, r, &body) {
		return
	}
	if body.Path == "" || !safeFilePath(body.Path) {
		writeError(w, 400, "validation_failed", "Invalid path")
		return
	}
	result, err := s.fileAgent(accountID, "directory.privacy", body.Path, map[string]any{"action": "disable"})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// adminDirectoryPrivacy is the admin entry: the account comes from ?accountId=.
func (s *Server) adminDirectoryPrivacy(w http.ResponseWriter, r *http.Request) {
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
		s.directoryPrivacyStatus(w, r, accountID)
	case http.MethodPost:
		s.directoryPrivacyEnable(w, r, accountID)
	case http.MethodDelete:
		s.directoryPrivacyDisable(w, r, accountID)
	}
}

// accountDirectoryPrivacy is the account entry (feature directory_privacy).
func (s *Server) accountDirectoryPrivacy(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "directory_privacy")
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.directoryPrivacyStatus(w, r, accountID)
	case http.MethodPost:
		s.directoryPrivacyEnable(w, r, accountID)
	case http.MethodDelete:
		s.directoryPrivacyDisable(w, r, accountID)
	}
}

// applyIPBlocks sends the account's whole block list to the agent, which rewrites the rules.
func (s *Server) applyIPBlocks(accountID int64) error {
	var username, home, endpoint string
	if err := s.Store.DB.QueryRow(`SELECT a.username,a.home_dir,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, accountID).Scan(&username, &home, &endpoint); err != nil {
		return err
	}
	rows, err := s.Store.DB.Query("SELECT cidr FROM ip_blocks WHERE account_id=? ORDER BY id", accountID)
	if err != nil {
		return err
	}
	cidrs := []any{}
	for rows.Next() {
		var cidr string
		if rows.Scan(&cidr) == nil {
			cidrs = append(cidrs, cidr)
		}
	}
	rows.Close()
	_, err = s.Agent.Call(endpoint, "ip.blocker", map[string]any{"username": username, "homeDir": home, "cidrs": cidrs})
	return err
}

// listIPBlocks returns the blocked addresses of one account.
func (s *Server) listIPBlocks(w http.ResponseWriter, r *http.Request, accountID int64) {
	rows, err := s.Store.DB.Query("SELECT id,cidr,note,created_at FROM ip_blocks WHERE account_id=? ORDER BY id", accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var cidr, note string
		var created any
		if rows.Scan(&id, &cidr, &note, &created) == nil {
			items = append(items, map[string]any{"id": id, "cidr": cidr, "note": note, "createdAt": created})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// addIPBlock blocks one address or CIDR. The row is taken back when the agent cannot
// apply it, so the list matches the server.
func (s *Server) addIPBlock(w http.ResponseWriter, r *http.Request, accountID int64) {
	var body struct{ CIDR, Note string }
	if !decode(w, r, &body) {
		return
	}
	if s.moduleOff(w, "ip_blocker") {
		return
	}
	if body.CIDR == "" {
		writeError(w, 400, "validation_failed", "CIDR is required")
		return
	}
	if _, err := netip.ParsePrefix(body.CIDR); err != nil {
		if _, err2 := netip.ParseAddr(body.CIDR); err2 != nil {
			writeError(w, 400, "validation_failed", "Invalid IP or CIDR")
			return
		}
	}
	res, err := s.Store.DB.Exec("INSERT INTO ip_blocks(account_id,cidr,note) VALUES (?,?,?)", accountID, body.CIDR, body.Note)
	if err != nil {
		writeError(w, 409, "conflict", "IP/CIDR is already blocked")
		return
	}
	id, _ := res.LastInsertId()
	if err := s.applyIPBlocks(accountID); err != nil {
		_, _ = s.Store.DB.Exec("DELETE FROM ip_blocks WHERE id=?", id)
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

// deleteIPBlock removes one block of the account and applies the list again.
func (s *Server) deleteIPBlock(w http.ResponseWriter, r *http.Request, accountID int64) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid block")
		return
	}
	res, err := s.Store.DB.Exec("DELETE FROM ip_blocks WHERE id=? AND account_id=?", id, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, 404, "not_found", "Block not found")
		return
	}
	if err := s.applyIPBlocks(accountID); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// adminIPBlocks is the admin entry: the account comes from ?accountId=.
func (s *Server) adminIPBlocks(w http.ResponseWriter, r *http.Request) {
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
		s.listIPBlocks(w, r, accountID)
	case http.MethodPost:
		s.addIPBlock(w, r, accountID)
	case http.MethodDelete:
		s.deleteIPBlock(w, r, accountID)
	}
}

// accountIPBlocks is the account entry (feature ip_blocker).
func (s *Server) accountIPBlocks(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "ip_blocker")
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.listIPBlocks(w, r, accountID)
	case http.MethodPost:
		s.addIPBlock(w, r, accountID)
	case http.MethodDelete:
		s.deleteIPBlock(w, r, accountID)
	}
}

var _ = fmt.Sprint
