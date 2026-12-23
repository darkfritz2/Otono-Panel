package api

// The addresses administrators may work from (docs/SECURITY_CENTER.md). The person is limited, not the
// port: resellers, WHMCS and joining servers use port 2087 as well.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
)

const settingAdminAddresses = "security.admin_addresses"

// adminAddressList reads the list, comma-separated; empty lets every address in.
func adminAddressList(db *sql.DB) (string, error) {
	var raw []byte
	err := db.QueryRow("SELECT setting_value FROM settings WHERE setting_key=?", settingAdminAddresses).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	var list []string
	if err == nil {
		err = json.Unmarshal(raw, &list)
	}
	return strings.Join(list, ","), err
}

// adminAddressOK reports whether an administrator may work from ip. A list that cannot be read lets
// nobody in. The server's own addresses are nothing special: every customer's program can connect from
// there. `otono api` as root still works, its token has an address list of its own.
func (s *Server) adminAddressOK(ip string) bool {
	list, err := adminAddressList(s.Store.DB)
	if err != nil {
		list = "0.0.0.0"
	}
	return tokenIPAllowed(ip, list)
}

// openerAddressOK: an account panel that an administrator opened (loginAsAccount) obeys the same list.
func (s *Server) openerAddressOK(sessionHash, ip string) bool {
	var byAdmin bool // also when who opened it is not known any more
	err := s.Store.DB.QueryRow("SELECT c.parent_hash IS NOT NULL AND COALESCE(u.role,'admin')='admin' FROM sessions c LEFT JOIN sessions p ON p.token_hash=c.parent_hash LEFT JOIN users u ON u.id=p.user_id WHERE c.token_hash=?", sessionHash).Scan(&byAdmin)
	return err == nil && (!byAdmin || s.adminAddressOK(ip))
}

// cleanAddresses checks what somebody typed: IP addresses and networks, each once.
func cleanAddresses(typed []string) ([]string, bool) {
	out := []string{}
	for _, text := range typed {
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		prefix, ok := parseHostPrefix(text)
		if !ok {
			return nil, false
		}
		text = prefix.String()
		if prefix.IsSingleIP() {
			text = prefix.Addr().String()
		}
		if !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	return out, len(out) <= 50
}

// adminAddresses: GET and PUT /api/settings/admin-addresses {addresses, force}.
func (s *Server) adminAddresses(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	own := ownAddress(r)
	if r.Method == http.MethodGet {
		list, err := adminAddressList(s.Store.DB)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		addresses := []string{}
		if list != "" {
			addresses = strings.Split(list, ",")
		}
		writeJSON(w, 200, map[string]any{"addresses": addresses, "yours": own})
		return
	}
	var body struct {
		Addresses *[]string `json:"addresses"`
		Force     bool      `json:"force"`
	}
	if !decode(w, r, &body) {
		return
	}
	// A misspelt field must not open the panel to everyone.
	if body.Addresses == nil {
		writeError(w, 400, "validation_failed", "addresses is needed; an empty list lets every address in")
		return
	}
	list, ok := cleanAddresses(*body.Addresses)
	if !ok {
		writeError(w, 400, "validation_failed", "Enter at most 50 IP addresses or networks such as 203.0.113.0/24")
		return
	}
	// A token with its own address list, as that of `otono api`, does not follow this one.
	if !body.Force && sessionFrom(r) != nil && !tokenIPAllowed(own, strings.Join(list, ",")) {
		writeError(w, 409, "lockout", "Your own address ("+own+") is not in the list: you would be signed out")
		return
	}
	if err := s.Store.SetSetting(settingAdminAddresses, list); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "security.admin_addresses", "server", "", map[string]any{"addresses": list, "ip": own})
	writeJSON(w, 200, map[string]any{"addresses": list, "yours": own})
}
