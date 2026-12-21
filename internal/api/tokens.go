package api

// API tokens: administrators create Bearer tokens with scopes, an optional IP allowlist and
// an optional lifetime. middleware (server.go) checks them on each request. The tokens of an
// account user are in account_tokens.go.

import (
	"database/sql"
	"net"
	"net/http"
	"strings"
	"time"

	"otonopanel/v3/internal/security"
)

// tokenIPAllowed reports whether remote may use a token with this comma-separated
// allowlist of IPs and CIDRs (empty allows all).
func tokenIPAllowed(remote, allowlist string) bool {
	allowlist = strings.TrimSpace(allowlist)
	if allowlist == "" {
		return true
	}
	ip := net.ParseIP(remote)
	if ip == nil {
		return false
	}
	for _, raw := range strings.Split(allowlist, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			if _, network, err := net.ParseCIDR(raw); err == nil && network.Contains(ip) {
				return true
			}
		} else if parsed := net.ParseIP(raw); parsed != nil && parsed.Equal(ip) {
			return true
		}
	}
	return false
}

// validTokenIPList reports whether every entry is an IP address or a CIDR.
func validTokenIPList(values []string) bool {
	for _, raw := range values {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			if _, _, err := net.ParseCIDR(raw); err != nil {
				return false
			}
		} else if net.ParseIP(raw) == nil {
			return false
		}
	}
	return true
}

// validScopes are the scopes a token may carry. requiredScope (server.go) decides which
// scope a path needs.
var validScopes = map[string]bool{
	"admin": true, "accounts.read": true, "accounts.write": true, "sites.read": true, "sites.write": true,
	"dns.read": true, "dns.write": true, "mail.read": true, "mail.write": true,
	"databases.read": true, "databases.write": true, "backups.read": true, "backups.write": true,
	"ssl.read": true, "ssl.write": true, "files.read": true, "files.write": true,
	"security.read": true, "security.write": true, "monitoring.read": true, "monitoring.write": true,
	"migrations.read": true, "migrations.write": true, "features.read": true, "features.write": true,
	"tokens.read": true, "tokens.write": true, "whmcs": true,
}

// listTokens: GET /api/tokens. Never the token values: only their hashes are stored.
func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT t.id,t.name,t.scopes,t.ip_allowlist,t.created_at,t.last_used_at,t.expires_at,t.revoked_at,COALESCE(a.username,'')
		FROM api_tokens t LEFT JOIN accounts a ON a.id=t.account_id ORDER BY t.id DESC`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var name, scopes, ipAllow, account string
		var created time.Time
		var lastUsed, expires, revoked sql.NullTime
		if rows.Scan(&id, &name, &scopes, &ipAllow, &created, &lastUsed, &expires, &revoked, &account) == nil {
			items = append(items, map[string]any{"id": id, "name": name, "scopes": scopes, "ipAllowlist": ipAllow, "createdAt": created, "lastUsedAt": timeOrNil(lastUsed), "expiresAt": timeOrNil(expires), "revokedAt": timeOrNil(revoked), "account": account})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// createToken: POST /api/tokens. The answer shows the token once. No scopes means "admin".
func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		Name        string   `json:"name"`
		Days        int      `json:"days"`
		Scopes      []string `json:"scopes"`
		IPAllowlist []string `json:"ipAllowlist"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Name == "" {
		writeError(w, 400, "validation_failed", "Token name is required")
		return
	}
	for _, scope := range body.Scopes {
		if !validScopes[scope] {
			writeError(w, 400, "validation_failed", "Unknown token scope: "+scope)
			return
		}
	}
	if !validTokenIPList(body.IPAllowlist) {
		writeError(w, 400, "validation_failed", "IP allowlist must contain IPs or CIDRs")
		return
	}
	scopeText := strings.Join(body.Scopes, ",")
	if scopeText == "" {
		scopeText = "admin"
	}
	// A token may only make tokens with scopes it has itself: a tokens.write token must not
	// mint an admin token. A signed-in administrator (no token) may make any.
	if callerScopes, byToken := r.Context().Value(scopesKey).(string); byToken {
		for _, scope := range strings.Split(scopeText, ",") {
			if !hasScope(callerScopes, strings.TrimSpace(scope)) {
				writeError(w, 403, "scope_denied", "A token cannot create a token with more rights than it has: "+scope)
				return
			}
		}
	}
	ipText := strings.Join(body.IPAllowlist, ",")
	token := "otono_" + security.RandomToken(32)
	var expires any
	if body.Days > 0 {
		expires = time.Now().UTC().Add(time.Duration(body.Days) * 24 * time.Hour)
	}
	// A token-made token never outlives or outreaches its maker: it gets the caller's IP
	// allowlist and at most the caller's expiry.
	if _, byToken := r.Context().Value(scopesKey).(string); byToken {
		var callerIPs string
		var callerExpires sql.NullTime
		err := s.Store.DB.QueryRow("SELECT ip_allowlist,expires_at FROM api_tokens WHERE token_hash=?",
			security.HashToken(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))).Scan(&callerIPs, &callerExpires)
		if err != nil {
			writeError(w, 403, "scope_denied", "The calling token was not found")
			return
		}
		if callerIPs != "" {
			ipText = callerIPs
		}
		if callerExpires.Valid {
			if t, ok := expires.(time.Time); !ok || t.After(callerExpires.Time) {
				expires = callerExpires.Time
			}
		}
	}
	res, err := s.Store.DB.Exec(`INSERT INTO api_tokens(user_id,name,token_hash,scopes,ip_allowlist,expires_at) VALUES (?,?,?,?,?,?)`,
		currentUser(r).ID, body.Name, security.HashToken(token), scopeText, ipText, expires)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	id, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "token.create", "api_token", security.Itoa(id), map[string]any{"name": body.Name})
	writeJSON(w, 201, map[string]any{"id": id, "token": token})
}

// revokeToken: DELETE /api/tokens/{id}. The row stays, marked revoked.
func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid token")
		return
	}
	_, _ = s.Store.DB.Exec("UPDATE api_tokens SET revoked_at=UTC_TIMESTAMP(3) WHERE id=?", id)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "token.revoke", "api_token", security.Itoa(id), nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}
