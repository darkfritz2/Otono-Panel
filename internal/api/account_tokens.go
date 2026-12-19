package api

// API tokens of an account user: GET and POST /api/account/tokens, DELETE /api/account/tokens/{id}.
// A token works on one account, in the areas chosen for it, through the gate in access.go. It never
// reaches tokens, users, passwords or two-factor settings, and it never passes hasScope: those are
// an administrator's tokens (tokens.go).

import (
	"database/sql"
	"net/http"
	"regexp"
	"strings"
	"time"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

const maxAccountTokens = 25

// tokenNameRE: plain ASCII, because the name is written to the audit log with the owner's name.
var tokenNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$`)

// liveToken is the SQL for a token (t) that still works.
const liveToken = `t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at>UTC_TIMESTAMP(3))`

// accountToken authenticates a Bearer token of an account: not revoked or expired, from an allowed
// address, the owner's login and the account active, still the same owner, and the feature on. A
// suspended account's tokens are refused, and work again when the account is unsuspended.
func (s *Server) accountToken(r *http.Request) (store.User, *accountGrant, bool) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer otono_") {
		return store.User{}, nil, false
	}
	hash := security.HashToken(strings.TrimPrefix(header, "Bearer "))
	var user store.User
	var id int64
	var name, areas, ips string
	grant := &accountGrant{token: true}
	err := s.Store.DB.QueryRow(`SELECT u.id,u.username,u.email,u.role,u.status,u.created_at,t.id,t.name,t.scopes,t.ip_allowlist,t.read_only,a.id
		FROM api_tokens t JOIN users u ON u.id=t.user_id JOIN accounts a ON a.id=t.account_id AND a.user_id=t.user_id
		WHERE t.token_hash=? AND `+liveToken+` AND u.status='active' AND u.role='account' AND a.status='active'`, hash).Scan(
		&user.ID, &user.Username, &user.Email, &user.Role, &user.Status, &user.CreatedAt, &id, &name, &areas, &ips, &grant.readOnly, &grant.accountID)
	if err != nil || !tokenIPAllowed(clientIP(r), ips) || !s.accountHasFeature(grant.accountID, "api_tokens") {
		return store.User{}, nil, false
	}
	grant.areas = areaSet(strings.Split(areas, ","))
	_, _ = s.Store.DB.Exec("UPDATE api_tokens SET last_used_at=UTC_TIMESTAMP(3) WHERE id=?", id)
	// The audit log tells the token from its owner.
	user.Username += " [token " + security.Itoa(id) + " " + name + "]"
	if len(user.Username) > 64 {
		user.Username = user.Username[:63] + "]"
	}
	return user, grant, true
}

// tokenAreas are the areas a token may have.
func tokenAreas() []accessArea {
	out := []accessArea{}
	for _, a := range accessAreas {
		if !a.NoToken {
			out = append(out, a)
		}
	}
	return out
}

// listAccountTokens: GET /api/account/tokens. Never the token values: only their hashes are stored.
func (s *Server) listAccountTokens(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.accountOwner(w, r, "api_tokens")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT t.id,t.name,t.scopes,t.ip_allowlist,t.read_only,t.created_at,t.last_used_at,t.expires_at,COALESCE(t.expires_at<=UTC_TIMESTAMP(3),0)
		FROM api_tokens t WHERE t.account_id=? AND t.revoked_at IS NULL ORDER BY t.id DESC`, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", "The tokens could not be read")
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var name, areas, ips string
		var readOnly, expired bool
		var created time.Time
		var lastUsed, expires sql.NullTime
		if rows.Scan(&id, &name, &areas, &ips, &readOnly, &created, &lastUsed, &expires, &expired) == nil {
			items = append(items, map[string]any{"id": id, "name": name, "areas": strings.Split(areas, ","), "ipAllowlist": ips, "readOnly": readOnly,
				"createdAt": created, "lastUsedAt": timeOrNil(lastUsed), "expiresAt": timeOrNil(expires), "expired": expired})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items, "areas": tokenAreas(), "max": maxAccountTokens, "askPassword": s.passwordNeeded(r)})
}

func timeOrNil(t sql.NullTime) any {
	if !t.Valid {
		return nil
	}
	return t.Time
}

// createAccountToken: POST /api/account/tokens {name, areas, readOnly, days, ipAllowlist, currentPassword}. The answer
// shows the token once.
func (s *Server) createAccountToken(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.accountOwner(w, r, "api_tokens")
	if !ok {
		return
	}
	var body struct {
		Name        string   `json:"name"`
		Areas       []string `json:"areas"`
		ReadOnly    bool     `json:"readOnly"`
		Days        int      `json:"days"`
		IPAllowlist []string `json:"ipAllowlist"`
		// The owner's own password.
		CurrentPassword string `json:"currentPassword"`
	}
	if !decode(w, r, &body) {
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if !tokenNameRE.MatchString(body.Name) {
		writeError(w, 400, "validation_failed", "Name: 1 to 40 letters, digits, spaces, dots, dashes or underscores")
		return
	}
	areas, ok := cleanAreas(body.Areas, true)
	if !ok {
		writeError(w, 400, "validation_failed", "Choose at least one area a token can have")
		return
	}
	if body.Days < 1 || body.Days > 365 {
		writeError(w, 400, "validation_failed", "A token is valid for 1 to 365 days")
		return
	}
	ips, ok := cleanIPList(body.IPAllowlist)
	if !ok {
		writeError(w, 400, "validation_failed", "Allowed addresses must be up to 20 IP addresses or ranges such as 203.0.113.0/24")
		return
	}
	if !s.confirmOwner(w, r, body.CurrentPassword) {
		return
	}
	token := "otono_" + security.RandomToken(32)
	// One statement, so two requests cannot both pass the limit.
	res, err := s.Store.DB.Exec(`INSERT INTO api_tokens(user_id,account_id,name,token_hash,scopes,read_only,ip_allowlist,expires_at)
		SELECT ?,?,?,?,?,?,?,UTC_TIMESTAMP(3)+INTERVAL ? DAY FROM DUAL WHERE (SELECT COUNT(*) FROM (SELECT id FROM api_tokens WHERE account_id=? AND revoked_at IS NULL) x) < ?`,
		currentUser(r).ID, accountID, body.Name, security.HashToken(token), strings.Join(areas, ","), body.ReadOnly, ips, body.Days, accountID, maxAccountTokens)
	if err != nil {
		writeError(w, 500, "internal_error", "The token could not be saved")
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		writeError(w, 409, "limit_reached", "An account can have 25 tokens: revoke one first")
		return
	}
	id, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.token.create", "api_token", security.Itoa(id),
		map[string]any{"name": body.Name, "areas": areas, "readOnly": body.ReadOnly, "days": body.Days, "ip": clientIP(r)})
	writeJSON(w, 201, map[string]any{"id": id, "token": token})
}

// cleanIPList joins an allow list for the column; false when an entry is wrong or there are too many.
func cleanIPList(values []string) (string, bool) {
	out := []string{}
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return strings.Join(out, ","), len(out) <= 20 && validTokenIPList(out)
}

// revokeAccountToken: DELETE /api/account/tokens/{id}. The row stays, marked revoked.
func (s *Server) revokeAccountToken(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.accountOwner(w, r, "api_tokens")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid token")
		return
	}
	res, err := s.Store.DB.Exec("UPDATE api_tokens SET revoked_at=UTC_TIMESTAMP(3) WHERE id=? AND account_id=? AND revoked_at IS NULL", id, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", "The token could not be revoked")
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		writeError(w, 404, "not_found", "Token not found")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.token.revoke", "api_token", security.Itoa(id), map[string]any{"ip": clientIP(r)})
	writeJSON(w, 200, map[string]any{"ok": true})
}
