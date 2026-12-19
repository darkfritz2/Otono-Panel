package api

// Extra users of an account, made by its owner: GET and POST /api/account/users, PATCH and DELETE
// /api/account/users/{id}, POST /api/account/users/{id}/link. Each has an own login, e-mail address,
// password and two-factor sign-in, and the areas the owner chose (access.go). The role is "subuser".
// Only the owner reaches these routes, and only for users of the own account.

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"

	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/security"
)

const (
	maxAccountUsers = 25
	inviteHours     = 48
)

// accountUserRE is the part of a login before the @. The login is <name>@<account>: it cannot take
// or reveal a login of somebody else, and it is always longer than an account's own.
var accountUserRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,30}$`)

func validFullName(name string) bool {
	return len(name) <= 80 && !strings.ContainsFunc(name, func(r rune) bool { return r < 32 || r == 127 })
}

// listAccountUsers: GET /api/account/users.
func (s *Server) listAccountUsers(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.accountOwner(w, r, "subusers")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT u.id,u.username,u.email,u.status,u.created_at,u.last_login_at,a.full_name,COALESCE(a.permissions,'[]'),COALESCE(t.enabled,0),
		EXISTS (SELECT 1 FROM password_resets p WHERE p.user_id=u.id AND p.invite=1 AND p.used_at IS NULL AND p.expires_at>UTC_TIMESTAMP(3))
		FROM subuser_accounts a JOIN users u ON u.id=a.user_id LEFT JOIN user_totp t ON t.user_id=u.id WHERE a.account_id=? AND u.role='subuser' ORDER BY u.username`, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", "The users could not be read")
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var username, email, status, name string
		var created time.Time
		var lastLogin sql.NullTime
		var raw []byte
		var twoFactor, linkOpen bool
		if rows.Scan(&id, &username, &email, &status, &created, &lastLogin, &name, &raw, &twoFactor, &linkOpen) != nil {
			continue
		}
		var areas []string
		_ = json.Unmarshal(raw, &areas)
		items = append(items, map[string]any{"id": id, "username": username, "email": email, "active": status == "active", "name": name,
			"areas": (&accountGrant{areas: areaSet(areas)}).areaList(), "twoFactor": twoFactor, "linkOpen": linkOpen, "createdAt": created, "lastLoginAt": timeOrNil(lastLogin)})
	}
	writeJSON(w, 200, map[string]any{"items": items, "areas": accessAreas, "max": maxAccountUsers, "suffix": "@" + currentUser(r).Username, "askPassword": s.passwordNeeded(r)})
}

// createAccountUser: POST /api/account/users {login, name, email, areas, password, currentPassword}. Without a
// password the answer has a one-time link for the person to choose one.
func (s *Server) createAccountUser(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.accountOwner(w, r, "subusers")
	if !ok {
		return
	}
	var body struct {
		Login    string   `json:"login"`
		Name     string   `json:"name"`
		Email    string   `json:"email"`
		Areas    []string `json:"areas"`
		Password string   `json:"password"`
		// The owner's own password.
		CurrentPassword string `json:"currentPassword"`
	}
	if !decode(w, r, &body) {
		return
	}
	body.Login = strings.ToLower(strings.TrimSpace(body.Login))
	body.Name, body.Email = strings.TrimSpace(body.Name), strings.TrimSpace(body.Email)
	owner := currentUser(r)
	username := body.Login + "@" + owner.Username
	if !accountUserRE.MatchString(body.Login) || len(username) > 64 {
		writeError(w, 400, "validation_failed", "Login name: up to 31 small letters, digits, dots, dashes or underscores")
		return
	}
	if !validFullName(body.Name) {
		writeError(w, 400, "validation_failed", "Name: up to 80 characters")
		return
	}
	if len(body.Email) > 254 || !notify.AddrRE.MatchString(body.Email) {
		writeError(w, 400, "validation_failed", "Invalid e-mail address")
		return
	}
	areas, ok := cleanAreas(body.Areas, false)
	if !ok {
		writeError(w, 400, "validation_failed", "Choose at least one area")
		return
	}
	// No password: a random one that nobody knows, until the one-time link is used.
	password, mustChange := body.Password, true
	if password == "" {
		password, mustChange = security.RandomToken(32), false
	} else if !security.StrongPassword(password, body.Login, "") {
		writeError(w, 400, "weak_password", passwordPolicyMessage())
		return
	}
	hash, err := security.HashPassword(password)
	if err != nil {
		writeError(w, 500, "internal_error", "The user could not be saved")
		return
	}
	if !s.confirmOwner(w, r, body.CurrentPassword) {
		return
	}
	id, status, code, message := s.insertAccountUser(accountID, username, body.Email, hash, mustChange, body.Name, areas)
	if status != 0 {
		writeError(w, status, code, message)
		return
	}
	_ = s.Store.Audit(owner.ID, owner.Username, "account.user.create", "user", security.Itoa(id), map[string]any{"user": username, "areas": areas, "ip": clientIP(r)})
	out := map[string]any{"id": id, "username": username}
	if body.Password == "" {
		link, mailed, err := s.inviteUser(id, username, body.Email, clientIP(r))
		if err != nil {
			writeError(w, 500, "internal_error", "The user was made, but the link was not. Make a new link in the list.")
			return
		}
		out["passwordLink"], out["mailed"] = link, mailed
	}
	writeJSON(w, 201, out)
}

// insertAccountUser writes the two rows of a new user. status 0: done.
func (s *Server) insertAccountUser(accountID int64, username, email, hash string, mustChange bool, name string, areas []string) (id int64, status int, code, message string) {
	fail := func() (int64, int, string, string) { return 0, 500, "internal_error", "The user could not be saved" }
	tx, err := s.Store.DB.Begin()
	if err != nil {
		return fail()
	}
	defer tx.Rollback()
	// The lock makes count-then-insert one step for this account.
	var locked int64
	if err := tx.QueryRow("SELECT id FROM accounts WHERE id=? AND status='active' FOR UPDATE", accountID).Scan(&locked); err != nil {
		return fail()
	}
	var count int
	if err := tx.QueryRow("SELECT COUNT(*) FROM subuser_accounts WHERE account_id=?", accountID).Scan(&count); err != nil {
		return fail()
	}
	if count >= maxAccountUsers {
		return 0, 409, "limit_reached", "An account can have 25 extra users"
	}
	res, err := tx.Exec("INSERT INTO users(username,email,password_hash,role,status,must_change_password,email_scope) VALUES (?,?,?,'subuser','active',?,?)", username, email, hash, mustChange, accountID)
	if isUnique(err) {
		return 0, 409, "conflict", "This account already has a person with this login name or e-mail address"
	}
	if err != nil {
		return fail()
	}
	id, _ = res.LastInsertId()
	raw, _ := json.Marshal(areas)
	if _, err := tx.Exec("INSERT INTO subuser_accounts(user_id,account_id,permissions,full_name) VALUES (?,?,?,?)", id, accountID, string(raw), name); err != nil {
		return fail()
	}
	if tx.Commit() != nil {
		return fail()
	}
	return id, 0, "", ""
}

// inviteUser makes a one-time link to choose a password and mails it. The owner gets the link too.
// mailed is false when another user of the account could read that mailbox.
func (s *Server) inviteUser(id int64, username, email, ip string) (link string, mailed bool, err error) {
	s.spendResets(id)
	token := security.RandomToken(32)
	if _, err := s.Store.DB.Exec("INSERT INTO password_resets(token_hash,user_id,requested_ip,invite,expires_at) VALUES (?,?,?,1,UTC_TIMESTAMP(3) + INTERVAL ? HOUR)",
		security.HashToken(token), id, ip, inviteHours); err != nil {
		return "", false, err
	}
	link = s.resetLink(token)
	if s.mailboxExposed(id, email) {
		return link, false, nil
	}
	// Limited per address: the owner chose it and nobody has confirmed it.
	notify.AddressLimited(s.Store.DB, "invite:"+strings.ToLower(email), email, "Your login for a hosting account",
		"You can now sign in to a hosting account as "+username+".\n\nTo choose your password, open this link within "+security.Itoa(inviteHours)+" hours. It works once:\n"+link+"\n\nIf you did not expect this message, ignore it.")
	return link, true, nil
}

// accountUser is one extra user of the account.
type accountUser struct {
	id                      int64
	username, email, status string
}

// ownAccountUser loads the user named in the path. Anything but an extra user of this account is a 404.
func (s *Server) ownAccountUser(w http.ResponseWriter, r *http.Request, accountID int64) (accountUser, bool) {
	var u accountUser
	id, ok := parseID(r)
	if ok {
		err := s.Store.DB.QueryRow("SELECT u.id,u.username,u.email,u.status FROM subuser_accounts a JOIN users u ON u.id=a.user_id WHERE a.user_id=? AND a.account_id=? AND u.role='subuser'", id, accountID).Scan(&u.id, &u.username, &u.email, &u.status)
		ok = err == nil
	}
	if !ok {
		writeError(w, 404, "not_found", "User not found")
	}
	return u, ok
}

// updateAccountUser: PATCH /api/account/users/{id} {name, areas, active, password, currentPassword}; a
// field that is left out stays. Everything that gives access needs the owner's password. Disabling and a new password end the user's sessions at once.
func (s *Server) updateAccountUser(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.accountOwner(w, r, "subusers")
	if !ok {
		return
	}
	u, ok := s.ownAccountUser(w, r, accountID)
	if !ok {
		return
	}
	var body struct {
		Name     *string   `json:"name"`
		Areas    *[]string `json:"areas"`
		Active   *bool     `json:"active"`
		Password *string   `json:"password"`
		// The owner's own password.
		CurrentPassword string `json:"currentPassword"`
	}
	if !decode(w, r, &body) {
		return
	}
	// Everything is checked first: a refused request changes nothing.
	changes := map[string]any{"user": u.username, "ip": clientIP(r)}
	var areas []string
	var hash string
	if body.Name != nil {
		*body.Name = strings.TrimSpace(*body.Name)
		if !validFullName(*body.Name) {
			writeError(w, 400, "validation_failed", "Name: up to 80 characters")
			return
		}
		changes["name"] = *body.Name
	}
	if body.Areas != nil {
		if areas, ok = cleanAreas(*body.Areas, false); !ok {
			writeError(w, 400, "validation_failed", "Choose at least one area")
			return
		}
		changes["areas"] = areas
	}
	if body.Active != nil {
		changes["active"] = *body.Active
	}
	if body.Password != nil {
		login, _, _ := strings.Cut(u.username, "@")
		if !security.StrongPassword(*body.Password, login, "") {
			writeError(w, 400, "weak_password", passwordPolicyMessage())
			return
		}
		var err error
		if hash, err = security.HashPassword(*body.Password); err != nil {
			writeError(w, 500, "internal_error", "The user could not be saved")
			return
		}
		changes["newPassword"] = true
	}
	if (areas != nil || hash != "" || (body.Active != nil && *body.Active)) && !s.confirmOwner(w, r, body.CurrentPassword) {
		return
	}
	ok = true
	pmaClosed := true
	run := func(query string, args ...any) {
		if ok {
			_, err := s.Store.DB.Exec(query, args...)
			ok = err == nil
		}
	}
	// Disable first, then end the sessions: a sign-in in between finds the login off.
	if body.Active != nil && !*body.Active {
		run("UPDATE users SET status='disabled' WHERE id=? AND role='subuser'", u.id)
	}
	if hash != "" {
		run("UPDATE users SET password_hash=?, must_change_password=1 WHERE id=? AND role='subuser'", hash, u.id)
	}
	if hash != "" {
		s.dropIdentities(u.id)
	}
	if hash != "" || (body.Active != nil && !*body.Active) {
		pmaClosed = s.endSessions(u.id)
		s.spendResets(u.id)
	}
	if body.Name != nil {
		run("UPDATE subuser_accounts SET full_name=? WHERE user_id=? AND account_id=?", *body.Name, u.id, accountID)
	}
	if body.Areas != nil {
		raw, _ := json.Marshal(areas)
		run("UPDATE subuser_accounts SET permissions=? WHERE user_id=? AND account_id=?", string(raw), u.id, accountID)
		if !areaSet(areas)["databases"] {
			pmaClosed = s.endPMA(u.id)
		}
	}
	if body.Active != nil && *body.Active {
		run("UPDATE users SET status='active' WHERE id=? AND role='subuser'", u.id)
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.user.update", "user", security.Itoa(u.id), changes)
	if !ok {
		writeError(w, 500, "internal_error", "Not every change was saved. Check the list and try again.")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "phpMyAdminOpen": !pmaClosed})
}

// deleteAccountUser: DELETE /api/account/users/{id}. Sessions, two-factor, links and external logins
// go with the row.
func (s *Server) deleteAccountUser(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.accountOwner(w, r, "subusers")
	if !ok {
		return
	}
	u, ok := s.ownAccountUser(w, r, accountID)
	if !ok {
		return
	}
	if _, err := s.Store.DB.Exec("DELETE FROM users WHERE id=? AND role='subuser'", u.id); err != nil {
		writeError(w, 500, "internal_error", "The user could not be deleted")
		return
	}
	pmaClosed := s.endPMA(u.id)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.user.delete", "user", security.Itoa(u.id), map[string]any{"user": u.username, "ip": clientIP(r)})
	writeJSON(w, 200, map[string]any{"ok": true, "phpMyAdminOpen": !pmaClosed})
}

// accountUserLink: POST /api/account/users/{id}/link {currentPassword}. A new one-time link; earlier ones stop working.
// The password in use stays until the link is used.
func (s *Server) accountUserLink(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.accountOwner(w, r, "subusers")
	if !ok {
		return
	}
	u, ok := s.ownAccountUser(w, r, accountID)
	if !ok {
		return
	}
	if u.status != "active" {
		writeError(w, 409, "user_disabled", "Enable the user first")
		return
	}
	var body struct {
		CurrentPassword string `json:"currentPassword"` // the owner's own password
	}
	if !decode(w, r, &body) || !s.confirmOwner(w, r, body.CurrentPassword) {
		return
	}
	link, mailed, err := s.inviteUser(u.id, u.username, u.email, clientIP(r))
	if err != nil {
		writeError(w, 500, "internal_error", "The link could not be made")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.user.link", "user", security.Itoa(u.id), map[string]any{"user": u.username, "mailed": mailed, "ip": clientIP(r)})
	writeJSON(w, 200, map[string]any{"passwordLink": link, "mailed": mailed})
}
