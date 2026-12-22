package api

// What a limited user or token may not do inside an area it has, because it would open files that
// the area does not include, and the password question before somebody gets access to an account.

import (
	"log"
	"net/http"
	"strings"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// lacksFiles: a person or token that cannot change the account's files. Settings that show files to
// visitors, or that take a protection off them, are closed to it.
func lacksFiles(r *http.Request) bool {
	g := grantOf(r)
	return g != nil && !g.full()
}

func areaDenied(w http.ResponseWriter, message string) {
	writeError(w, http.StatusForbidden, "area_denied", message)
}

// phpPathKeys are the PHP options that name folders. A session folder that visitors can list gives
// away session IDs; the other two let a site read folders that were kept from it.
var phpPathKeys = []string{"session.save_path", "open_basedir", "include_path"}

// changesPHPPaths reports whether a save changes one of phpPathKeys. The form sends every option, so
// a path that the owner set and that stays the same is fine.
func changesPHPPaths(stored, sent map[string]string) bool {
	for _, key := range phpPathKeys {
		if strings.TrimSpace(stored[key]) != strings.TrimSpace(sent[key]) {
			return true
		}
	}
	return false
}

// underDir: dir itself or anything below it.
func underDir(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// publicFolder reports whether a folder is one that some site of the account shows to visitors.
// Errors count as yes.
func (s *Server) publicFolder(accountID int64, home, folder string) bool {
	if underDir(folder, home+"/public_html") {
		return true
	}
	rows, err := s.Store.DB.Query("SELECT DISTINCT COALESCE(document_root,'') FROM sites WHERE account_id=? AND site_type<>'redirect'", accountID)
	if err != nil {
		return true
	}
	defer rows.Close()
	for rows.Next() {
		var root string
		if rows.Scan(&root) != nil || (root != "" && underDir(folder, strings.TrimRight(root, "/"))) {
			return true
		}
	}
	return rows.Err() != nil
}

// folderFree reports whether a folder of public_html does not exist yet or is empty. The entry is
// looked up in its parent, so a symlink or a file counts as used.
func (s *Server) folderFree(accountID int64, name string) (bool, error) {
	const parent = "public_html"
	result, err := s.fileAgent(accountID, "file.list", parent, nil)
	if err != nil {
		return false, err
	}
	items, _ := result["items"].([]any)
	if len(items) >= 20000 { // the agent lists no more: the folder may be among the rest
		return false, nil
	}
	for _, raw := range items {
		item, _ := raw.(map[string]any)
		if item["name"] != name {
			continue
		}
		if item["type"] != "dir" {
			return false, nil
		}
		inside, err := s.fileAgent(accountID, "file.list", parent+"/"+name, nil)
		if err != nil {
			return false, err
		}
		files, _ := inside["items"].([]any)
		return len(files) == 0, nil
	}
	return true, nil
}

// passwordNeeded: a panel that an administrator opened (sessions.parent_hash) has no password to ask
// for; every other session has.
func (s *Server) passwordNeeded(r *http.Request) bool {
	sess := sessionFrom(r)
	if sess == nil {
		return true
	}
	var opened bool
	err := s.Store.DB.QueryRow("SELECT parent_hash IS NOT NULL FROM sessions WHERE token_hash=?", sess.TokenHash).Scan(&opened)
	return err != nil || !opened
}

// confirmPassword checks the signed-in user's own password. Wrong ones count like failed sign-ins: a
// stolen session cannot try them all. False: refused and answered.
func (s *Server) confirmPassword(w http.ResponseWriter, r *http.Request, user *store.User, password string) bool {
	ip := clientIP(r)
	if s.loginBlocked(ip, user.Username) != "" {
		writeError(w, 429, "rate_limited", "Too many wrong passwords; try again later")
		return false
	}
	var hash string
	if err := s.Store.DB.QueryRow("SELECT password_hash FROM users WHERE id=?", user.ID).Scan(&hash); err != nil || !security.VerifyPassword(password, hash) {
		s.recordFailure(ip, user.Username, "panel")
		writeError(w, 400, "invalid_password", "Your password is incorrect")
		return false
	}
	return true
}

// confirmOwner asks for the owner's password before a person or a token gets access, or more of it:
// such access outlives the session that gave it.
func (s *Server) confirmOwner(w http.ResponseWriter, r *http.Request, password string) bool {
	return !s.passwordNeeded(r) || s.confirmPassword(w, r, currentUser(r), password)
}

// mayKeepPMA reads again, after a sign-on was made, whether this person may still have it.
func (s *Server) mayKeepPMA(r *http.Request) bool {
	user := currentUser(r)
	if sess := sessionFrom(r); sess != nil && !s.sessionLive(sess.TokenHash, user.ID, "1=1") {
		return false
	}
	if grantOf(r) == nil {
		if user.Role != "account" {
			return true
		}
		_, _, status, err := s.currentAccount(r)
		return err == nil && status == "active"
	}
	g, err := s.subuserGrant(user.ID)
	return err == nil && g.has("databases")
}

// endPMA closes a user's phpMyAdmin: it has its own session, with a database user of its own.
// False: the agent did not do it, and it stays open until it ends by itself within the hour.
func (s *Server) endPMA(userID int64) bool {
	// On every server: phpMyAdmin is opened on the server of the account, and a user may
	// have access to accounts on several.
	endpoints, err := s.Store.NodeEndpoints()
	for _, endpoint := range endpoints { // one that fails does not keep the others open
		if _, failed := s.Agent.Call(endpoint, "pma.sso.end", map[string]any{"owner": "u" + security.Itoa(userID)}); failed != nil {
			err = failed
		}
	}
	if err != nil {
		log.Printf("close phpMyAdmin of user %d: %v", userID, err)
	}
	return err == nil
}

// loginsAfterPassword removes the linked external logins of a user who changed the own password, or
// keeps them when asked to, and returns the line about it for the notice. "" when there are none.
func (s *Server) loginsAfterPassword(userID int64, keep bool) string {
	var n int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM user_identities WHERE user_id=?", userID).Scan(&n)
	if !keep {
		s.dropIdentities(userID)
	}
	switch {
	case n == 0:
		return ""
	case keep:
		return "\n\nLinked external logins that were kept and can still sign in: " + security.Itoa(int64(n)) + "."
	}
	return "\n\nLinked external logins were removed. Link yours again under External login."
}

// accessLeft tells, after a new password, who else can still open the account; "" when nobody can.
func (s *Server) accessLeft(userID int64) string {
	var people, tokens int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM subuser_accounts x JOIN users u ON u.id=x.user_id JOIN accounts a ON a.id=x.account_id WHERE a.user_id=? AND u.status='active'", userID).Scan(&people)
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM api_tokens t JOIN accounts a ON a.id=t.account_id WHERE a.user_id=? AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at>UTC_TIMESTAMP(3))", userID).Scan(&tokens)
	if people+tokens == 0 {
		return ""
	}
	return "\n\nThe new password does not change who else can open the account: extra people: " + security.Itoa(int64(people)) + ", API tokens: " + security.Itoa(int64(tokens)) +
		". Look through them under People and API tokens, and remove what you do not know."
}
