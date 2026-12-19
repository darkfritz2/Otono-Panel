package api

// ACME certificate authorities besides Let's Encrypt (administrators, SSL/TLS page): any that
// speaks ACME, with its external account binding (EAB). AutoSSL uses one of them, and an
// administrator can choose one per certificate.

import (
	"net/http"
	"strings"

	"otonopanel/v3/internal/security"
)

// listACMEAuthorities: GET /api/ssl/authorities. The EAB key is never returned.
func (s *Server) listACMEAuthorities(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT a.id,a.name,a.directory,a.eab_kid,a.eab_hmac<>'',a.id=(SELECT authority_id FROM ssl_settings WHERE id=1),
		(SELECT COUNT(DISTINCT c.domain) FROM certificates c WHERE c.authority_id=a.id AND c.id=(SELECT MAX(c2.id) FROM certificates c2 WHERE c2.account_id=c.account_id AND c2.domain=c.domain))
		FROM acme_authorities a ORDER BY a.name`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var certificates int
		var name, directory, kid string
		var hmacSet, isDefault bool
		if err := rows.Scan(&id, &name, &directory, &kid, &hmacSet, &isDefault, &certificates); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		items = append(items, map[string]any{"id": id, "name": name, "directory": directory, "eabKid": kid, "eabHmacSet": hmacSet, "default": isDefault, "certificates": certificates})
	}
	if err := rows.Err(); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

type acmeAuthorityInput struct {
	Name, Directory, EabKid string
	EabHmac                 string // "" keeps the stored one
}

// problem normalizes the input and says what is wrong with it.
func (a *acmeAuthorityInput) problem() string {
	a.Name, a.Directory, a.EabKid, a.EabHmac = strings.TrimSpace(a.Name), strings.TrimSpace(a.Directory), strings.TrimSpace(a.EabKid), strings.TrimSpace(a.EabHmac)
	// certbot wants the URL-safe alphabet; some authorities show the other one.
	a.EabHmac = strings.NewReplacer("+", "-", "/", "_").Replace(a.EabHmac)
	switch {
	case a.Name == "" || len(a.Name) > 100 || strings.ContainsFunc(a.Name, func(c rune) bool { return c < ' ' || c == 127 }):
		return "Enter a name of at most 100 characters"
	case a.Directory == "" || !validACMEDirectory(a.Directory):
		return "The ACME directory must be an https:// address"
	case !eabValueRE.MatchString(a.EabKid) || len(a.EabKid) > 255 || !eabValueRE.MatchString(a.EabHmac) || len(a.EabHmac) > 500:
		return "Invalid EAB key ID or HMAC key"
	case a.EabKid == "" && a.EabHmac != "":
		return "The HMAC key needs its EAB key ID"
	}
	return ""
}

// saveACMEAuthority: POST /api/ssl/authorities and PATCH /api/ssl/authorities/{id}
// {name, directory, eabKid, eabHmac}.
func (s *Server) saveACMEAuthority(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var id int64
	var old acmeAuthorityInput
	if r.Method == http.MethodPatch {
		var ok bool
		if id, ok = parseID(r); !ok || s.Store.DB.QueryRow("SELECT directory,eab_kid,eab_hmac FROM acme_authorities WHERE id=?", id).Scan(&old.Directory, &old.EabKid, &old.EabHmac) != nil {
			writeError(w, 404, "not_found", "Certificate authority not found")
			return
		}
	}
	var body acmeAuthorityInput
	if !decode(w, r, &body) {
		return
	}
	if problem := body.problem(); problem != "" {
		writeError(w, 400, "validation_failed", problem)
		return
	}
	// A stored key stays only with the account and the address it was given for.
	keep := body.EabHmac == "" && body.EabKid != ""
	if keep && (old.EabHmac == "" || old.EabKid != body.EabKid || old.Directory != body.Directory) {
		writeError(w, 400, "validation_failed", "Enter the HMAC key that belongs to this EAB key ID")
		return
	}
	if body.EabHmac != "" && !security.TOTPKeyLoaded() {
		writeError(w, 503, "key_missing", "The server's encryption key is not ready, so the HMAC key cannot be stored safely. Try again in a minute.")
		return
	}
	if body.Directory != old.Directory {
		// The agent fetches it: public addresses only, and it must answer as an ACME directory.
		var endpoint string
		if err := s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if _, err := s.Agent.Call(endpoint, "ssl.acme.check", map[string]any{"server": body.Directory}); err != nil {
			writeError(w, 400, "directory_refused", "This ACME directory cannot be used: "+err.Error())
			return
		}
	}
	tx, err := s.Store.DB.Begin()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer tx.Rollback()
	if id == 0 {
		res, execErr := tx.Exec("INSERT INTO acme_authorities(name,directory,eab_kid) VALUES (?,?,?)", body.Name, body.Directory, body.EabKid)
		if err = execErr; err == nil {
			id, err = res.LastInsertId()
		}
	} else {
		_, err = tx.Exec("UPDATE acme_authorities SET name=?,directory=?,eab_kid=? WHERE id=?", body.Name, body.Directory, body.EabKid, id)
	}
	if isUnique(err) {
		writeError(w, 409, "conflict", "A certificate authority with this name exists")
		return
	}
	if err == nil && !keep {
		sealed := ""
		if body.EabHmac != "" {
			sealed, err = security.SealTOTP(id, body.EabHmac) // bound to the row
		}
		if err == nil {
			_, err = tx.Exec("UPDATE acme_authorities SET eab_hmac=? WHERE id=?", sealed, id)
		}
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "ssl.authority.save", "acme_authority", security.Itoa(id), map[string]any{"name": body.Name, "directory": body.Directory})
	writeJSON(w, 200, map[string]any{"id": id})
}

// deleteACMEAuthority: DELETE /api/ssl/authorities/{id}. Certificates it gave stay; their next
// renewal comes from the authority of AutoSSL.
func (s *Server) deleteACMEAuthority(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 404, "not_found", "Certificate authority not found")
		return
	}
	tx, err := s.Store.DB.Begin()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer tx.Rollback()
	var used int64
	if err := tx.QueryRow("SELECT authority_id FROM ssl_settings WHERE id=1 FOR UPDATE").Scan(&used); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if used == id {
		writeError(w, 409, "in_use", "AutoSSL uses this certificate authority: choose another one there first")
		return
	}
	res, err := tx.Exec("DELETE FROM acme_authorities WHERE id=?", id)
	if err == nil {
		if n, _ := res.RowsAffected(); n == 0 {
			writeError(w, 404, "not_found", "Certificate authority not found")
			return
		}
		_, err = tx.Exec("UPDATE certificates SET authority_id=NULL WHERE authority_id=?", id)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "ssl.authority.delete", "acme_authority", security.Itoa(id), nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// acmeAuthorityExists: 0 is Let's Encrypt.
func (s *Server) acmeAuthorityExists(id int64) bool {
	var n int
	return id == 0 || id > 0 && s.Store.DB.QueryRow("SELECT COUNT(*) FROM acme_authorities WHERE id=?", id).Scan(&n) == nil && n == 1
}
