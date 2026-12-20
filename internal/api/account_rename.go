package api

// Changing an account's user name or its main domain (administrators).

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"otonopanel/v3/internal/security"
)

// renameAccount: POST /api/accounts/{id}/rename {username}. Queues a suspend, the rename and, for
// an account that was active, an unsuspend; one account's jobs run in order. When the rename is
// refused the unsuspend still runs, and the account is back as it was.
func (s *Server) renameAccount(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var body struct{ Username string }
	if !decode(w, r, &body) {
		return
	}
	name := strings.ToLower(strings.TrimSpace(body.Username))
	if !convertUserRE.MatchString(name) {
		writeError(w, 400, "validation_failed", "User name: 3 to 32 lower-case letters, digits or _, starting with a letter")
		return
	}
	var username, home, status, shell string
	var jail, protected bool
	if err := s.Store.DB.QueryRow("SELECT username,home_dir,status,shell_mode,ssh_jail,prevent_unsuspend FROM accounts WHERE id=?", id).Scan(&username, &home, &status, &shell, &jail, &protected); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	if status != "active" && status != "suspended" {
		writeError(w, 409, "conflict", "The account must be active or suspended")
		return
	}
	if name == username {
		writeError(w, 400, "validation_failed", "The account has this name")
		return
	}
	// Its own former name is free for it.
	var ownFormer, taken, busy int
	if err := s.Store.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM account_former_names WHERE username=? AND account_id=?),
		(SELECT COUNT(*) FROM accounts WHERE username=?)+(SELECT COUNT(*) FROM users WHERE username=?),
		(SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running') AND type IN ('account.move','account.convert','account.rename') AND (JSON_VALUE(payload,'$.accountId')=? OR JSON_VALUE(payload,'$.newAccountId')=?))`,
		name, id, name, name, id, id).Scan(&ownFormer, &taken, &busy); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if ownFormer == 0 && s.reservedAccountName(w, name) {
		return
	}
	if taken > 0 {
		writeError(w, 409, "conflict", "This user name is taken")
		return
	}
	if busy > 0 {
		writeError(w, 409, "conflict", "The account is being moved, converted or renamed")
		return
	}
	if shell == "jailed" || jail {
		writeError(w, 409, "jailed", "Set shell access to normal or disabled first (Shell access): the jail holds a mount of the home")
		return
	}
	wasActive := status == "active"
	if wasActive {
		res, err := s.Store.DB.Exec("UPDATE accounts SET status='suspending',updated_at=UTC_TIMESTAMP(3) WHERE id=? AND status='active'", id)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if n, _ := res.RowsAffected(); n == 0 {
			writeError(w, 409, "conflict", "The account's state changed: try again")
			return
		}
	}
	// All three jobs or none: a lone suspend would leave the account closed.
	tx, err := s.Store.DB.Begin()
	if err == nil {
		defer tx.Rollback()
		queue := func(kind, payload string, args ...any) {
			if err == nil {
				_, err = tx.Exec("INSERT INTO jobs(type,status,payload) VALUES (?,'queued',"+payload+")", append([]any{kind}, args...)...)
			}
		}
		if wasActive {
			queue("account.suspend", "JSON_OBJECT('accountId',?,'previousStatus','active','quiet',TRUE)", id)
		}
		// The new name is taken from now on: an account made meanwhile would get this one's home.
		if err == nil && ownFormer == 0 {
			_, err = tx.Exec("INSERT INTO account_former_names(username,account_id) VALUES (?,?)", name, id)
		}
		queue("account.rename", fmt.Sprintf("JSON_OBJECT('accountId',?,'username',?,'reserved',%t)", ownFormer == 0), id, name)
		if wasActive {
			queue("account.unsuspend", "JSON_OBJECT('accountId',?,'quiet',TRUE)", id)
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		if wasActive {
			_, _ = s.Store.DB.Exec("UPDATE accounts SET status='active' WHERE id=? AND status='suspending'", id)
		}
		if isUnique(err) {
			writeError(w, 409, "conflict", "This user name is taken")
			return
		}
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.rename", "account", security.Itoa(id), map[string]any{"from": username, "to": name, "ip": clientIP(r)})
	writeJSON(w, 202, map[string]any{"status": "queued", "username": name})
}

// setMainDomain: POST /api/accounts/{id}/main-domain {domain}. A domain the account has already
// changes places with the main one; a new one takes over the main site, and the old one stays as
// an alias of it. The old domain keeps its mail, DNS zone and certificate either way.
func (s *Server) setMainDomain(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var body struct{ Domain string }
	if !decode(w, r, &body) {
		return
	}
	domain := strings.ToLower(strings.TrimSpace(body.Domain))
	if !domainNameRE.MatchString(domain) {
		writeError(w, 400, "validation_failed", "Invalid domain")
		return
	}
	var username, old, endpoint string
	if err := s.Store.DB.QueryRow("SELECT a.username,a.domain,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status='active'", id).Scan(&username, &old, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Active account not found")
		return
	}
	if domain == old {
		writeError(w, 400, "validation_failed", "This is the main domain already")
		return
	}
	if taken, err := s.Store.DomainBelongsToOther(id, domain); err != nil || taken {
		writeError(w, 409, "conflict", "This name is inside a domain of another account")
		return
	}
	tx, err := s.Store.DB.Begin()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer tx.Rollback()
	var oldSite int64
	if err := tx.QueryRow("SELECT id FROM sites WHERE account_id=? AND domain=? FOR UPDATE", id, old).Scan(&oldSite); err != nil {
		writeError(w, 409, "no_main_site", "The account has no site for its main domain")
		return
	}
	var owner, newSite int64
	var siteType string
	err = tx.QueryRow("SELECT id,account_id,site_type FROM sites WHERE domain=? FOR UPDATE", domain).Scan(&newSite, &owner, &siteType)
	oldType := "addon"
	run := func(query string, args ...any) {
		if err == nil {
			_, err = tx.Exec(query, args...)
		}
	}
	if err == nil {
		if owner != id {
			writeError(w, 409, "conflict", "Another account has this domain")
			return
		}
		if siteType == "redirect" {
			writeError(w, 400, "validation_failed", "This domain only redirects: delete the redirect first")
			return
		}
		if siteType == "alias" {
			// It shows the main site or another one: it stays that site's folder, under this name.
			oldType = "alias"
			var parent int64
			if tx.QueryRow("SELECT COALESCE(parent_id,0) FROM sites WHERE id=?", newSite).Scan(&parent); parent != oldSite {
				writeError(w, 400, "validation_failed", "This domain is an alias of another site: delete the alias first")
				return
			}
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		writeError(w, 500, "internal_error", err.Error())
		return
	} else {
		// The main site's row takes the new name, so its PHP, web and app settings stay with it.
		oldType, newSite, siteType, err = "alias", 0, "alias", nil
	}
	if siteType == "alias" {
		if newSite > 0 {
			run("DELETE FROM sites WHERE id=?", newSite)
		}
		run("UPDATE sites SET domain=?,status='pending' WHERE id=?", domain, oldSite)
		run("UPDATE app_services SET domain=?,url=? WHERE account_id=? AND domain=? AND runtime IN ('node','python','ruby','container')", domain, "http://"+domain+"/", id, old)
		run(`INSERT INTO sites(account_id,node_id,domain,type,document_root,php_version,engine,status,site_type,parent_id)
			SELECT account_id,node_id,?,'alias',document_root,php_version,engine,'pending','alias',id FROM sites WHERE id=?`, old, oldSite)
	} else {
		run("UPDATE sites SET type='main',site_type='main',parent_id=NULL WHERE id=?", newSite)
		run("UPDATE sites SET type='addon',site_type='addon' WHERE id=?", oldSite)
	}
	run("UPDATE accounts SET domain=?,updated_at=UTC_TIMESTAMP(3) WHERE id=?", domain, id)
	run("INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',JSON_OBJECT('siteId',id) FROM sites WHERE account_id=? AND domain IN (?,?)", id, domain, old)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		if isUnique(err) {
			writeError(w, 409, "conflict", "Another account has this domain")
		} else {
			writeError(w, 500, "internal_error", err.Error())
		}
		return
	}
	warning := ""
	if _, err := s.Agent.Call(endpoint, "account.domain", map[string]any{"username": username, "domain": domain}); err != nil {
		warning = "The account's own files on the server still name the old domain: " + err.Error()
	}
	var zones int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM dns_zones WHERE domain=? OR RIGHT(?,LENGTH(domain)+1)=CONCAT('.',domain)", domain, domain).Scan(&zones)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.domain.change", "account", security.Itoa(id), map[string]any{"from": old, "to": domain, "ip": clientIP(r)})
	writeJSON(w, 200, map[string]any{"domain": domain, "oldType": oldType, "zone": zones > 0, "warning": warning})
}
