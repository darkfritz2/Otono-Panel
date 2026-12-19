package api

// Administrator actions on one account: change the owning reseller, move the home directory.

import (
	"net/http"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// changeAccountOwner hands an account to another reseller, or to the administrator
// (resellerId 0). It only changes ownership in the panel database.
func (s *Server) changeAccountOwner(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var body struct {
		ResellerID int64 `json:"resellerId"`
	}
	if !decode(w, r, &body) {
		return
	}
	accountLimitsMu.Lock()
	defer accountLimitsMu.Unlock()
	a, denied := s.loadAccountRow(id)
	if denied == nil && a.Status == "terminated" {
		denied = errAccountNotFound
	}
	if denied == nil && body.ResellerID != a.ResellerID {
		var owner *store.Reseller
		if owner, denied = s.newOwner(body.ResellerID); denied == nil {
			denied = ownerChangeDenied(a, owner)
		}
		if denied == nil {
			denied = s.setAccountOwner(r, a, body.ResellerID)
		}
	}
	if denied != nil {
		denied.write(w)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "resellerId": body.ResellerID})
}

// moveAccount queues moving the account's home to another base (/home or /home2).
func (s *Server) moveAccount(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var body struct {
		Base string `json:"base"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Base != "/home" && body.Base != "/home2" {
		writeError(w, 400, "invalid_base", "Target must be /home or /home2")
		return
	}
	var status, home string
	if err := s.Store.DB.QueryRow("SELECT status,home_dir FROM accounts WHERE id=?", id).Scan(&status, &home); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	if status != "suspended" {
		writeError(w, 409, "conflict", "Suspend the account before moving it; unsuspend it afterwards")
		return
	}
	var pending int
	_ = s.Store.DB.QueryRow(`SELECT COUNT(*) FROM jobs WHERE type='account.move' AND status IN ('queued','running') AND JSON_EXTRACT(payload,'$.accountId')=?`, id).Scan(&pending)
	if pending > 0 {
		writeError(w, 409, "conflict", "A move of this account is already queued")
		return
	}
	jobID := s.queueJob("account.move", map[string]any{"accountId": id, "base": body.Base})
	if jobID == 0 {
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.move", "account", security.Itoa(id), map[string]any{"from": home, "base": body.Base})
	writeJSON(w, 202, map[string]any{"jobId": jobID, "status": "queued"})
}
