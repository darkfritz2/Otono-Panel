package api

// Administrator actions on one account: change the owning reseller, move the home directory.

import (
	"fmt"
	"net/http"

	"otonopanel/v3/internal/security"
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
	var current, packageOwner int64
	var ip, username string
	var diskMB, bandwidthMB int64
	if err := s.Store.DB.QueryRow(`SELECT COALESCE(a.reseller_id,0),COALESCE(p.reseller_id,0),COALESCE(a.ip_address,''),a.username,p.disk_mb,p.bandwidth_mb
		FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=? AND a.status<>'terminated'`, id).Scan(&current, &packageOwner, &ip, &username, &diskMB, &bandwidthMB); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	if body.ResellerID == current {
		writeJSON(w, 200, map[string]any{"ok": true, "resellerId": current})
		return
	}
	if body.ResellerID != 0 {
		var userID int64
		if err := s.Store.DB.QueryRow("SELECT user_id FROM resellers WHERE id=?", body.ResellerID).Scan(&userID); err != nil {
			writeError(w, 404, "not_found", "Reseller not found")
			return
		}
		reseller, err := s.resellerByUser(userID)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if reseller.Status != "active" {
			writeError(w, 409, "conflict", "Reseller is not active")
			return
		}
		if packageOwner != 0 && packageOwner != reseller.ID {
			writeError(w, 409, "conflict", "The account's package belongs to another reseller; change the package first")
			return
		}
		if !resellerPackageFits(reseller, diskMB, bandwidthMB) {
			writeError(w, 409, "limit_reached", "Unlimited packages are not available under a limited reseller")
			return
		}
		if reseller.MaxAccounts > 0 && reseller.AccountCount >= reseller.MaxAccounts {
			writeError(w, 409, "limit_reached", "Reseller account limit reached")
			return
		}
		if reseller.MaxDiskMB > 0 && reseller.DiskUsedMB+diskMB > reseller.MaxDiskMB {
			writeError(w, 409, "limit_reached", "Reseller disk limit would be exceeded")
			return
		}
		if reseller.MaxBandwidthMB > 0 && reseller.BandwidthUsedMB+bandwidthMB > reseller.MaxBandwidthMB {
			writeError(w, 409, "limit_reached", "Reseller bandwidth limit would be exceeded")
			return
		}
		if !containsString(reseller.IPs, ip) {
			writeError(w, 409, "invalid_ip", "The account's IP "+ip+" is not delegated to this reseller; delegate it or change the account IP first")
			return
		}
	} else if packageOwner != 0 {
		writeError(w, 409, "conflict", "The account's package belongs to a reseller; change the package first")
		return
	}
	if _, err := s.Store.DB.Exec("UPDATE accounts SET reseller_id=? WHERE id=?", nullID(body.ResellerID), id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.owner.change", "account", security.Itoa(id), map[string]any{"username": username, "from": current, "to": body.ResellerID})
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
	res, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.move','queued',?)`, fmt.Sprintf(`{"accountId":%d,"base":%q}`, id, body.Base))
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	jobID, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.move", "account", security.Itoa(id), map[string]any{"from": home, "base": body.Base})
	writeJSON(w, 202, map[string]any{"jobId": jobID, "status": "queued"})
}
