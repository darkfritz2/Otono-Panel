package api

import (
	"net/http"
)

// terminatePreview: GET /api/accounts/{id}/terminate-preview. What a terminate would remove,
// so the confirmation dialog can show it before anything is deleted. Same permission as the
// terminate action itself (an administrator, or the owning reseller with terminate_accounts).
func (s *Server) terminatePreview(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	if !s.authorizeAccountAction(w, r, id, "terminate") {
		return
	}
	var domain, username, home, status string
	var diskMB int64
	if err := s.Store.DB.QueryRow("SELECT domain,username,home_dir,status,disk_used_mb FROM accounts WHERE id=?", id).Scan(&domain, &username, &home, &status, &diskMB); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	counts := map[string]int{}
	for key, query := range map[string]string{
		"sites":       "SELECT COUNT(*) FROM sites WHERE account_id=?",
		"dnsZones":    "SELECT COUNT(*) FROM dns_zones WHERE account_id=?",
		"mailDomains": "SELECT COUNT(*) FROM mail_domains WHERE account_id=?",
		"mailboxes":   "SELECT COUNT(*) FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=?",
		"forwarders":  "SELECT COUNT(*) FROM mail_forwarders f JOIN mail_domains m ON m.id=f.domain_id WHERE m.account_id=?",
		"databases":   "SELECT COUNT(*) FROM account_databases WHERE account_id=?",
		"ftpAccounts": "SELECT COUNT(*) FROM ftp_accounts WHERE account_id=?",
		"apps":        "SELECT COUNT(*) FROM app_services WHERE account_id=?",
		"backups":     "SELECT COUNT(*) FROM backups WHERE account_id=? AND status='completed' AND type<>'home'",
	} {
		var n int
		// A count that failed must not show as 0 before a deletion that cannot be undone.
		if err := s.Store.DB.QueryRow(query, id).Scan(&n); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		counts[key] = n
	}
	writeJSON(w, 200, map[string]any{
		// counts.backups are the ones that stay (the worker drops unfinished ones and those in
		// the home) until retention removes them; nothing else is archived.
		"domain": domain, "username": username, "homeDir": home, "status": status, "diskUsedMb": diskMB, "counts": counts,
	})
}
