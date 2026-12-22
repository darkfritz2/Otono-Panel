package api

// Turns a finished backup snapshot into a downloadable archive (admin).

import (
	"net/http"

	"otonopanel/v3/internal/store"
)

// archiveBackup asks the agent to pack a completed snapshot. The path comes from the
// backups table, never from the request.
func (s *Server) archiveBackup(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid backup")
		return
	}
	var path, endpoint, status string
	if err := s.Store.DB.QueryRow(`SELECT b.path,n.endpoint,b.status FROM backups b LEFT JOIN accounts a ON a.id=b.account_id JOIN nodes n ON n.id=`+store.BackupNode+` WHERE b.id=?`, id).Scan(&path, &endpoint, &status); err != nil {
		writeError(w, 404, "not_found", "Backup not found")
		return
	}
	if status != "completed" {
		writeError(w, 409, "conflict", "Backup is not complete")
		return
	}
	result, err := s.Agent.Call(endpoint, "backup.archive", map[string]any{"path": path})
	if err != nil {
		writeError(w, 500, "archive_failed", err.Error())
		return
	}
	writeJSON(w, 202, result)
}
