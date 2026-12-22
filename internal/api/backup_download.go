package api

// Backup download: streams an archive from the node to the browser in 1 MiB chunks.

import (
	"database/sql"
	"encoding/base64"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"otonopanel/v3/internal/store"
)

// backupDownload streams one backup. accountID 0 is an administrator; any other value
// must own the backup, and never gets mysql-data. For a partial archive the agent first
// builds a tar; it is removed when the request ends, however it ends.
func (s *Server) backupDownload(w http.ResponseWriter, r *http.Request, accountID int64) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid backup")
		return
	}
	var snapshot, archive, encrypted, endpoint string
	var owner int64
	var finished sql.NullTime
	err := s.Store.DB.QueryRow(`SELECT COALESCE(b.account_id,0),b.path,b.archive_path,b.encrypted_path,n.endpoint,b.finished_at FROM backups b LEFT JOIN accounts a ON a.id=b.account_id JOIN nodes n ON n.id=`+store.BackupNode+` WHERE b.id=?`, id).Scan(&owner, &snapshot, &archive, &encrypted, &endpoint, &finished)
	if err != nil {
		writeError(w, 404, "not_found", "Backup not found")
		return
	}
	// A foreign backup answers like a missing one, so ids leak nothing. A terminated
	// account's backup (owner 0) is the administrator's only.
	if accountID > 0 && owner != accountID {
		writeError(w, 404, "not_found", "Backup not found")
		return
	}
	components := strings.TrimSpace(r.URL.Query().Get("components"))
	// An account's download is built from the snapshot: the portable archive also holds
	// panel.json with the password hashes of every mailbox, for a rebuild by the administrator.
	if accountID > 0 && components == "" && strings.HasPrefix(snapshot, "/var/backups/otono/snapshots/") {
		components = "homedir,mysql,mail,ssl,dns,cron,logs"
	}
	// Archives made before mysql-data was left out (before backup.archiveCleanSince, set
	// by the worker) may hold every database on the server. For such a backup whose
	// snapshot has a mysql-data folder, an account gets a tar built from the snapshot
	// without it. backup.read answers "no such file" only when the folder is missing; any
	// other answer counts as present.
	cleanSince, _ := time.Parse(time.RFC3339, fmt.Sprint(s.Store.Setting("backup.archiveCleanSince", "")))
	oldArchive := !finished.Valid || cleanSince.IsZero() || finished.Time.Before(cleanSince)
	if accountID > 0 && components == "" && snapshot != "" && oldArchive {
		_, err := s.Agent.Call(endpoint, "backup.read", map[string]any{"path": snapshot + "/mysql-data", "offset": 0, "limit": 1})
		if err == nil || !strings.Contains(err.Error(), "no such file") {
			components = "homedir,mysql,mail,ssl,dns,cron,logs"
		}
	}
	// A restic-engine backup has an archive only when it was uploaded: the download is built
	// on demand from the snapshot (the agent streams the home from the repository).
	if components == "" && archive == "" && encrypted == "" && strings.HasPrefix(snapshot, "/var/backups/otono/snapshots/") {
		components = "homedir,mysql,mail,ssl,dns,cron,logs"
	}
	path := ""
	if components != "" {
		requested := []any{}
		for _, item := range strings.Split(components, ",") {
			if item = strings.TrimSpace(item); item != "" {
				// mysql-data holds every database on the server: administrators only.
				if item == "mysql-data" && accountID > 0 {
					writeError(w, 403, "forbidden", "This component is for administrators only")
					return
				}
				requested = append(requested, item)
			}
		}
		extendWriteDeadline(w, 30*time.Minute) // building the archive outlasts the server's 60 s
		result, err := s.Agent.Call(endpoint, "backup.partial", map[string]any{"path": snapshot, "components": requested})
		if err != nil {
			writeError(w, 502, "agent_error", err.Error())
			return
		}
		path, _ = result["path"].(string)
		if path != "" {
			defer func() { _, _ = s.Agent.Call(endpoint, "backup.remove", map[string]any{"path": path}) }()
		}
	} else if archive != "" {
		path = archive
	} else if encrypted != "" {
		path = encrypted
	}
	if path == "" {
		writeError(w, 409, "no_archive", "Backup has no downloadable archive")
		return
	}
	// The first one-byte read only learns the size, for Content-Length.
	first, err := s.Agent.Call(endpoint, "backup.read", map[string]any{"path": path, "offset": 0, "limit": 1})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	size, _ := first["size"].(float64)
	name := filepath.Base(path)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(name, `"`, "")+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(int64(size), 10))
	offset := 0
	for {
		extendWriteDeadline(w, 2*time.Minute) // per chunk: a large backup takes longer than the server's 60 s
		result, err := s.Agent.Call(endpoint, "backup.read", map[string]any{"path": path, "offset": offset, "limit": 1 << 20})
		if err != nil {
			return
		}
		raw, _ := result["data"].(string)
		data, err := base64.StdEncoding.DecodeString(raw)
		if err != nil || len(data) == 0 {
			break
		}
		if _, err := w.Write(data); err != nil {
			break
		}
		offset += len(data)
		if float64(offset) >= size {
			break
		}
	}
}

// adminBackupDownload may download any backup.
func (s *Server) adminBackupDownload(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	s.backupDownload(w, r, 0)
}

// accountBackupDownload downloads a backup of the caller's own account.
func (s *Server) accountBackupDownload(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "backup_manager")
	if !ok {
		return
	}
	s.backupDownload(w, r, accountID)
}
