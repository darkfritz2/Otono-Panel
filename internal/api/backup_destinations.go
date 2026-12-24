package api

// Remote backup destinations (S3, FTP, Google Drive, rsync, WebDAV). Admin only.

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"otonopanel/v3/internal/security"
)

// listBackupDestinations returns the destinations. Secrets are never sent back: only
// the names of the secret fields that are set.
func (s *Server) listBackupDestinations(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query("SELECT id,name,type,config,secret,enabled,last_test,last_result FROM backup_destinations ORDER BY id")
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var name, typ, result string
		var config, secret []byte
		var enabled int
		var lastTest sql.NullTime
		if rows.Scan(&id, &name, &typ, &config, &secret, &enabled, &lastTest, &result) == nil {
			var cfg map[string]any
			_ = json.Unmarshal(config, &cfg)
			keys := []string{}
			var sec map[string]any
			_ = json.Unmarshal(secret, &sec)
			for key := range sec {
				keys = append(keys, key)
			}
			items = append(items, map[string]any{"id": id, "name": name, "type": typ, "config": cfg, "enabled": enabled != 0, "lastTest": lastTest.Time, "lastResult": result, "secretKeys": keys})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// saveBackupDestination stores a new destination.
func (s *Server) saveBackupDestination(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		Name, Type     string
		Config, Secret map[string]any
		Enabled        bool
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Name == "" || (body.Type != "s3" && body.Type != "ftp" && body.Type != "google-drive" && body.Type != "rsync" && body.Type != "webdav" && body.Type != "local" && body.Type != "nfs") {
		writeError(w, 400, "validation_failed", "Name and a valid destination type are required")
		return
	}
	config, _ := json.Marshal(body.Config)
	secret, _ := json.Marshal(body.Secret)
	secret, err := security.SealDestination(secret)
	if err != nil {
		writeError(w, 500, "internal_error", "The login could not be encrypted")
		return
	}
	res, err := s.Store.DB.Exec("INSERT INTO backup_destinations(name,type,config,secret,enabled) VALUES (?,?,?,?,?)", body.Name, body.Type, config, secret, body.Enabled)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	id, _ := res.LastInsertId()
	writeJSON(w, 201, map[string]any{"id": id})
}

// deleteBackupDestination removes a destination.
func (s *Server) deleteBackupDestination(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid destination")
		return
	}
	var name string
	_ = s.Store.DB.QueryRow("SELECT name FROM backup_destinations WHERE id=?", id).Scan(&name)
	auditNote(r, "name", name)
	_, _ = s.Store.DB.Exec("DELETE FROM backup_destinations WHERE id=?", id)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// testBackupDestination lets every server that makes backups try the destination (the panel's own
// uploads its own copy) and stores the result.
func (s *Server) testBackupDestination(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid destination")
		return
	}
	var typ, name, result string
	var config, secret []byte
	if err := s.Store.DB.QueryRow("SELECT name,type,config,secret FROM backup_destinations WHERE id=?", id).Scan(&name, &typ, &config, &secret); err != nil {
		writeError(w, 404, "not_found", "Destination not found")
		return
	}
	var cfg map[string]any
	_ = json.Unmarshal(config, &cfg)
	sec, err := security.OpenDestination(secret)
	if err != nil {
		writeError(w, 500, "internal_error", "The destination's login does not open: "+err.Error())
		return
	}
	servers, err := s.joinedServers("role<>'dns'")
	if err != nil || len(servers) == 0 {
		writeError(w, 409, "no_node", "The servers could not be read")
		return
	}
	extendWriteDeadline(w, 13*time.Minute) // the first NFS destination installs nfs-utils
	failed := []string{}
	for _, answer := range s.askAll(servers, "backup.destination", map[string]any{"action": "test", "type": typ, "config": cfg, "secret": sec}) {
		if answer.err != nil && len(servers) > 1 {
			failed = append(failed, answer.name+": "+answer.err.Error())
		} else if answer.err != nil {
			failed = append(failed, answer.err.Error())
		}
	}
	if len(failed) > 0 {
		result = strings.Join(failed, "; ")
		_, _ = s.Store.DB.Exec("UPDATE backup_destinations SET last_test=UTC_TIMESTAMP(3),last_result=? WHERE id=?", result, id)
		writeJSON(w, 200, map[string]any{"ok": false, "error": result, "name": name})
		return
	}
	_, _ = s.Store.DB.Exec("UPDATE backup_destinations SET last_test=UTC_TIMESTAMP(3),last_result=? WHERE id=?", "test passed", id)
	writeJSON(w, 200, map[string]any{"ok": true, "result": servers[0].result, "name": name})
}
