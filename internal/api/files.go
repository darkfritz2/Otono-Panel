package api

// File manager, admin side: every call names the account in the request. fileAgent is
// the one path to the agent's file operations; the agent confines them to the home.

import (
	"database/sql"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
)

// parseInt64 parses a base-10 id from a query value.
func parseInt64(value string) (int64, error) { return strconv.ParseInt(value, 10, 64) }

// fileAgent runs one file operation of the agent for an account. The Linux user and
// the home always come from the database; extra adds the fields of the operation.
func (s *Server) fileAgent(accountID int64, op, path string, extra map[string]any) (map[string]any, error) {
	var username, home, endpoint string
	if err := s.Store.DB.QueryRow(`SELECT a.username,a.home_dir,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status<>'terminated'`, accountID).Scan(&username, &home, &endpoint); err != nil {
		return nil, err
	}
	payload := map[string]any{"username": username, "homeDir": home, "path": path}
	for key, value := range extra {
		if _, fixed := payload[key]; fixed && key != "path" {
			continue
		} // username/homeDir come from the DB only
		payload[key] = value
	}
	if _, set := payload["trashDays"]; op == "file.delete" && !set {
		payload["trashDays"] = s.Store.TweakInt("files.trash_days")
	} // Tweak setting: 0 deletes at once
	return s.Agent.Call(endpoint, op, payload)
}

// fileList lists a folder of the account home.
func (s *Server) fileList(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, err := parseInt64(r.URL.Query().Get("accountId"))
	if err != nil {
		writeError(w, 400, "invalid_account", "Invalid account")
		return
	}
	result, err := s.fileAgent(accountID, "file.list", r.URL.Query().Get("path"), nil)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// fileRead returns one file, base64-encoded by the agent.
func (s *Server) fileRead(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, err := parseInt64(r.URL.Query().Get("accountId"))
	if err != nil {
		writeError(w, 400, "invalid_account", "Invalid account")
		return
	}
	result, err := s.fileAgent(accountID, "file.read", r.URL.Query().Get("path"), nil)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// fileWrite replaces one file with the given content.
func (s *Server) fileWrite(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		AccountID     int64
		Path, Content string
		Create        bool
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Path == "" || strings.Contains(body.Path, "..") || strings.HasPrefix(body.Path, "/") {
		writeError(w, 400, "validation_failed", "Invalid path")
		return
	}
	if len(body.Content) > 15*1024*1024 {
		writeError(w, 413, "too_large", "File exceeds 10 MB")
		return
	}
	result, err := s.fileAgent(body.AccountID, "file.write", body.Path, map[string]any{"content": body.Content, "create": body.Create})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// fileMkdir creates a folder.
func (s *Server) fileMkdir(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		AccountID int64
		Path      string
	}
	if !decode(w, r, &body) {
		return
	}
	result, err := s.fileAgent(body.AccountID, "file.mkdir", body.Path, nil)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// fileDelete removes a file or folder; the account root is refused.
func (s *Server) fileDelete(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		AccountID int64
		Path      string
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Path == "" || body.Path == "." {
		writeError(w, 400, "validation_failed", "Cannot delete account root")
		return
	}
	result, err := s.fileAgent(body.AccountID, "file.delete", body.Path, nil)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// fileRename moves a file or folder inside the home.
func (s *Server) fileRename(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		AccountID         int64
		Path, Destination string
	}
	if !decode(w, r, &body) {
		return
	}
	result, err := s.fileAgent(body.AccountID, "file.rename", body.Path, map[string]any{"destination": body.Destination})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// fileCopy copies a file or folder inside the home.
func (s *Server) fileCopy(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		AccountID         int64
		Path, Destination string
	}
	if !decode(w, r, &body) {
		return
	}
	result, err := s.fileAgent(body.AccountID, "file.copy", body.Path, map[string]any{"destination": body.Destination})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// fileChmod changes the mode of a file or folder.
func (s *Server) fileChmod(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		AccountID  int64
		Path, Mode string
	}
	if !decode(w, r, &body) {
		return
	}
	result, err := s.fileAgent(body.AccountID, "file.chmod", body.Path, map[string]any{"mode": body.Mode})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// fileArchive packs a path, or several paths of one folder, into a zip or tar.gz.
func (s *Server) fileArchive(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		AccountID                       int64
		Path, Name, Format, Destination string
		Paths                           []string
	}
	if !decode(w, r, &body) {
		return
	}
	extra, ok := archiveExtra(w, body.Path, body.Paths, body.Format, body.Name, body.Destination)
	if !ok {
		return
	}
	result, err := s.fileAgent(body.AccountID, "file.archive", body.Path, extra)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// fileExtract unpacks an archive into a destination folder.
func (s *Server) fileExtract(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		AccountID         int64
		Path, Destination string
	}
	if !decode(w, r, &body) {
		return
	}
	result, err := s.fileAgent(body.AccountID, "file.extract", body.Path, map[string]any{"destination": body.Destination})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// fileDownload sends one whole file. It is not routed: adminFileDownload streams instead.
func (s *Server) fileDownload(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, err := parseInt64(r.URL.Query().Get("accountId"))
	if err != nil {
		writeError(w, 400, "invalid_account", "Invalid account")
		return
	}
	result, err := s.fileAgent(accountID, "file.read", r.URL.Query().Get("path"), nil)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	raw, _ := result["content"].(string)
	data, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		writeError(w, 500, "decode_error", "Invalid agent content")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment")
	_, _ = w.Write(data)
}

var _ = sql.ErrNoRows
