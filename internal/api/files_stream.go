package api

// File manager, account side, and the chunked upload and download both sides share.
// Data moves in 1 MiB chunks, so a large file never sits in memory at once.

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/security"
)

// safeFilePath is a first check of a path relative to the home: not absolute, no "..",
// no backslash. The agent does the real confinement, symlinks included.
func safeFilePath(value string) bool {
	if value == "" {
		return true
	}
	if strings.HasPrefix(value, "/") || strings.Contains(value, "..") || strings.Contains(value, "\\") {
		return false
	}
	return true
}

// streamUpload stores the "file" parts of a multipart upload below ?path=. Each part
// goes to the agent chunk by chunk; the chunk at offset 0 replaces an old file.
func (s *Server) streamUpload(w http.ResponseWriter, r *http.Request, accountID int64) {
	basePath := r.URL.Query().Get("path")
	if basePath == "" {
		basePath = "."
	}
	if !safeFilePath(basePath) {
		writeError(w, 400, "validation_failed", "Invalid path")
		return
	}
	reader, err := r.MultipartReader()
	if err != nil {
		writeError(w, 400, "bad_multipart", "A multipart file upload is required")
		return
	}
	// Root writes the file, so the kernel's quota does not stop it: count against the package here.
	// disk_used_mb can be hours old; shortcut: exact only with a fresh figure, measure in the agent when that matters.
	budget := int64(-1)
	if currentUser(r).Role != "admin" {
		var limitMb, usedMb int64
		if err := s.Store.DB.QueryRow("SELECT p.disk_mb,a.disk_used_mb FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?", accountID).Scan(&limitMb, &usedMb); err == nil && limitMb > 0 {
			budget = max((limitMb-usedMb)<<20, 0)
		}
	}
	uploaded := ""
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			writeError(w, 400, "bad_multipart", err.Error())
			return
		}
		if part.FormName() != "file" || part.FileName() == "" {
			part.Close()
			continue
		}
		// Only the last element of the client's file name is used.
		name := path.Base(part.FileName())
		if name == "." || name == "/" || name == "" {
			part.Close()
			continue
		}
		target := basePath
		if target == "." {
			target = name
		} else {
			// Always a folder, also with a dot in its name (public_html/example.com).
			target = strings.TrimSuffix(target, "/") + "/" + name
		}
		if !safeFilePath(target) {
			part.Close()
			writeError(w, 400, "validation_failed", "Invalid upload path")
			return
		}
		buf := make([]byte, 512<<10) // older agents take 1 MiB a request, in base64
		offset := 0
		for {
			extendUploadDeadlines(w)
			// Whole 1 MB chunks: a client trickling bytes does not turn each read into an agent call.
			n, readErr := io.ReadFull(part, buf)
			if readErr == io.ErrUnexpectedEOF {
				// A short last chunk, unless the body was cut off: then the next read fails too.
				if _, err := part.Read(make([]byte, 1)); err == io.EOF {
					readErr = io.EOF
				}
			}
			if budget >= 0 {
				if budget -= int64(n); budget < 0 {
					part.Close()
					writeError(w, 413, "quota_exceeded", "This upload does not fit in the account's disk space")
					return
				}
			}
			if n > 0 {
				chunk := base64.StdEncoding.EncodeToString(buf[:n])
				if _, err := s.fileAgent(accountID, "file.upload.chunk", target, map[string]any{"data": chunk, "offset": offset}); err != nil {
					part.Close()
					writeError(w, 502, "agent_error", err.Error())
					return
				}
				offset += n
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				part.Close()
				writeError(w, 400, "upload_failed", readErr.Error())
				return
			}
		}
		part.Close()
		uploaded = target
	}
	if uploaded == "" {
		writeError(w, 400, "validation_failed", "No file part supplied")
		return
	}
	writeJSON(w, 200, map[string]any{"uploaded": true, "path": uploaded})
}

// streamDownload sends one file as an attachment, read from the agent chunk by chunk.
func (s *Server) streamDownload(w http.ResponseWriter, r *http.Request, accountID int64) {
	filePath := r.URL.Query().Get("path")
	if filePath == "" || !safeFilePath(filePath) {
		writeError(w, 400, "validation_failed", "Invalid path")
		return
	}
	s.streamFile(w, accountID, filePath, path.Base(filePath))
}

// streamFile sends the file at filePath (relative to the home) as the attachment name.
func (s *Server) streamFile(w http.ResponseWriter, accountID int64, filePath, name string) {
	// The first one-byte read only learns the size, for Content-Length.
	first, err := s.fileAgent(accountID, "file.download.chunk", filePath, map[string]any{"offset": 0, "limit": 1})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	size, _ := first["size"].(float64)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+strings.NewReplacer("\"", "", "\r", "", "\n", "").Replace(name)+"\"")
	w.Header().Set("Content-Length", fmt.Sprintf("%.0f", size))
	offset := 0
	for {
		result, err := s.fileAgent(accountID, "file.download.chunk", filePath, map[string]any{"offset": offset, "limit": 1 << 20})
		if err != nil {
			return
		}
		raw, _ := result["data"].(string)
		data, err := base64.StdEncoding.DecodeString(raw)
		if err != nil || len(data) == 0 {
			break
		}
		extendUploadDeadlines(w) // per chunk: a large file outlives the server's write timeout
		if _, err := w.Write(data); err != nil {
			return
		}
		offset += len(data)
		if float64(offset) >= size {
			break
		}
	}
}

// accountFileList lists a folder of the caller's home.
func (s *Server) accountFileList(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "file_manager")
	if !ok {
		return
	}
	result, err := s.fileAgent(accountID, "file.list", r.URL.Query().Get("path"), nil)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// accountFileRead returns one file of the caller's home.
func (s *Server) accountFileRead(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "file_manager")
	if !ok {
		return
	}
	result, err := s.fileAgent(accountID, "file.read", r.URL.Query().Get("path"), nil)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// accountFileWrite replaces one file in the caller's home.
func (s *Server) accountFileWrite(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "file_manager")
	if !ok {
		return
	}
	var body struct {
		Path, Content string
		Create        bool // a new file: refused when one of that name exists
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Path == "" || !safeFilePath(body.Path) {
		writeError(w, 400, "validation_failed", "Invalid path")
		return
	}
	result, err := s.fileAgent(accountID, "file.write", body.Path, map[string]any{"content": body.Content, "create": body.Create})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// accountFileDownload streams a file of the caller's home.
func (s *Server) accountFileDownload(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "file_manager")
	if !ok {
		return
	}
	s.streamDownload(w, r, accountID)
}

// accountFileUpload stores uploaded files in the caller's home.
func (s *Server) accountFileUpload(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "file_manager")
	if !ok {
		return
	}
	s.streamUpload(w, r, accountID)
}

// accountFileAction runs one file operation in the caller's home. Only the fields
// that belong to op are passed on to the agent.
func (s *Server) accountFileAction(w http.ResponseWriter, r *http.Request, op string) {
	accountID, ok := s.requireAccountFeature(w, r, "file_manager")
	if !ok {
		return
	}
	var body struct {
		Path, Destination, Mode, Name, Format string
		Paths                                 []string
	}
	if !decode(w, r, &body) {
		return
	}
	if !safeFilePath(body.Path) || !safeFilePath(body.Destination) {
		writeError(w, 400, "validation_failed", "Invalid path")
		return
	}
	extra := map[string]any{}
	switch op {
	case "file.rename", "file.copy", "file.extract":
		extra["destination"] = body.Destination
	case "file.chmod":
		extra["mode"] = body.Mode
	case "file.archive":
		var ok bool
		if extra, ok = archiveExtra(w, body.Path, body.Paths, body.Format, body.Name, body.Destination); !ok {
			return
		}
	}
	result, err := s.fileAgent(accountID, op, body.Path, extra)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// The handlers below bind accountFileAction to one operation each.
func (s *Server) accountFileMkdir(w http.ResponseWriter, r *http.Request) {
	s.accountFileAction(w, r, "file.mkdir")
}
func (s *Server) accountFileDelete(w http.ResponseWriter, r *http.Request) {
	s.accountFileAction(w, r, "file.delete")
}
func (s *Server) accountFileRename(w http.ResponseWriter, r *http.Request) {
	s.accountFileAction(w, r, "file.rename")
}
func (s *Server) accountFileCopy(w http.ResponseWriter, r *http.Request) {
	s.accountFileAction(w, r, "file.copy")
}
func (s *Server) accountFileChmod(w http.ResponseWriter, r *http.Request) {
	s.accountFileAction(w, r, "file.chmod")
}
func (s *Server) accountFileArchive(w http.ResponseWriter, r *http.Request) {
	s.accountFileAction(w, r, "file.archive")
}
func (s *Server) accountFileExtract(w http.ResponseWriter, r *http.Request) {
	s.accountFileAction(w, r, "file.extract")
}

// archiveExtra checks the fields of file.archive (the agent checks them again) and returns
// them for the agent. It answers 400 itself when one is wrong.
func archiveExtra(w http.ResponseWriter, first string, paths []string, format, name, destination string) (map[string]any, bool) {
	if len(paths) > 1000 {
		writeError(w, 400, "validation_failed", "At most 1000 items")
		return nil, false
	}
	for _, p := range append([]string{first, destination}, paths...) {
		if !safeFilePath(p) {
			writeError(w, 400, "validation_failed", "Invalid path")
			return nil, false
		}
	}
	if format != "" && format != "zip" && format != "tar.gz" {
		writeError(w, 400, "validation_failed", "Format must be zip or tar.gz")
		return nil, false
	}
	if strings.ContainsAny(name, "/\\\x00\r\n") || name == "." || name == ".." || len(name) > 255 {
		writeError(w, 400, "validation_failed", "Invalid archive name")
		return nil, false
	}
	return map[string]any{"paths": paths, "format": format, "name": name, "destination": destination}, true
}

// archiveBusy holds the accounts that have a download archive being made.
var archiveBusy sync.Map

// streamArchive packs ?path= (repeated: entries of one folder) into a temporary zip or
// tar.gz (?format=) in the account's home root, streams it, and deletes it, as the account user.
func (s *Server) streamArchive(w http.ResponseWriter, r *http.Request, accountID int64) {
	q := r.URL.Query()
	paths := q["path"]
	if len(paths) == 0 {
		writeError(w, 400, "validation_failed", "Choose at least one file or folder")
		return
	}
	format := q.Get("format")
	if format == "" {
		format = "zip"
	}
	// One archive at a time per account: each one costs CPU and quota until it is sent.
	if _, busy := archiveBusy.LoadOrStore(accountID, true); busy {
		writeError(w, 429, "busy", "Another download archive of this account is being made; try again when it is done")
		return
	}
	defer archiveBusy.Delete(accountID)
	// The random, hidden name in the home root keeps it from clashing with the user's
	// files and from sitting inside a chosen folder; the agent sweeps leftovers hourly.
	tmpName := ".otono-download-" + security.RandomToken(12) + "." + format
	extra, ok := archiveExtra(w, paths[0], paths, format, tmpName, "")
	if !ok {
		return
	}
	// Packing may take the agent's whole 10 minutes, past the server's write timeout.
	extendWriteDeadline(w, 11*time.Minute)
	// The temporary archive goes even when packing fails or the browser stops reading;
	// never to the trash, and without touching the trash setting ("temp").
	defer s.fileAgent(accountID, "file.delete", tmpName, map[string]any{"trashDays": 0, "temp": true})
	if _, err := s.fileAgent(accountID, "file.archive", paths[0], extra); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	tmpPath := tmpName
	name := "files"
	if len(paths) == 1 {
		name = path.Base(paths[0])
	}
	s.streamFile(w, accountID, tmpPath, name+"."+format)
}

// accountFileDownloadArchive downloads several files, or a folder, of the caller's home as one archive.
func (s *Server) accountFileDownloadArchive(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "file_manager")
	if !ok {
		return
	}
	s.streamArchive(w, r, accountID)
}

// adminFileDownloadArchive is accountFileDownloadArchive for the account in ?accountId=.
func (s *Server) adminFileDownloadArchive(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, err := parseInt64(r.URL.Query().Get("accountId"))
	if err != nil {
		writeError(w, 400, "invalid_account", "Invalid account")
		return
	}
	s.streamArchive(w, r, accountID)
}

// adminFileUpload uploads into the home of the account in ?accountId=.
func (s *Server) adminFileUpload(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, err := parseInt64(r.URL.Query().Get("accountId"))
	if err != nil {
		writeError(w, 400, "invalid_account", "Invalid account")
		return
	}
	s.streamUpload(w, r, accountID)
}

// adminFileDownload downloads from the home of the account in ?accountId=.
func (s *Server) adminFileDownload(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, err := parseInt64(r.URL.Query().Get("accountId"))
	if err != nil {
		writeError(w, 400, "invalid_account", "Invalid account")
		return
	}
	s.streamDownload(w, r, accountID)
}
