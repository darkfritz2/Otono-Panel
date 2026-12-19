package api

// Picture tools of the File Manager (docs/FILE_MANAGER.md): the agent does the work as the
// account user (file.images) and reports on each picture.

import (
	"net/http"
	"sync"
	"time"
)

// imagesBusy holds the accounts whose pictures are being worked on.
var imagesBusy sync.Map

// imagesRequest is what both sides send: paths are pictures of one folder, or one folder.
type imagesRequest struct {
	Paths          []string
	Action, Format string
	Width, Height  int
	Folder         string
	Replace        bool
}

// fileImages: POST /api/files/images, the administrator for any account.
func (s *Server) fileImages(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		AccountID int64
		imagesRequest
	}
	if decode(w, r, &body) {
		s.runImages(w, body.AccountID, body.imagesRequest)
	}
}

// accountFileImages: POST /api/account/files/images, the caller's own home.
func (s *Server) accountFileImages(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "file_manager")
	if !ok {
		return
	}
	var body imagesRequest
	if decode(w, r, &body) {
		s.runImages(w, accountID, body)
	}
}

// runImages checks the paths and calls the agent, which checks every value again.
func (s *Server) runImages(w http.ResponseWriter, accountID int64, req imagesRequest) {
	if len(req.Paths) == 0 || len(req.Paths) > 200 {
		writeError(w, 400, "validation_failed", "Choose 1 to 200 pictures, or one folder")
		return
	}
	for _, p := range req.Paths {
		if !safeFilePath(p) {
			writeError(w, 400, "validation_failed", "Invalid path")
			return
		}
	}
	// One run at a time for each account: the agent has one slot for all of them.
	if _, busy := imagesBusy.LoadOrStore(accountID, true); busy {
		writeError(w, 429, "busy", "Pictures of this account are being worked on; wait until that has finished")
		return
	}
	defer imagesBusy.Delete(accountID)
	extendWriteDeadline(w, 10*time.Minute) // the agent needs up to 6, the server's own limit is 60 s
	result, err := s.fileAgent(accountID, "file.images", req.Paths[0], map[string]any{
		"paths": req.Paths, "action": req.Action, "format": req.Format, "width": req.Width, "height": req.Height, "folder": req.Folder, "replace": req.Replace})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}
