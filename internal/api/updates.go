package api

// Panel updates (admin): version check, update preferences and installing an update.

import (
	"errors"
	"net/http"

	"otonopanel/v3/internal/selfupdate"
	"otonopanel/v3/internal/updatesched"
)

// serverUpdates: GET shows the installed and latest version, preferences and the last
// update result; PATCH {"url","mode":"manual|notify|auto","hour":0-23} saves preferences.
func (s *Server) serverUpdates(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		latest := updatesched.Latest(s.Store)
		result := map[string]any{
			"current":    selfupdate.Version,
			"url":        s.Store.Setting("update.url", ""),
			"channel":    s.Store.Setting("update.channel", ""),
			"mode":       s.Store.Setting("update.mode", "manual"),
			"hour":       s.Store.Setting("update.hour", float64(3)),
			"latest":     s.Store.Setting("update.latest", nil),
			"checkedAt":  s.Store.Setting("update.checkedAt", ""),
			"checkError": s.Store.Setting("update.checkError", ""),
			"available":  latest != "" && selfupdate.Newer(latest, selfupdate.Version),
		}
		if status, err := updatesched.Status(s.Store.DB); err == nil {
			result["status"] = status["status"]
		}
		var id int64
		var state, jobErr string
		if s.Store.DB.QueryRow("SELECT id,status,COALESCE(error,'') FROM jobs WHERE type='panel.update' ORDER BY id DESC LIMIT 1").Scan(&id, &state, &jobErr) == nil {
			result["job"] = map[string]any{"id": id, "status": state, "error": jobErr}
		}
		writeJSON(w, 200, result)
		return
	}
	var body struct {
		URL     *string `json:"url"`
		Channel *string `json:"channel"`
		Mode    *string `json:"mode"`
		Hour    *int    `json:"hour"`
	}
	if !decode(w, r, &body) {
		return
	}
	meta := map[string]any{}
	if body.URL != nil {
		url := ""
		if *body.URL != "" {
			var err error
			if url, err = selfupdate.BaseURL(*body.URL); err != nil {
				writeError(w, 400, "validation_failed", err.Error())
				return
			}
		}
		if err := s.Store.SetSetting("update.url", url); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		_ = s.Store.SetSetting("update.checkedAt", "") // check the new location on the next run
		meta["url"] = url
	}
	if body.Channel != nil {
		if *body.Channel != "" && *body.Channel != "stable" && *body.Channel != "edge" {
			writeError(w, 400, "validation_failed", "Channel must be stable, edge or empty")
			return
		}
		_ = s.Store.SetSetting("update.channel", *body.Channel)
		_ = s.Store.SetSetting("update.checkedAt", "") // check the new channel on the next run
		meta["channel"] = *body.Channel
	}
	if body.Mode != nil {
		if *body.Mode != "manual" && *body.Mode != "notify" && *body.Mode != "auto" {
			writeError(w, 400, "validation_failed", "Mode must be manual, notify or auto")
			return
		}
		_ = s.Store.SetSetting("update.mode", *body.Mode)
		meta["mode"] = *body.Mode
	}
	if body.Hour != nil {
		if *body.Hour < 0 || *body.Hour > 23 {
			writeError(w, 400, "validation_failed", "Hour must be 0 to 23")
			return
		}
		_ = s.Store.SetSetting("update.hour", *body.Hour)
		meta["hour"] = *body.Hour
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "panel.update.settings", "server", "", meta)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// serverUpdateCheck fetches and verifies the manifest now.
func (s *Server) serverUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	m, err := updatesched.Check(s.Store.DB)
	if err != nil {
		writeError(w, 502, "update_check_failed", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"current": selfupdate.Version, "latest": m.Version, "notes": m.Notes, "published": m.Published, "available": selfupdate.Newer(m.Version, selfupdate.Version)})
}

// serverUpdateInstall queues the install of the latest checked version.
func (s *Server) serverUpdateInstall(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	latest := updatesched.Latest(s.Store)
	if latest == "" || !selfupdate.Newer(latest, selfupdate.Version) {
		writeError(w, 409, "no_update", "No newer version is known; check for updates first")
		return
	}
	id, err := updatesched.Queue(s.Store.DB, latest)
	if errors.Is(err, updatesched.ErrBusy) {
		writeError(w, 409, "busy", err.Error())
		return
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "panel.update.install", "server", "", map[string]any{"version": latest, "jobId": id})
	writeJSON(w, 202, map[string]any{"jobId": id, "version": latest})
}
