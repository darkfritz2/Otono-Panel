package api

import (
	"net/http"
	"time"

	"otonopanel/v3/internal/selfupdate"
)

// health: GET /api/health. Public. Reports whether the database answers.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if !publicLimit(w, r, "health", healthPerMinute) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	status := "ok"
	code := http.StatusOK
	var one int
	if err := s.Store.DB.QueryRow("SELECT 1").Scan(&one); err != nil {
		status = "degraded"
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, map[string]any{"status": status, "version": selfupdate.Version, "database": status == "ok", "time": time.Now().UTC()})
}
