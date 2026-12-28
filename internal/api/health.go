package api

import (
	"context"
	"net/http"
	"sync"
	"time"

	"otonopanel/v3/internal/selfupdate"
)

// healthSeen keeps the database's last answer for a second: however many ask, from however many
// addresses, the database is asked once a second.
var healthSeen struct {
	sync.Mutex
	at time.Time
	ok bool
}

func (s *Server) databaseAnswers() bool {
	healthSeen.Lock()
	defer healthSeen.Unlock()
	if time.Since(healthSeen.at) >= time.Second {
		// With a time limit: the others wait here, and a database that hangs must not hold them for good.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		var one int
		healthSeen.ok = s.Store.DB.QueryRowContext(ctx, "SELECT 1").Scan(&one) == nil
		cancel()
		healthSeen.at = time.Now()
	}
	return healthSeen.ok
}

// health: GET /api/health. Public. Reports whether the database answers.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if !publicLimit(w, r, "health", healthPerMinute, 0) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	status := "ok"
	code := http.StatusOK
	if !s.databaseAnswers() {
		status = "degraded"
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, map[string]any{"status": status, "version": selfupdate.Version, "database": status == "ok", "time": time.Now().UTC()})
}
