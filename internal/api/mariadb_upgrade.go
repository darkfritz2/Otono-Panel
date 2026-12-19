package api

// Upgrade of the panel's own MariaDB server (administrators; agent mariadb_upgrade.go).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
)

var mariadbVersionRE = regexp.MustCompile(`^[0-9]{2}\.[0-9]{1,2}$`)

// mariadbUpgrade: GET /api/server/mariadb-upgrade[?refresh=1] shows the installed version, what the
// enabled repositories offer and the last upgrade; POST {target, confirm} starts one as a job.
func (s *Server) mariadbUpgrade(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var endpoint, hostname string
	if err := s.Store.DB.QueryRow("SELECT endpoint,name FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint, &hostname); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if r.Method == http.MethodGet {
		result, err := s.Agent.Call(endpoint, "mariadb.upgrade.info", map[string]any{"refresh": r.URL.Query().Get("refresh") == "1"})
		if err != nil {
			writeError(w, 502, "agent_error", err.Error())
			return
		}
		// A job that ended before the upgrade started left its reason there.
		var id int64
		var status, reason string
		if s.Store.DB.QueryRow("SELECT id,status,COALESCE(error,'') FROM jobs WHERE type='mariadb.upgrade' ORDER BY id DESC LIMIT 1").Scan(&id, &status, &reason) == nil {
			result["job"] = map[string]any{"id": id, "status": status, "error": reason}
		}
		result["server"] = hostname
		writeJSON(w, 200, result)
		return
	}
	var body struct{ Target, Confirm string }
	if !decode(w, r, &body) {
		return
	}
	if !mariadbVersionRE.MatchString(body.Target) {
		writeError(w, 400, "validation_failed", "Choose a version")
		return
	}
	if body.Confirm != hostname {
		writeError(w, 400, "validation_failed", "Type the server's name ("+hostname+") to confirm the upgrade")
		return
	}
	var busy int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE status='running' OR type='mariadb.upgrade' AND status='queued'").Scan(&busy); err != nil || busy > 0 {
		writeError(w, 409, "jobs_running", fmt.Sprintf("%d job(s) are running: wait until they end (see Jobs)", busy))
		return
	}
	payload, _ := json.Marshal(map[string]any{"version": body.Target})
	res, err := s.Store.DB.Exec("INSERT INTO jobs(type,status,payload) VALUES ('mariadb.upgrade','queued',?)", payload)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	id, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mariadb.upgrade", "server", hostname, map[string]any{"target": body.Target, "ip": clientIP(r)})
	writeJSON(w, 202, map[string]any{"jobId": id})
}

// mariadbUpgradeClean: DELETE /api/server/mariadb-upgrade/copies removes the dump and the old data.
func (s *Server) mariadbUpgradeClean(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	endpoint, err := s.localEndpoint()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	result, err := s.Agent.Call(endpoint, "mariadb.upgrade.clean", map[string]any{})
	if err != nil {
		writeError(w, 409, "agent_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mariadb.upgrade.clean", "server", "", nil)
	writeJSON(w, 200, result)
}
