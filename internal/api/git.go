package api

// Git deployments: clone or pull a repository into a folder of the account home. The
// worker runs the job; the agent runs git as the account user.

import (
	"fmt"
	"net/http"
	"strings"
)

// listGit returns the deployments of one account.
func (s *Server) listGit(w http.ResponseWriter, r *http.Request, accountID int64) {
	rows, err := s.Store.DB.Query("SELECT id,account_id,repo_url,branch,path,status,last_commit,last_error,last_deployed_at,created_at FROM git_deployments WHERE account_id=? ORDER BY id DESC", accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, acct int64
		var repo, branch, path, status, commit, lastError string
		var deployed, created any
		if rows.Scan(&id, &acct, &repo, &branch, &path, &status, &commit, &lastError, &deployed, &created) == nil {
			items = append(items, map[string]any{"id": id, "accountId": acct, "repoUrl": repo, "branch": branch, "path": path, "status": status, "lastCommit": commit, "lastError": lastError, "lastDeployedAt": deployed, "createdAt": created})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// validGitURL accepts https, http, git@ (SSH) and file:// URLs. The agent checks again
// and allows file:// only inside the account home.
func validGitURL(value string) bool {
	return strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "git@") || strings.HasPrefix(value, "file://")
}

// createGit registers a deployment and queues its first run.
func (s *Server) createGit(w http.ResponseWriter, r *http.Request, accountID int64) {
	var body struct {
		RepoURL, Branch, Path string
		SiteID                int64
		Deploy                *bool // false: only remember it (a restore); omitted: deploy now
	}
	if !decode(w, r, &body) {
		return
	}
	if !validGitURL(body.RepoURL) {
		writeError(w, 400, "validation_failed", "Repo must be https, git@ or file://")
		return
	}
	if body.Branch == "" {
		body.Branch = "main"
	}
	if body.Path == "" {
		body.Path = "public_html"
	}
	if strings.HasPrefix(body.Path, "/") || strings.Contains(body.Path, "..") {
		writeError(w, 400, "validation_failed", "Invalid path")
		return
	}
	if body.SiteID != 0 {
		var own int
		if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM sites WHERE id=? AND account_id=?", body.SiteID, accountID).Scan(&own); err != nil || own == 0 {
			writeError(w, 404, "not_found", "Site not found")
			return
		}
	}
	status := "queued"
	if body.Deploy != nil && !*body.Deploy {
		status = "idle"
	}
	res, err := s.Store.DB.Exec("INSERT INTO git_deployments(account_id,site_id,repo_url,branch,path,status) VALUES (?,?,?,?,?,?)", accountID, body.SiteID, body.RepoURL, body.Branch, body.Path, status)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	id, _ := res.LastInsertId()
	if status == "queued" {
		_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('git.deploy','queued',?)`, fmt.Sprintf(`{"deploymentId":%d}`, id))
	}
	writeJSON(w, 201, map[string]any{"id": id, "status": status})
}

// deployGit queues a new run of a deployment. accountID 0 (admin) skips the owner check.
func (s *Server) deployGit(w http.ResponseWriter, r *http.Request, accountID int64) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid deployment")
		return
	}
	var owner int64
	if err := s.Store.DB.QueryRow("SELECT account_id FROM git_deployments WHERE id=?", id).Scan(&owner); err != nil || (accountID > 0 && owner != accountID) {
		writeError(w, 404, "not_found", "Deployment not found")
		return
	}
	// The job is the guard, not the deployment's status: a status left by a restart would block it for good.
	res, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'git.deploy','queued',? FROM DUAL
		WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE type='git.deploy' AND status IN ('queued','running') AND JSON_VALUE(payload,'$.deploymentId')=?)`, fmt.Sprintf(`{"deploymentId":%d}`, id), id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, 409, "busy", "This deployment is already queued or running")
		return
	}
	_, _ = s.Store.DB.Exec("UPDATE git_deployments SET status='queued',last_error='' WHERE id=? AND status<>'deploying'", id)
	writeJSON(w, 202, map[string]any{"status": "queued"})
}

// deleteGit forgets a deployment; the deployed files stay.
func (s *Server) deleteGit(w http.ResponseWriter, r *http.Request, accountID int64) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid deployment")
		return
	}
	res, err := s.Store.DB.Exec("DELETE FROM git_deployments WHERE id=? AND (?=0 OR account_id=?)", id, accountID, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", "The deployment could not be deleted")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, 404, "not_found", "Deployment not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// adminGit is the admin entry: the account comes from ?accountId=.
func (s *Server) adminGit(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, err := parseInt64(r.URL.Query().Get("accountId"))
	if err != nil {
		writeError(w, 400, "invalid_account", "Invalid account")
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.listGit(w, r, accountID)
	case http.MethodPost:
		s.createGit(w, r, accountID)
	case http.MethodDelete:
		s.deleteGit(w, r, accountID)
	}
}

// accountGit is the account entry (feature app_manager).
func (s *Server) accountGit(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "app_manager")
	if !ok {
		return
	}
	switch {
	case r.Method == http.MethodGet:
		s.listGit(w, r, accountID)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/deploy"):
		s.deployGit(w, r, accountID)
	case r.Method == http.MethodPost:
		s.createGit(w, r, accountID)
	case r.Method == http.MethodDelete:
		s.deleteGit(w, r, accountID)
	}
}
