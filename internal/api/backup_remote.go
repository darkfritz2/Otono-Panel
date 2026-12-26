package api

// Restore from destination: what a backup destination holds, and restoring the panel or accounts
// from it on a rebuilt server (docs/BACKUPS.md). Administrators only.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"otonopanel/v3/internal/security"
)

var (
	remoteArchiveRE  = regexp.MustCompile(`^cpmove-([a-z][a-z0-9_]{0,31})-\d{8}T\d{6}Z\.tar(?:\.gz)?(?:\.enc)?$`)
	remotePanelTarRE = regexp.MustCompile(`^otono-panel-\d{8}T\d{6}Z\.tar(?:\.enc)?$`)
)

// destinationPayload reads a destination, with its login, for an agent call.
func (s *Server) destinationPayload(w http.ResponseWriter, r *http.Request) (map[string]any, string, bool) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid destination")
		return nil, "", false
	}
	var name, typ string
	var config, secret []byte
	if err := s.Store.DB.QueryRow("SELECT name,type,config,secret FROM backup_destinations WHERE id=?", id).Scan(&name, &typ, &config, &secret); err != nil {
		writeError(w, 404, "not_found", "Destination not found")
		return nil, "", false
	}
	var cfg map[string]any
	_ = json.Unmarshal(config, &cfg)
	sec, err := security.OpenDestination(secret)
	if err != nil {
		writeError(w, 500, "internal_error", "The destination's login does not open: "+err.Error())
		return nil, "", false
	}
	return map[string]any{"type": typ, "config": cfg, "secret": sec}, name, true
}

// remoteBackups: GET /api/backup-destinations/{id}/backups. The backups of this panel at the
// destination; each account archive says which account here has its name.
func (s *Server) remoteBackups(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	payload, _, ok := s.destinationPayload(w, r)
	if !ok {
		return
	}
	payload["action"] = "list"
	extendWriteDeadline(w, 13*time.Minute) // the first NFS destination installs nfs-utils
	var result map[string]any
	if payload["type"] == "local" { // each server has uploaded into its own folder of that name
		answers, err := s.askJoined("backup.destination", payload)
		if err == nil {
			result, err = mergeRemoteLists(answers)
		}
		if err != nil {
			writeError(w, 502, "agent_error", err.Error())
			return
		}
	} else if result, ok = s.serverCall(w, "backup.destination", payload); !ok {
		return
	}
	known := map[string]any{}
	rows, err := s.Store.DB.Query("SELECT a.id,a.username,a.domain,a.status,n.is_local,n.name FROM accounts a JOIN nodes n ON n.id=a.node_id")
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	total := 0
	for rows.Next() {
		var id int64
		var username, domain, status, server string
		var local bool
		if err := rows.Scan(&id, &username, &domain, &status, &local, &server); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		known[username] = map[string]any{"id": id, "domain": domain, "status": status, "local": local, "server": server}
		total++
	}
	if err := rows.Err(); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	result["known"], result["panelAccounts"] = known, total
	writeJSON(w, 200, result)
}

// mergeRemoteLists makes one list of what the servers have in their local folders; the first answer is
// of the panel's own server. A share mounted on several servers is listed once. An error when no server
// could read the folder; otherwise the servers that could not are named in "problems".
func mergeRemoteLists(answers []askedServer) (map[string]any, error) {
	accounts, panel, problems := []map[string]any{}, any([]any{}), []string{}
	seen, here := map[string]bool{}, map[string]any{}
	numbers := map[string]float64{}
	read := 0
	for i, a := range answers {
		if a.err != nil {
			problems = append(problems, a.name+": "+a.err.Error())
			continue
		}
		read++
		for _, n := range []string{"cut", "encrypted", "other"} {
			v, _ := a.result[n].(float64)
			numbers[n] += v
		}
		if i == 0 && a.result["panel"] != nil { // the panel is restored from its own server's folder only
			panel = a.result["panel"]
		}
		list, _ := a.result["accounts"].([]any)
		for _, raw := range list {
			item, _ := raw.(map[string]any)
			name, _ := item["name"].(string)
			user, _ := item["username"].(string)
			if i == 0 {
				here[user] = item["userExists"]
			}
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			// Asked is whether the user is on the panel's server: null when that one has no backup of it to
			// say so.
			item["userExists"] = here[user]
			item["server"] = a.name
			accounts = append(accounts, item)
		}
	}
	if read == 0 {
		if len(answers) == 1 {
			return nil, answers[0].err
		}
		return nil, errors.New(strings.Join(problems, "; "))
	}
	slices.SortStableFunc(accounts, func(a, b map[string]any) int {
		return strings.Compare(fmt.Sprint(b["stamp"]), fmt.Sprint(a["stamp"]))
	})
	return map[string]any{"panel": panel, "accounts": accounts, "cut": numbers["cut"], "encrypted": numbers["encrypted"], "other": numbers["other"], "problems": problems}, nil
}

// restoreRemoteAccounts: POST /api/backup-destinations/{id}/restore-accounts {names, nodeId}. One job per
// archive: it fetches the archive, then restores it as an uploaded one (worker backup.fetch).
func (s *Server) restoreRemoteAccounts(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid destination")
		return
	}
	var body struct {
		Names  []string
		NodeID int64 // the server for accounts that are not here; 0: each goes to the least used
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.Names) == 0 || len(body.Names) > 1000 {
		writeError(w, 400, "validation_failed", "Choose 1 to 1000 accounts")
		return
	}
	var destination string
	if err := s.Store.DB.QueryRow("SELECT name FROM backup_destinations WHERE id=?", id).Scan(&destination); err != nil {
		writeError(w, 404, "not_found", "Destination not found")
		return
	}
	seen, checked := map[string]bool{}, false
	for _, name := range body.Names {
		m := remoteArchiveRE.FindStringSubmatch(name)
		if m == nil {
			writeError(w, 400, "validation_failed", "Not an account backup of this panel: "+name)
			return
		}
		if seen[m[1]] {
			writeError(w, 400, "validation_failed", "Choose one backup of "+m[1])
			return
		}
		seen[m[1]] = true
		var status, server, reached string
		if s.Store.DB.QueryRow("SELECT a.status,n.name,n.status FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.username=?", m[1]).Scan(&status, &server, &reached) == nil {
			if status != "active" {
				writeError(w, 409, "account_inactive", "The account "+m[1]+" is "+status+": only an active account can be restored")
				return
			}
			if reached == "offline" {
				writeError(w, 503, "server_offline", server+", the server of "+m[1]+", does not answer. The panel tries it again every minute.")
				return
			}
		} else if !checked { // a server must take new accounts: said before the archive is fetched
			if _, checked = s.spreadImports(w, body.NodeID, 1); !checked {
				return
			}
		}
		var busy int
		if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM migrations WHERE username=? AND status IN ('queued','running')", m[1]).Scan(&busy); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if busy > 0 {
			writeError(w, 409, "conflict", "A restore of "+m[1]+" is waiting or running already")
			return
		}
	}
	tx, err := s.Store.DB.Begin()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer tx.Rollback()
	for _, name := range body.Names {
		username := remoteArchiveRE.FindStringSubmatch(name)[1]
		res, err := tx.Exec("INSERT INTO migrations(kind,source_host,username,status,progress,message,archive_path) VALUES ('restore',?,?,'queued',0,'waiting to be fetched',?)", destination, username, name)
		if err == nil {
			migrationID, _ := res.LastInsertId()
			_, err = tx.Exec("INSERT INTO jobs(type,status,payload) VALUES ('backup.fetch','queued',?)", fmt.Sprintf(`{"migrationId":%d,"destinationId":%d,"restoreAs":%d,"nodeId":%d}`, migrationID, id, currentUser(r).ID, body.NodeID))
		}
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
	}
	if err := tx.Commit(); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "backup.remote.restore", "backup_destination", security.Itoa(id), map[string]any{"names": body.Names, "nodeId": body.NodeID, "ip": clientIP(r)})
	writeJSON(w, 202, map[string]any{"queued": len(body.Names)})
}

// restoreRemotePanel: POST /api/backup-destinations/{id}/restore-panel {name, password, recoveryKey, fingerprint}. Replaces
// this panel's database and settings, users and passwords included, so it asks for a signed-in
// administrator's password and works only while the panel has no accounts.
func (s *Server) restoreRemotePanel(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if sessionFrom(r) == nil {
		writeError(w, 403, "forbidden", "Sign in to the panel to restore it")
		return
	}
	var body struct{ Name, Password, RecoveryKey, Fingerprint string }
	if !decode(w, r, &body) {
		return
	}
	if !remotePanelTarRE.MatchString(body.Name) {
		writeError(w, 400, "validation_failed", "Not a panel backup")
		return
	}
	if !s.confirmPassword(w, r, currentUser(r), body.Password) {
		return
	}
	var accounts, busy int
	if err := s.Store.DB.QueryRow("SELECT (SELECT COUNT(*) FROM accounts),(SELECT COUNT(*) FROM jobs WHERE status='running')").Scan(&accounts, &busy); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if accounts > 0 {
		writeError(w, 409, "conflict", fmt.Sprintf("This panel has %d account(s). Its backup is restored here only on a new, empty panel", accounts))
		return
	}
	if busy > 0 {
		writeError(w, 409, "conflict", "A job is running: wait until it is done")
		return
	}
	payload, destination, ok := s.destinationPayload(w, r)
	if !ok {
		return
	}
	payload["action"], payload["name"], payload["recoveryKey"], payload["fingerprint"] = "start", body.Name, body.RecoveryKey, body.Fingerprint
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "panel.restore", "backup_destination", destination, map[string]any{"name": body.Name, "signatureChecked": strings.TrimSpace(body.Fingerprint) != "", "ip": clientIP(r)})
	extendWriteDeadline(w, 6*time.Hour) // the copy is fetched first
	if result, ok := s.serverCall(w, "panel.restore", payload); ok {
		writeJSON(w, 202, result)
	}
}

// panelBackupKey: GET /api/server/panel-backup-key says whether the uploaded panel backups are encrypted, and
// the fingerprint that signs them when they are not;
// POST {action: create|remove, password} changes it. The new recovery key is in this answer only: with it
// and a copy the whole panel can be read, so it needs a signed-in administrator's password.
func (s *Server) panelBackupKey(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	action := "status"
	if r.Method == http.MethodPost {
		if sessionFrom(r) == nil {
			writeError(w, 403, "forbidden", "Sign in to the panel to change the encryption of its backup")
			return
		}
		var body struct{ Action, Password string }
		if !decode(w, r, &body) {
			return
		}
		if action = body.Action; action != "create" && action != "remove" {
			writeError(w, 400, "validation_failed", "Action must be create or remove")
			return
		}
		if !s.confirmPassword(w, r, currentUser(r), body.Password) {
			return
		}
	}
	result, ok := s.serverCall(w, "panel.backup.key", map[string]any{"action": action})
	if !ok {
		return
	}
	if action != "status" {
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "panel.backup.key", "server", "", map[string]any{"action": action, "ip": clientIP(r)})
	}
	writeJSON(w, 200, result)
}

// panelRestore: GET /api/server/panel-restore is the state of the last run; POST runs the last step
// (server-wide settings, calendars, scheduled backups on again).
func (s *Server) panelRestore(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		s.adminAgent(w, r, "panel.restore", map[string]any{"action": "status"}, false)
		return
	}
	// It restarts the agent, which would cut a restore off, and lets the clean-up of backups run again.
	var busy int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type IN ('backup.fetch','migration.restore','account.provision') AND status IN ('queued','running')").Scan(&busy); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if busy > 0 {
		writeError(w, 409, "conflict", "Accounts are still being restored: wait until they are done (Transfers & migration)")
		return
	}
	s.adminAgent(w, r, "panel.restore", map[string]any{"action": "finish"}, true)
}

// backupSSHKey: POST /api/backup-destinations/ssh-key. The public keys, one line per server, for
// the authorized_keys file of an SSH destination (POST: a new server has none until it is asked
// for). Each server uploads its own accounts' backups, with its own key.
func (s *Server) backupSSHKey(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	result, ok := s.serverCall(w, "backup.sshkey", map[string]any{})
	if !ok {
		return
	}
	own, _ := result["publicKey"].(string)
	keys, missing := []string{own}, []string{}
	for _, n := range s.otherNodes() {
		if n.dnsOnly {
			continue
		}
		var key string
		if n.online {
			if other, err := s.Agent.Call(n.endpoint, "backup.sshkey", map[string]any{}); err == nil {
				key, _ = other["publicKey"].(string)
			}
		}
		if key == "" {
			missing = append(missing, n.name)
			continue
		}
		keys = append(keys, key)
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "backup.sshkey", "server", "", map[string]any{})
	writeJSON(w, 200, map[string]any{"publicKey": strings.Join(keys, "\n"), "missing": missing})
}

// switchBackupDestination: PATCH /api/backup-destinations/{id} {enabled}. Off: no uploads and no
// clean-up there; Restore from destination still reads it.
func (s *Server) switchBackupDestination(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid destination")
		return
	}
	var body struct{ Enabled *bool }
	if !decode(w, r, &body) {
		return
	}
	if body.Enabled == nil {
		writeError(w, 400, "validation_failed", "Say whether the destination is enabled")
		return
	}
	var name string
	if err := s.Store.DB.QueryRow("SELECT name FROM backup_destinations WHERE id=?", id).Scan(&name); err != nil {
		writeError(w, 404, "not_found", "Destination not found")
		return
	}
	if _, err := s.Store.DB.Exec("UPDATE backup_destinations SET enabled=? WHERE id=?", *body.Enabled, id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "backup.destination.switch", "backup_destination", name, map[string]any{"enabled": *body.Enabled, "ip": clientIP(r)})
	writeJSON(w, 200, map[string]any{"enabled": *body.Enabled})
}
