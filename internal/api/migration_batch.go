package api

// Many accounts at once from a cPanel server: list them with the WHM password or an API token, choose, and each one
// is transferred and restored into a new account (administrators).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

type whmLogin struct {
	Host, WhmUser, Password, Token, CertSHA256 string
	SSHPort                                    string // for a direct copy; empty is 22
	Insecure                                   bool   // take any certificate and SSH key
	// The fingerprint of the server's SSH key that the administrator compared and confirmed (as
	// ssh-keygen -l prints it); a direct copy sends root's password only to that key.
	SSHSHA256 string
}

var sshSHA256RE = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// direct: the accounts are copied over SSH as root (agent migration_transfer.go).
func (l *whmLogin) direct() bool { return l.WhmUser == "root" && l.Password != "" && l.Token == "" }

func (l *whmLogin) clean() string {
	l.Host, l.WhmUser = strings.TrimSpace(l.Host), strings.ToLower(strings.TrimSpace(l.WhmUser))
	l.Token, l.SSHPort = strings.TrimSpace(l.Token), strings.TrimSpace(l.SSHPort)
	l.CertSHA256 = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(l.CertSHA256), ":", ""))
	if l.WhmUser == "" {
		l.WhmUser = "root"
	}
	if l.Host == "" || (l.Password == "" && l.Token == "") {
		return "The server and the WHM password or an API token are required"
	}
	if port, err := strconv.Atoi(l.SSHPort); l.SSHPort != "" && (err != nil || port < 1 || port > 65535) {
		return "The SSH port must be a number from 1 to 65535"
	}
	if l.CertSHA256 != "" && !certSHA256RE.MatchString(l.CertSHA256) {
		return "The certificate fingerprint must be a SHA-256 fingerprint (64 hex digits)"
	}
	if l.SSHSHA256 = strings.TrimSpace(l.SSHSHA256); l.SSHSHA256 != "" && !sshSHA256RE.MatchString(l.SSHSHA256) {
		return "The SSH key fingerprint must look like SHA256: followed by 43 characters"
	}
	return ""
}

// migrationAccounts: POST /api/migrations/accounts {host, whmUser, password or token, certSha256, sshPort}.
// For a direct copy the answer also has sshKeys [{type, sha256}], the server's SSH keys to compare (sshError when none came).
// The login is not stored. exists marks accounts this panel cannot take because the name or domain is here.
func (s *Server) migrationAccounts(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body whmLogin
	if !decode(w, r, &body) {
		return
	}
	if message := body.clean(); message != "" {
		writeError(w, 400, "validation_failed", message)
		return
	}
	var endpoint string
	_ = s.Store.ControlEndpoint(&endpoint)
	result, err := s.Agent.Call(endpoint, "migration.accounts", map[string]any{"host": body.Host, "whmUser": body.WhmUser, "password": body.Password, "token": body.Token, "certSha256": body.CertSHA256, "insecure": body.Insecure, "sshPort": body.SSHPort})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	items, _ := result["items"].([]any)
	for _, raw := range items {
		item, _ := raw.(map[string]any)
		user, _ := item["user"].(string)
		domain, _ := item["domain"].(string)
		var taken int
		if err := s.Store.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM accounts WHERE username=? OR domain=?)+(SELECT COUNT(*) FROM users WHERE username=?)+(SELECT COUNT(*) FROM sites WHERE domain=?)`, user, domain, user, domain).Scan(&taken); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		item["exists"] = taken > 0 || !validMigrationUsername(user) || s.reservedUsername(user)
	}
	writeJSON(w, 200, result)
}

var batchUserRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// createMigrationBatch: POST /api/migrations/batch {login, accounts:[user], packageId, useExisting}.
// One transfer job per account, so one that fails does not stop the others.
func (s *Server) createMigrationBatch(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		whmLogin
		Accounts    []string
		PackageID   int64
		NodeID      int64 // the server for all of them; 0: each goes to the least used
		UseExisting bool
	}
	if !decode(w, r, &body) {
		return
	}
	if message := body.clean(); message != "" {
		writeError(w, 400, "validation_failed", message)
		return
	}
	// The agent refuses as well; here the administrator gets the answer before 500 jobs fail with it.
	if body.direct() && !body.UseExisting && !body.Insecure && body.SSHSHA256 == "" {
		writeError(w, 400, "ssh_key_unconfirmed", "Confirm the fingerprint of the server's SSH key first: root's password is sent only to that key")
		return
	}
	if len(body.Accounts) == 0 || len(body.Accounts) > 500 {
		writeError(w, 400, "validation_failed", "Choose 1 to 500 accounts")
		return
	}
	seen := map[string]bool{}
	for _, user := range body.Accounts {
		if !batchUserRE.MatchString(user) || seen[user] {
			writeError(w, 400, "validation_failed", "Invalid or repeated account name")
			return
		}
		seen[user] = true
	}
	var packages, waiting int
	if err := s.Store.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM packages WHERE id=?),(SELECT COUNT(*) FROM migrations WHERE kind='transfer' AND source_host=? AND status IN ('queued','running'))`, body.PackageID, body.Host).Scan(&packages, &waiting); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if packages == 0 {
		writeError(w, 400, "invalid_package", "Package not found")
		return
	}
	if waiting > 0 {
		writeError(w, 409, "conflict", "Transfers from this server are still waiting or running")
		return
	}
	targets, ok := s.spreadImports(w, body.NodeID, len(body.Accounts))
	if !ok {
		return
	}
	tx, err := s.Store.DB.Begin()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer tx.Rollback()
	for i, user := range body.Accounts {
		// The account's server copies it itself (worker jobMigrationTransfer): nothing passes through the panel's.
		res, err := tx.Exec("INSERT INTO migrations(kind,source_host,source_account,status,progress,message,node_id) VALUES ('transfer',?,?,'queued',0,'',?)", body.Host, user, targets[i].id)
		if err == nil {
			id, _ := res.LastInsertId()
			use := "false"
			if body.UseExisting {
				use = "true"
			}
			// The login stays in a job only until that job ends (worker finish) or is cancelled, and
			// sealed with the server's key: hundreds can wait for hours and are in database dumps.
			token, sealErr := security.SealTOTP(id, body.Token)
			password, sealErr2 := security.SealTOTP(id, body.Password)
			if sealErr != nil || sealErr2 != nil {
				writeError(w, 500, "internal_error", "The login could not be encrypted")
				return
			}
			payload, _ := json.Marshal(map[string]any{"migrationId": id, "host": body.Host, "cpanelUser": user, "whmUser": body.WhmUser, "password": password, "token": token,
				"sshPort": body.SSHPort, "certSha256": body.CertSHA256, "sshSha256": body.SSHSHA256, "insecure": body.Insecure, "useExisting": use, "restoreAs": currentUser(r).ID, "packageId": body.PackageID})
			_, err = tx.Exec("INSERT INTO jobs(type,status,payload) VALUES ('migration.transfer','queued',?)", payload)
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
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "migration.batch", "migration", body.Host, map[string]any{"accounts": body.Accounts, "packageId": body.PackageID, "nodeId": body.NodeID, "insecure": body.Insecure, "sshSha256": body.SSHSHA256, "ip": clientIP(r)})
	writeJSON(w, 202, map[string]any{"queued": len(body.Accounts)})
}

// cancelMigrations: POST /api/migrations/cancel. Transfers that have not started yet are dropped,
// with the logins in their jobs.
func (s *Server) cancelMigrations(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	res, err := s.Store.DB.Exec(`UPDATE jobs SET status='failed',error='cancelled',finished_at=UTC_TIMESTAMP(3),payload=JSON_REMOVE(payload,'$.password','$.token') WHERE type='migration.transfer' AND status='queued'`)
	if err == nil {
		_, err = s.Store.DB.Exec(`UPDATE migrations SET status='failed',message='cancelled',finished_at=UTC_TIMESTAMP(3) WHERE kind='transfer' AND status='queued'
			AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.type='migration.transfer' AND j.status IN ('queued','running') AND JSON_VALUE(j.payload,'$.migrationId')=migrations.id)`)
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	n, _ := res.RowsAffected()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "migration.cancel", "migration", security.Itoa(n), map[string]any{"ip": clientIP(r)})
	writeJSON(w, 200, map[string]any{"cancelled": n})
}

// remoteSourceKey carries remote from RestoreTransferred to createMigrationRestore: never from a request.
type remoteSourceKey struct{}

// answer keeps what a handler writes.
type answer struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (a *answer) Header() http.Header         { return a.header }
func (a *answer) WriteHeader(status int)      { a.status = status }
func (a *answer) Write(b []byte) (int, error) { return a.body.Write(b) }

// RestoreTransferred makes a new account from a downloaded archive, by the same handler and with
// the same checks as Restore archive, in the name of the administrator who chose the accounts.
// The archive is on the server archiveNode (0: the panel's own); nodeID 0 is the least used one.
// remote is the cPanel server's SSH login when the archive holds the settings only.
func (s *Server) RestoreTransferred(adminID int64, archive string, archiveNode, packageID, nodeID int64, remote map[string]any) (int64, error) {
	user := store.User{ID: adminID}
	if err := s.Store.DB.QueryRow("SELECT username,role,status FROM users WHERE id=? AND role='admin' AND status='active'", adminID).Scan(&user.Username, &user.Role, &user.Status); err != nil {
		return 0, errors.New("the administrator who started the transfer is gone")
	}
	raw, _ := json.Marshal(map[string]any{"archivePath": archive, "archiveNodeId": archiveNode, "packageId": packageID, "nodeId": nodeID})
	r, err := http.NewRequestWithContext(context.WithValue(context.WithValue(context.Background(), userKey, user), remoteSourceKey{}, remote), "POST", "/api/migrations/restore", bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	r.RemoteAddr = "127.0.0.1:0"
	w := &answer{header: http.Header{}, status: 200}
	s.createMigrationRestore(w, r)
	var reply struct {
		ID    int64
		Error struct{ Message string }
	}
	if err := json.Unmarshal(w.body.Bytes(), &reply); err != nil {
		return 0, err
	}
	if w.status >= 300 {
		return 0, errors.New(reply.Error.Message)
	}
	return reply.ID, nil
}
