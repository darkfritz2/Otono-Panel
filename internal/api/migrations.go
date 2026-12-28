package api

// cPanel migrations (admin): transfer from a remote cPanel server, or restore from an
// archive in /home/backups or /var/backups/otono/migrations, creating the target account
// if needed. The agent checks the archive path again (migration_archives.go).

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"otonopanel/v3/internal/security"
)

// listMigrations returns the migrations and their progress.
func (s *Server) listMigrations(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	// The server the account is on, or will be: a restore's archive can still be on another one.
	rows, err := s.Store.DB.Query(`SELECT m.id,m.kind,m.source_host,m.source_account,m.domain,m.username,m.status,m.progress,m.message,m.archive_path,m.account_id,m.created_at,m.finished_at,COALESCE(n.name,'')
		FROM migrations m LEFT JOIN accounts a ON a.id=m.account_id LEFT JOIN nodes n ON n.id=COALESCE(a.node_id,IF(m.kind='transfer',m.node_id,NULL)) ORDER BY m.id DESC LIMIT 100`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var kind, host, source, domain, username, status, message, archive, server string
		var progress int
		var accountID sql.NullInt64
		var created time.Time
		var finished sql.NullTime
		if rows.Scan(&id, &kind, &host, &source, &domain, &username, &status, &progress, &message, &archive, &accountID, &created, &finished, &server) == nil {
			items = append(items, map[string]any{"id": id, "kind": kind, "sourceHost": host, "sourceAccount": source, "domain": domain, "username": username, "status": status, "progress": progress, "message": message, "archivePath": archive, "accountId": accountID.Int64, "createdAt": created, "finishedAt": finished.Time, "server": server})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

var certSHA256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// createMigrationTransfer queues the download of an account from a remote cPanel server.
func (s *Server) createMigrationTransfer(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		Host, Port, CpanelUser, Password, Token, CertSHA256 string
		UseExisting, Insecure                               bool
		NodeID                                              int64 // the server the archive is downloaded to; 0: the least used
	}
	if !decode(w, r, &body) {
		return
	}
	body.Host = strings.TrimSpace(body.Host)
	body.CpanelUser = strings.ToLower(strings.TrimSpace(body.CpanelUser))
	if body.Host == "" || body.CpanelUser == "" || (body.Password == "" && body.Token == "") {
		writeError(w, 400, "validation_failed", "host, cPanel user and a password or API token are required")
		return
	}
	// As openssl prints it, with or without colons.
	body.CertSHA256 = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(body.CertSHA256), ":", ""))
	if body.CertSHA256 != "" && !certSHA256RE.MatchString(body.CertSHA256) {
		writeError(w, 400, "validation_failed", "The certificate fingerprint must be a SHA-256 fingerprint (64 hex digits)")
		return
	}
	target, ok := s.spreadImports(w, body.NodeID, 1)
	if !ok {
		return
	}
	res, err := s.Store.DB.Exec("INSERT INTO migrations(kind,source_host,source_account,status,progress,message,node_id) VALUES ('transfer',?,?,'queued',0,'',?)", body.Host, body.CpanelUser, target[0].id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	id, _ := res.LastInsertId()
	// The password and token stay in the job only until it ends (finish removes them).
	payload, _ := json.Marshal(map[string]any{"migrationId": id, "host": body.Host, "port": body.Port, "cpanelUser": body.CpanelUser, "password": security.SealJobSecret(body.Password), "token": security.SealJobSecret(body.Token), "certSha256": body.CertSHA256, "insecure": body.Insecure, "useExisting": fmt.Sprint(body.UseExisting)})
	_, _ = s.Store.DB.Exec("INSERT INTO jobs(type,status,payload) VALUES ('migration.transfer','queued',?)", payload)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "migration.transfer", "migration", security.Itoa(id), map[string]any{"host": body.Host, "cpanelUser": body.CpanelUser, "certSha256": body.CertSHA256, "insecure": body.Insecure, "nodeId": target[0].id})
	writeJSON(w, 202, map[string]any{"id": id})
}

// listMigrationArchives: GET /api/migrations/archives. The archives every server has in
// /home/backups and /var/backups/otono/migrations, with the account name of each one its agent
// recognizes. Only a failure of the panel's own server is an error.
func (s *Server) listMigrationArchives(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query("SELECT id,name,endpoint,is_local FROM nodes WHERE is_local=1 OR status='online' AND role<>'dns' AND replaced_by IS NULL ORDER BY is_local DESC,id")
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	servers := []chosenServer{}
	for rows.Next() {
		var c chosenServer
		if err := rows.Scan(&c.id, &c.name, &c.endpoint, &c.local); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		servers = append(servers, c)
	}
	if err := rows.Err(); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	items, problems, folders := []any{}, []any{}, any(nil)
	for _, c := range servers {
		result, err := s.Agent.Call(c.endpoint, "migration.archives", map[string]any{})
		if err != nil && c.local {
			writeError(w, 502, "agent_error", err.Error())
			return
		}
		if err != nil {
			problems = append(problems, c.name+": "+err.Error())
			continue
		}
		found, _ := result["items"].([]any)
		for _, raw := range found {
			if item, ok := raw.(map[string]any); ok {
				item["nodeId"], item["server"] = c.id, c.name
				items = append(items, item)
			}
		}
		bad, _ := result["problems"].([]any)
		for _, p := range bad {
			problems = append(problems, c.name+": "+fmt.Sprint(p))
		}
		if c.local {
			folders = result["folders"]
		}
	}
	writeJSON(w, 200, map[string]any{"items": items, "problems": problems, "folders": folders})
}

const restoreFolders = "Archive must be in /home/backups or /var/backups/otono/migrations, or below /backup"

// restoreFolder: the agent reads an archive as root, only from the restore folders or a backup share
// mounted below /backup. path is cleaned; the agent also checks owner and type.
func restoreFolder(path string) bool {
	dir := filepath.Dir(path)
	return dir == "/home/backups" || dir == "/var/backups/otono/migrations" || strings.HasPrefix(path, "/backup/")
}

// createMigrationRestore restores an archive into an existing account or creates
// the target account (user, site, DNS zone and provisioning job) first. The archive may be on
// another server than the account: the job copies it (worker copyArchive).
func (s *Server) createMigrationRestore(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		ArchivePath, Domain, Email, Username, Password string
		AccountID, PackageID, NodeID, FeatureListID    int64 // nodeId 0: the least used server
		ArchiveNodeID                                  int64 // the server the archive is on; 0: the panel's own
	}
	if !decode(w, r, &body) {
		return
	}
	body.ArchivePath = filepath.Clean(body.ArchivePath)
	if !restoreFolder(body.ArchivePath) {
		writeError(w, 400, "validation_failed", restoreFolders)
		return
	}
	if body.ArchiveNodeID == 0 {
		body.ArchiveNodeID, _ = s.Store.ControlNodeID()
	}
	var endpoint string
	if s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=? AND status<>'joining' AND replaced_by IS NULL", body.ArchiveNodeID).Scan(&endpoint) != nil {
		writeError(w, 400, "invalid_node", "The server that holds the archive is not in the panel")
		return
	}
	result, err := s.Agent.Call(endpoint, "migration.inspect", map[string]any{"archivePath": body.ArchivePath})
	if err != nil {
		writeError(w, 400, "inspect_failed", err.Error())
		return
	}
	// The panel's own backups hold databases named after their account, so they restore
	// only into an account of that name (the agent checks again).
	// shortcut: no renaming of an Otono backup's account; add it with database renaming.
	otonoAccount := ""
	if result["format"] == "otono" {
		otonoAccount = fmt.Sprint(result["username"])
	}
	if body.AccountID != 0 && otonoAccount != "" {
		var target string
		_ = s.Store.DB.QueryRow("SELECT username FROM accounts WHERE id=?", body.AccountID).Scan(&target)
		if target != otonoAccount {
			writeError(w, 400, "validation_failed", "This backup is of the account "+otonoAccount+"; it restores only into that account")
			return
		}
	}
	if body.AccountID == 0 {
		if body.NodeID == 0 { // already on another server that takes accounts: no copy across
			control, _ := s.Store.ControlNodeID()
			targets, _ := s.importTargets()
			if body.ArchiveNodeID != control && slices.ContainsFunc(targets, func(t importTarget) bool { return t.id == body.ArchiveNodeID }) {
				body.NodeID = body.ArchiveNodeID
			}
		}
		target, ok := s.spreadImports(w, body.NodeID, 1)
		if !ok {
			return
		}
		body.NodeID = target[0].id
		if body.Username == "" {
			body.Username = fmt.Sprint(result["username"])
		}
		body.Username = strings.ToLower(strings.TrimSpace(body.Username))
		if otonoAccount != "" && body.Username != otonoAccount {
			writeError(w, 400, "validation_failed", "This backup is of the account "+otonoAccount+"; a new account for it must have that user name")
			return
		}
		// Blank: the archive's main domain (cPanel's main_domain, or the Otono backup's domain).
		body.Domain = strings.ToLower(strings.TrimSpace(body.Domain))
		if body.Domain == "" {
			if d, ok := result["domain"].(string); ok {
				body.Domain = d
			}
		}
		if body.Domain == "" || !strings.Contains(body.Domain, ".") {
			writeError(w, 400, "validation_failed", "The archive names no main domain; enter the new account's domain")
			return
		}
		if !validMigrationUsername(body.Username) {
			writeError(w, 400, "validation_failed", "Invalid user name")
			return
		}
		// No owner email: a placeholder the restore replaces with the archive's contact
		// address (worker importCPanelParts); .invalid never receives mail.
		if strings.TrimSpace(body.Email) == "" {
			body.Email = body.Username + "@migration.invalid"
		}
		if !strings.Contains(body.Email, "@") {
			writeError(w, 400, "validation_failed", "Invalid owner email")
			return
		}
		generated := false
		if body.Password == "" {
			body.Password = "Migrate!" + security.RandomToken(16)
			generated = true
		}
		if !security.StrongPassword(body.Password, body.Username, body.Domain) {
			writeError(w, 400, "weak_password", "Restore password must be strong")
			return
		}
		if body.PackageID == 0 {
			_ = s.Store.DB.QueryRow("SELECT id FROM packages WHERE is_default=1 LIMIT 1").Scan(&body.PackageID)
		}
		if body.PackageID == 0 {
			_ = s.Store.DB.QueryRow("SELECT id FROM packages ORDER BY id LIMIT 1").Scan(&body.PackageID)
		}
		if body.PackageID == 0 {
			writeError(w, 400, "invalid_package", "No package is available")
			return
		}
		var pkgName string
		if err := s.Store.DB.QueryRow("SELECT name FROM packages WHERE id=?", body.PackageID).Scan(&pkgName); err != nil {
			writeError(w, 400, "invalid_package", "Package not found")
			return
		}
		if body.FeatureListID == 0 {
			_ = s.Store.DB.QueryRow("SELECT COALESCE(feature_list_id,0) FROM packages WHERE id=?", body.PackageID).Scan(&body.FeatureListID)
		}
		if body.FeatureListID == 0 {
			_ = s.Store.DB.QueryRow("SELECT id FROM feature_lists WHERE name='default'").Scan(&body.FeatureListID)
		}
		ip := target[0].address
		if s.reservedAccountName(w, body.Username) {
			return
		}
		if reason := s.preHook(r, "pre.account.create", map[string]any{"domain": body.Domain, "username": body.Username, "email": body.Email, "packageId": body.PackageID, "source": "migration"}); reason != "" {
			writeError(w, 403, "hook_denied", reason)
			return
		}
		hash, err := security.HashPassword(body.Password)
		if err != nil {
			writeError(w, 500, "internal_error", "Password hashing failed")
			return
		}
		home := "/home/" + body.Username
		nameservers := s.zoneNameservers(body.Domain, "", "")
		tx, err := s.Store.DB.Begin()
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		defer tx.Rollback()
		res, err := tx.Exec(`INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,?,'account','active')`, body.Username, body.Email, hash)
		if err != nil {
			if isUnique(err) {
				writeError(w, 409, "conflict", "Username or email already exists")
			} else {
				writeError(w, 500, "internal_error", err.Error())
			}
			return
		}
		userID, _ := res.LastInsertId()
		res, err = tx.Exec(`INSERT INTO accounts(user_id,package_id,node_id,feature_list_id,domain,username,home_dir,status,ip_address) VALUES (?,?,?,?,?,?,?,'pending',?)`, userID, body.PackageID, body.NodeID, body.FeatureListID, body.Domain, body.Username, home, ip)
		if err != nil {
			if isUnique(err) {
				writeError(w, 409, "conflict", "Domain or username already exists")
			} else {
				writeError(w, 500, "internal_error", err.Error())
			}
			return
		}
		accountID, _ := res.LastInsertId()
		if _, err := tx.Exec(`INSERT INTO sites(account_id,node_id,domain,type,document_root,php_version,engine,status) VALUES (?,?,?,'main',?, '8.3',?,'pending')`, accountID, body.NodeID, body.Domain, home+"/public_html", s.defaultEngine(body.NodeID)); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		zoneRes, err := tx.Exec(`INSERT INTO dns_zones(account_id,node_id,domain,primary_ns,admin_email,serial,status) VALUES (?,?,?,?,?,1,'pending')`, accountID, body.NodeID, body.Domain, nameservers[0], "hostmaster@"+body.Domain)
		if isUnique(err) {
			writeError(w, 409, "conflict", "A DNS zone for the domain exists already: remove it, or create the account first and restore into it")
			return
		}
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		zoneID, _ := zoneRes.LastInsertId()
		for _, record := range s.newZoneRecords(body.Domain, ip, nameservers) {
			if _, err := tx.Exec(`INSERT INTO dns_records(zone_id,name,type,content,ttl,priority) VALUES (?,?,?,?,?,?)`, zoneID, record.Name, record.Type, record.Content, record.TTL, record.Priority); err != nil {
				writeError(w, 500, "internal_error", err.Error())
				return
			}
		}
		if _, err := tx.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.provision','queued',?)`, fmt.Sprintf(`{"accountId":%d,"zoneId":%d}`, accountID, zoneID)); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		migRes, err := tx.Exec(`INSERT INTO migrations(kind,domain,username,status,progress,message,archive_path,account_id,node_id) VALUES ('restore',?,?,'queued',0,'',?,?,?)`, body.Domain, body.Username, body.ArchivePath, accountID, body.ArchiveNodeID)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		migrationID, _ := migRes.LastInsertId()
		job := map[string]any{"migrationId": migrationID, "accountId": accountID} // the account's other jobs wait for a copy (worker JobAccountSQL)
		remote, unattended := r.Context().Value(remoteSourceKey{}).(map[string]any)
		if unattended { // one of a list of transfers: nobody waits for an estimate of the space
			job["exact"] = true
		}
		if remote != nil {
			sealed, err := security.SealTOTP(migrationID, fmt.Sprint(remote["password"]))
			if err != nil {
				writeError(w, 500, "internal_error", "The login could not be encrypted")
				return
			}
			// Beside remote, not in it: where the end of a job removes it (worker finish).
			job["password"] = sealed
			job["remote"] = map[string]any{"host": remote["host"], "sshPort": remote["sshPort"], "cpanelUser": remote["cpanelUser"], "insecure": remote["insecure"], "sshSha256": remote["sshSha256"]}
		}
		payload, _ := json.Marshal(job)
		if _, err := tx.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('migration.restore','queued',?)`, payload); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if err := tx.Commit(); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "migration.account.create", "account", security.Itoa(accountID), map[string]any{"domain": body.Domain, "package": pkgName, "nodeId": body.NodeID})
		response := map[string]any{"id": migrationID, "accountId": accountID, "username": body.Username, "status": "queued"}
		if generated {
			response["password"] = body.Password
		}
		writeJSON(w, 202, response)
		return
	}
	var domain, username, server, status string
	if err := s.Store.DB.QueryRow("SELECT a.domain,a.username,n.name,n.status FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status<>'terminated'", body.AccountID).Scan(&domain, &username, &server, &status); err != nil {
		writeError(w, 404, "account_not_found", "Target account not found")
		return
	}
	if status == "offline" {
		writeError(w, 503, "server_offline", server+" does not answer. The panel tries it again every minute.")
		return
	}
	res, err := s.Store.DB.Exec("INSERT INTO migrations(kind,domain,username,status,progress,message,archive_path,account_id,node_id) VALUES ('restore',?,?,'queued',0,'',?,?,?)", domain, username, body.ArchivePath, body.AccountID, body.ArchiveNodeID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	id, _ := res.LastInsertId()
	// existing: the account has its panel records already (worker restoreArchive).
	payload, _ := json.Marshal(map[string]any{"migrationId": id, "accountId": body.AccountID, "existing": true})
	_, _ = s.Store.DB.Exec("INSERT INTO jobs(type,status,payload) VALUES ('migration.restore','queued',?)", payload)
	// It overwrites the home and the databases of a live account.
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "migration.restore", "account", security.Itoa(body.AccountID), map[string]any{"domain": domain, "migrationId": id})
	writeJSON(w, 202, map[string]any{"id": id, "accountId": body.AccountID, "status": "queued"})
}

// continueRestore starts a restore again that stopped because the space is tight (status "tight"): in pieces,
// without an unpacked copy of the home (agent migration_stream.go), or the normal way after an exact check.
func (s *Server) continueRestore(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct{ How string }
	if !decode(w, r, &body) {
		return
	}
	if body.How != "pieces" && body.How != "exact" {
		writeError(w, 400, "validation_failed", "how must be pieces or exact")
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid migration")
		return
	}
	tx, err := s.Store.DB.Begin()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer tx.Rollback()
	res, err := tx.Exec("UPDATE migrations SET status='queued',message='',finished_at=NULL WHERE id=? AND status='tight' AND account_id IS NOT NULL", id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, 409, "conflict", "This restore is not waiting for that choice")
		return
	}
	if _, err = tx.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'migration.restore','queued',JSON_OBJECT('migrationId',id,'accountId',account_id,'existing',TRUE,?,TRUE) FROM migrations WHERE id=?`, body.How, id); err == nil {
		err = tx.Commit()
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "migration.restore.continue", "migration", security.Itoa(id), map[string]any{"how": body.How, "ip": clientIP(r)})
	writeJSON(w, 202, map[string]any{"id": id, "status": "queued"})
}

// reservedUsername lists the names reservedAccountName refuses.
func (s *Server) reservedUsername(username string) bool {
	switch username {
	case "backups", "nginx", "apache", "nobody", "lswrkr", "imunify360", "imunify":
		return true
	}
	// The old name of a renamed account (migration 087), or another account's database user. An account that
	// came from cPanel may have a database user named like itself, and names with the first 8 characters of
	// its own: a new account with just those would own them (agent databaseUserOf).
	var taken int
	err := s.Store.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM account_former_names WHERE username=?)
		+(SELECT COUNT(*) FROM (SELECT account_id,username FROM account_databases UNION ALL SELECT account_id,name FROM account_databases
			UNION ALL SELECT account_id,username FROM account_database_users UNION ALL SELECT account_id,db_user FROM app_services) d
			JOIN accounts a ON a.id=d.account_id WHERE d.username=? AND a.username<>d.username
				OR CHAR_LENGTH(?)=8 AND CHAR_LENGTH(a.username)>8 AND LEFT(a.username,8)=? AND LEFT(d.username,9)=CONCAT(?,'_'))`, username, username, username, username, username).Scan(&taken)
	return err != nil || taken > 0
}

// reservedAccountName refuses user names whose /home folder the panel keeps for itself
// (/home/backups holds archives for a restore) and the web server users, which every closed
// home lets in, and the names of the groups a connected Imunify reads its lists with
// (docs/IMUNIFY.md). The agent refuses them too.
func (s *Server) reservedAccountName(w http.ResponseWriter, username string) bool {
	if s.reservedUsername(username) {
		writeError(w, 400, "validation_failed", "The user name "+username+" is reserved")
		return true
	}
	return false
}

// validMigrationUsername accepts a cPanel-style user name: a letter, then letters, digits or "_".
func validMigrationUsername(value string) bool {
	if len(value) < 3 || len(value) > 32 {
		return false
	}
	if value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, ch := range value {
		if ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '_' {
			continue
		}
		return false
	}
	return true
}

// migrationInspect asks the agent what an archive contains, without restoring it.
func (s *Server) migrationInspect(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct{ ArchivePath string }
	if !decode(w, r, &body) {
		return
	}
	body.ArchivePath = filepath.Clean(body.ArchivePath)
	if !restoreFolder(body.ArchivePath) {
		writeError(w, 400, "validation_failed", restoreFolders)
		return
	}
	var endpoint string
	_ = s.Store.ControlEndpoint(&endpoint)
	result, err := s.Agent.Call(endpoint, "migration.inspect", map[string]any{"archivePath": body.ArchivePath})
	if err != nil {
		writeError(w, 500, "inspect_failed", err.Error())
		return
	}
	// The account of the same name, if there is one: the dialog offers to restore over it.
	var id int64
	var domain string
	if s.Store.DB.QueryRow("SELECT id,domain FROM accounts WHERE username=? AND status<>'terminated'", fmt.Sprint(result["username"])).Scan(&id, &domain) == nil {
		result["existingAccount"] = map[string]any{"id": id, "domain": domain}
	}
	writeJSON(w, 200, result)
}

// uploadMigrationArchive streams an archive the administrator uploads into
// /var/backups/otono/migrations, in 1 MB chunks through the agent (which owns the folder
// and checks the name again). It answers with the archive's path for inspect and restore.
func (s *Server) uploadMigrationArchive(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	endpoint, err := s.localEndpoint()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	reader, err := r.MultipartReader()
	if err != nil {
		writeError(w, 400, "bad_multipart", "A multipart file upload is required")
		return
	}
	for {
		part, err := reader.NextPart()
		if err != nil {
			writeError(w, 400, "bad_multipart", "No file in the upload")
			return
		}
		if part.FormName() != "file" || part.FileName() == "" {
			part.Close()
			continue
		}
		name := path.Base(part.FileName())
		send := func(extra map[string]any) (map[string]any, error) {
			extra["name"] = name
			return s.Agent.Call(endpoint, "migration.upload.chunk", extra)
		}
		fail := func(message string) {
			part.Close()
			_, _ = send(map[string]any{"abort": true}) // no half file left behind
			writeError(w, 400, "upload_failed", message)
		}
		buf := make([]byte, 512<<10) // older agents take 1 MiB a request, in base64
		offset := 0
		for {
			extendUploadDeadlines(w)
			n, readErr := io.ReadFull(part, buf)
			if n > 0 {
				if _, err := send(map[string]any{"data": base64.StdEncoding.EncodeToString(buf[:n]), "offset": offset}); err != nil {
					fail(err.Error())
					return
				}
				offset += n
			}
			if readErr == io.EOF {
				break
			}
			if readErr == io.ErrUnexpectedEOF {
				// A short last chunk, or a body cut off half way: only the end of the part
				// (io.EOF on the next read) says the file is complete.
				if _, err := part.Read(buf[:1]); err != io.EOF {
					fail("The upload was cut off; start it again")
					return
				}
				break
			}
			if readErr != nil {
				fail(readErr.Error())
				return
			}
		}
		if offset == 0 {
			fail("The file is empty")
			return
		}
		part.Close()
		result, err := send(map[string]any{"done": true})
		if err != nil {
			writeError(w, 400, "upload_failed", err.Error())
			return
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "migration.upload", "migration", name, map[string]any{"bytes": offset, "ip": clientIP(r)})
		writeJSON(w, 201, result)
		return
	}
}
