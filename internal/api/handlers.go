package api

// Handlers for the core objects: accounts, packages, nodes, sites, databases, backups, jobs,
// the audit log, feature lists and tweak settings. Slow work is queued as a row in jobs;
// the worker runs it through the agent.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/selfupdate"
	"otonopanel/v3/internal/store"
	"otonopanel/v3/internal/worker"
)

// requireAdmin writes a 403 unless the user is an administrator.
func requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	u := currentUser(r)
	if u == nil || u.Role != "admin" {
		writeError(w, http.StatusForbidden, "forbidden", "Administrator access required")
		return false
	}
	return true
}

// parseID reads the {id} path value. It must be a positive number.
func parseID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

// listAccounts: GET /api/accounts. Every account with its owner, package, node and reseller.
func (s *Server) listAccounts(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT a.id,a.user_id,a.package_id,a.node_id,COALESCE(a.feature_list_id,0),a.domain,a.username,u.email,a.home_dir,a.status,
		a.suspend_reason,a.prevent_unsuspend,a.disk_used_mb,a.bandwidth_used_mb,a.notes,a.created_at,p.name,n.name,COALESCE(f.name,''),
		a.provisioned_at,a.provision_error,a.ip_address,a.quota_override_mb,a.quota_enforced,a.quota_note,a.suspended_at,a.terminated_at,
		a.reseller_id,COALESCE(r.company,''),EXISTS(SELECT 1 FROM sites s WHERE s.account_id=a.id AND s.site_type='addon')
		FROM accounts a JOIN users u ON u.id=a.user_id JOIN packages p ON p.id=a.package_id JOIN nodes n ON n.id=a.node_id
		LEFT JOIN feature_lists f ON f.id=a.feature_list_id LEFT JOIN resellers r ON r.id=a.reseller_id ORDER BY a.id DESC`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []store.Account{}
	for rows.Next() {
		var a store.Account
		var prevent int
		var provisioned, suspended, terminated sql.NullTime
		var quota, resellerID sql.NullInt64
		var quotaEnforced int
		if err := rows.Scan(&a.ID, &a.UserID, &a.PackageID, &a.NodeID, &a.FeatureListID, &a.Domain, &a.Username, &a.OwnerEmail, &a.HomeDir,
			&a.Status, &a.SuspendReason, &prevent, &a.DiskUsedMB, &a.BandwidthUsedMB, &a.Notes, &a.CreatedAt, &a.Package, &a.Node, &a.FeatureList,
			&provisioned, &a.ProvisionError, &a.IPAddress, &quota, &quotaEnforced, &a.QuotaNote, &suspended, &terminated, &resellerID, &a.Reseller, &a.HasAddons); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		a.PreventUnsuspend = prevent != 0
		if provisioned.Valid {
			a.ProvisionedAt = &provisioned.Time
		}
		if quota.Valid {
			value := quota.Int64
			a.QuotaOverrideMB = &value
		}
		if resellerID.Valid {
			value := resellerID.Int64
			a.ResellerID = &value
		}
		a.QuotaEnforced = quotaEnforced != 0
		if suspended.Valid {
			a.SuspendedAt = &suspended.Time
		}
		if terminated.Valid {
			a.TerminatedAt = &terminated.Time
		}
		items = append(items, a)
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// createAccount: POST /api/accounts. One transaction creates the panel user, the account,
// its main site, the DNS zone with default records and the account.provision job.
// accountRestore: Restore account's part of createAccountFrom. BackupID 0 is a plain create.
type accountRestore struct {
	BackupID     int64
	Former       sql.NullInt64 // backups.former_account_id of the chosen backup
	IncludeOlder bool          // also link backups of older accounts with the same name
}

// accountForm is what an administrator sends to create an account.
type accountForm struct {
	Domain, Email, Username, Password, IPAddress string
	PackageID, NodeID, FeatureListID             int64
}

func (s *Server) createAccount(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body accountForm
	if !decode(w, r, &body) {
		return
	}
	if accountID, ok := s.createAccountFrom(w, r, body, accountRestore{}); ok {
		writeJSON(w, 201, map[string]any{"id": accountID, "status": "pending"})
	}
}

// createAccountFrom checks and stores a new account and queues its provision; on an error
// it has written the answer. restoreBackupID > 0 (Restore account) links the terminated
// account's backups to it and has the provision queue that backup's restore.
func (s *Server) createAccountFrom(w http.ResponseWriter, r *http.Request, body accountForm, restore accountRestore) (int64, bool) {
	restoreBackupID := restore.BackupID
	body.Domain = strings.ToLower(strings.TrimSpace(body.Domain))
	body.Email = strings.TrimSpace(body.Email)
	body.Username = strings.ToLower(strings.TrimSpace(body.Username))
	if body.Domain == "" || !strings.Contains(body.Domain, ".") || !strings.Contains(body.Email, "@") {
		writeError(w, 400, "validation_failed", "Domain and owner email are required")
		return 0, false
	}
	if body.Username == "" {
		body.Username = strings.Split(body.Domain, ".")[0]
	}
	if message := newAccountNameError(body.Username, body.Domain); message != "" {
		writeError(w, 400, "validation_failed", message)
		return 0, false
	}
	var pkg store.Package
	var node store.Node
	if body.NodeID == 0 && restoreBackupID == 0 {
		if body.IPAddress != "" {
			writeError(w, 400, "validation_failed", "Choose the server that has this IP address")
			return 0, false
		}
		var err error
		if body.NodeID, _, err = s.defaultAccountNode(); err != nil {
			writeError(w, 409, "node_closed", err.Error())
			return 0, false
		}
	}
	// Before the address: an account on another server gets that server's address, not the
	// panel's, or its DNS records would point at the wrong machine.
	if err := s.Store.DB.QueryRow("SELECT id,name,status,address,is_local,new_accounts FROM nodes WHERE id=?", body.NodeID).Scan(&node.ID, &node.Name, &node.Status, &node.Address, &node.IsLocal, &node.NewAccounts); err != nil {
		writeError(w, 400, "invalid_node", "Select a valid node")
		return 0, false
	}
	if node.Status == "joining" {
		writeError(w, 409, "node_joining", "The server "+node.Name+" has not finished joining the panel yet")
		return 0, false
	}
	if !node.NewAccounts && restoreBackupID == 0 { // a backup can only be restored where it is
		writeError(w, 409, "node_closed", nodeClosed(node.Name))
		return 0, false
	}
	if node.Status == "offline" && !node.IsLocal { // the account would only end as "failed"
		writeError(w, 503, "server_offline", node.Name+" does not answer. The panel tries it again every minute.")
		return 0, false
	}
	if body.IPAddress == "" {
		body.IPAddress = s.serverIP()
		if !node.IsLocal {
			// The address the node joined from. A private one (the two servers talk over an
			// internal network) is no address for DNS: the administrator names the public one.
			joined, _ := netip.ParseAddr(node.Address)
			if !joined.IsValid() || joined.IsPrivate() || joined.IsLoopback() || joined.IsLinkLocalUnicast() {
				writeError(w, 400, "validation_failed", "The panel knows the server "+node.Name+" by an internal address only ("+node.Address+"): give the account's public IP address, or set the server's own under Servers")
				return 0, false
			}
			body.IPAddress = node.Address
		}
	}
	parsedIP, err := netip.ParseAddr(body.IPAddress)
	if err != nil {
		writeError(w, 400, "validation_failed", "Invalid IP address")
		return 0, false
	}
	body.IPAddress = parsedIP.Unmap().String()
	if denied := s.reservedIP(body.IPAddress); denied != nil {
		denied.write(w)
		return 0, false
	}
	if !security.StrongPassword(body.Password, body.Username, body.Domain) {
		writeError(w, 400, "weak_password", passwordPolicyMessage())
		return 0, false
	}
	if err := s.Store.DB.QueryRow("SELECT id,name,disk_mb,bandwidth_mb FROM packages WHERE id=?", body.PackageID).Scan(&pkg.ID, &pkg.Name, &pkg.DiskMB, &pkg.BandwidthMB); err != nil {
		writeError(w, 400, "invalid_package", "Select a valid package")
		return 0, false
	}
	if s.reservedAccountName(w, body.Username) {
		return 0, false
	}
	if reason := s.preHook(r, "pre.account.create", map[string]any{"domain": body.Domain, "username": body.Username, "email": body.Email, "package": pkg.Name}); reason != "" {
		writeError(w, 403, "hook_denied", reason)
		return 0, false
	}
	hash, err := security.HashPassword(body.Password)
	if err != nil {
		writeError(w, 500, "internal_error", "Password hashing failed")
		return 0, false
	}
	nameservers := s.zoneNameservers(body.Domain, "", "")
	tx, err := s.Store.DB.Begin()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return 0, false
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,?,'account','active')`, body.Username, body.Email, hash)
	if err != nil {
		if isUnique(err) {
			writeError(w, 409, "conflict", "Username or email already exists")
		} else {
			writeError(w, 500, "internal_error", err.Error())
		}
		return 0, false
	}
	userID, _ := res.LastInsertId()
	home := "/home/" + body.Username
	if body.FeatureListID == 0 {
		_ = tx.QueryRow("SELECT COALESCE(feature_list_id,0) FROM packages WHERE id=?", body.PackageID).Scan(&body.FeatureListID)
	}
	if body.FeatureListID == 0 {
		_ = tx.QueryRow("SELECT id FROM feature_lists WHERE name='default'").Scan(&body.FeatureListID)
	}
	res, err = tx.Exec(`INSERT INTO accounts(user_id,package_id,node_id,feature_list_id,domain,username,home_dir,status,ip_address) VALUES (?,?,?,?,?,?,?,'pending',?)`,
		userID, body.PackageID, body.NodeID, body.FeatureListID, body.Domain, body.Username, home, body.IPAddress)
	if err != nil {
		if isUnique(err) {
			writeError(w, 409, "conflict", "Domain or username already exists")
		} else {
			writeError(w, 500, "internal_error", err.Error())
		}
		return 0, false
	}
	accountID, _ := res.LastInsertId()
	if _, err := tx.Exec(`INSERT INTO sites(account_id,node_id,domain,type,document_root,php_version,engine,status) VALUES (?,?,?,'main',?, '8.3',?,'pending')`,
		accountID, body.NodeID, body.Domain, home+"/public_html", s.defaultEngine(body.NodeID)); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return 0, false
	}
	// A zone kept from a terminated account is taken over as it is, with its records.
	var zoneID int64
	kept := tx.QueryRow("SELECT id FROM dns_zones WHERE domain=? AND account_id IS NULL FOR UPDATE", body.Domain).Scan(&zoneID) == nil
	var zoneRes sql.Result
	if kept {
		_, err = tx.Exec("UPDATE dns_zones SET account_id=?,node_id=?,serial=serial+1,status='pending' WHERE id=?", accountID, body.NodeID, zoneID)
	} else {
		zoneRes, err = tx.Exec(`INSERT INTO dns_zones(account_id,node_id,domain,primary_ns,admin_email,serial,status) VALUES (?,?,?,?,?,1,'pending')`,
			accountID, body.NodeID, body.Domain, nameservers[0], "hostmaster@"+body.Domain)
	}
	if err != nil {
		if isUnique(err) {
			writeError(w, 409, "conflict", "DNS zone already exists")
		} else {
			writeError(w, 500, "internal_error", err.Error())
		}
		return 0, false
	}
	var records []zoneRecord
	if !kept {
		zoneID, _ = zoneRes.LastInsertId()
		records = s.newZoneRecords(body.Domain, body.IPAddress, nameservers)
	}
	for _, record := range records {
		if _, err := tx.Exec(`INSERT INTO dns_records(zone_id,name,type,content,ttl,priority) VALUES (?,?,?,?,?,?)`,
			zoneID, record.Name, record.Type, record.Content, record.TTL, record.Priority); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return 0, false
		}
	}
	if restoreBackupID > 0 {
		// Restore account: the terminated account's backups are this account's again: those
		// of the account the chosen backup belonged to, and those of older accounts with the
		// same name only when the administrator said so (restoreAccount asks).
		if _, err := tx.Exec("UPDATE backups SET account_id=? WHERE account_id IS NULL AND username=? AND domain=? AND (? OR former_account_id <=> ?)", accountID, body.Username, body.Domain, restore.IncludeOlder, restore.Former); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return 0, false
		}
	}
	if _, err := tx.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.provision','queued',?)`,
		fmt.Sprintf(`{"accountId":%d,"zoneId":%d,"restoreBackupId":%d}`, accountID, zoneID, restoreBackupID)); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return 0, false
	}
	if err := tx.Commit(); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return 0, false
	}
	uid := currentUser(r)
	_ = s.Store.Audit(uid.ID, uid.Username, "account.create", "account", security.Itoa(accountID), map[string]any{"domain": body.Domain, "package": pkg.Name, "restoreBackup": restoreBackupID})
	return accountID, true
}

// queueAccountJob queues jobType. With backupFirst a full backup runs first and queues it only
// when the backup completed (worker, backup.create): a failed one leaves the account alone.
func (s *Server) queueAccountJob(jobType string, accountID int64, job map[string]any, backupFirst bool) error {
	if backupFirst {
		res, err := s.Store.DB.Exec("INSERT INTO backups(account_id,type,kind,status) VALUES (?,'account','full','queued')", accountID)
		if err != nil {
			return err
		}
		backupID, _ := res.LastInsertId()
		jobType, job = "backup.create", map[string]any{"backupId": backupID, "snapshot": true, "incremental": false, "thenTerminate": job}
	}
	raw, err := json.Marshal(job)
	if err != nil {
		return err
	}
	_, err = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES (?,'queued',?)`, jobType, raw)
	return err
}

// updateAccount: PATCH /api/accounts/{id}. Saves the notes and the unsuspend protection.
func (s *Server) updateAccount(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var body struct {
		Notes            *string `json:"notes"`
		PreventUnsuspend *bool   `json:"preventUnsuspend"`
	}
	if !decode(w, r, &body) {
		return
	}
	// COALESCE: a request that does not send the notes keeps them.
	if _, err := s.Store.DB.Exec("UPDATE accounts SET notes=COALESCE(?,notes), updated_at=UTC_TIMESTAMP(3) WHERE id=?", body.Notes, id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if body.PreventUnsuspend != nil {
		_, _ = s.Store.DB.Exec("UPDATE accounts SET prevent_unsuspend=? WHERE id=?", *body.PreventUnsuspend, id)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// deleteAccount: DELETE /api/accounts/{id}. Queues account.terminate; the worker removes
// the server objects and then the rows.
func (s *Server) deleteAccount(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var username, home, domain, status string
	if err := s.Store.DB.QueryRow("SELECT username,home_dir,domain,status FROM accounts WHERE id=?", id).Scan(&username, &home, &domain, &status); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	// A terminated row is one whose cleanup left something behind: terminating again finishes it.
	if status == "terminating" {
		writeError(w, 409, "conflict", "Account is already being terminated")
		return
	}
	if status == "transferring" { // it is on two servers just now
		writeError(w, 409, "conflict", "The account is moving to another server: wait until that has finished")
		return
	}
	if reason := s.preHook(r, "pre.account.terminate", map[string]any{"accountId": id, "domain": domain, "username": username}); reason != "" {
		writeError(w, 403, "hook_denied", reason)
		return
	}
	// status=?: a move may have started meanwhile.
	res, err := s.Store.DB.Exec("UPDATE accounts SET status='terminating', updated_at=UTC_TIMESTAMP(3) WHERE id=? AND status=?", id, status)
	if err == nil {
		if n, _ := res.RowsAffected(); n == 0 {
			writeError(w, 409, "conflict", "The account's state changed: try again")
			return
		}
		if err = s.queueAccountJob("account.terminate", id, map[string]any{"accountId": id, "username": username, "homeDir": home, "domain": domain, "previousStatus": status}, false); err != nil {
			_, _ = s.Store.DB.Exec("UPDATE accounts SET status=? WHERE id=?", status, id)
		}
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.terminate", "account", security.Itoa(id), map[string]any{"domain": domain})
	writeJSON(w, 202, map[string]any{"status": "terminating"})
}

// accountAction: POST /api/accounts/{id}/action. Suspend, unsuspend, terminate, and changes
// of package, quota, feature list or IP. An administrator may act on any account. A
// reseller may act only on its own accounts and needs the privilege of the action
// (authorizeAccountAction, resellerActionWithinLimits).
func (s *Server) accountAction(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var body struct {
		Action, Reason, IPAddress string
		PreventUnsuspend          bool
		PackageID                 int64
		QuotaMB                   *int64 `json:"quotaMb"`
		FeatureListID             int64  `json:"featureListId"`
		// terminate only
		KeepDNS     bool `json:"keepDns"`
		KeepHome    bool `json:"keepHome"`
		BackupFirst bool `json:"backupFirst"`
	}
	if !decode(w, r, &body) {
		return
	}
	if u := currentUser(r); (body.KeepDNS || body.KeepHome) && (u == nil || u.Role != "admin") {
		// What stays has no account, so only an administrator could manage or remove it.
		writeError(w, 403, "forbidden", "Only an administrator can keep the DNS zones or the home")
		return
	}
	if !s.authorizeAccountAction(w, r, id, body.Action) {
		return
	}
	if body.Action == "change_package" {
		accountLimitsMu.Lock()
		defer accountLimitsMu.Unlock()
	}
	if !s.resellerActionWithinLimits(w, r, id, body.Action, body.PackageID, body.QuotaMB, body.IPAddress) {
		return
	}
	a, denied := s.loadAccountRow(id)
	if denied == nil {
		denied = accountStateDenied(a, body.Action)
	}
	if denied != nil {
		denied.write(w)
		return
	}
	// Before the change is queued: the reseller's usage counts it from then on.
	warning := func(pkg store.Package, ip string) string {
		plan := &bulkPlan{bulkRequest: bulkRequest{Action: body.Action, IPAddress: ip}, pkg: pkg, notOn: s.addressNotOn(currentUser(r).Role == "admin")}
		if currentUser(r).Role == "admin" {
			plan.limitsOf = s.resellerByID
		}
		return plan.warning(a)
	}
	switch body.Action {
	case "suspend", "unsuspend", "terminate":
		var options map[string]any
		if body.Action == "terminate" {
			options = map[string]any{"keepDns": body.KeepDNS, "keepHome": body.KeepHome}
		}
		pending, denied := s.setAccountState(r, a, body.Action, body.Reason, body.PreventUnsuspend, options, body.Action == "terminate" && body.BackupFirst)
		if denied != nil {
			denied.write(w)
			return
		}
		writeJSON(w, 202, map[string]any{"status": pending})
		return
	case "change_package":
		pkg, denied := s.packageByID(body.PackageID)
		var note string
		if denied == nil {
			note = warning(pkg, "")
			denied = s.queuePackageChange(r, a, pkg)
		}
		if denied != nil {
			denied.write(w)
			return
		}
		writeJSON(w, 202, map[string]any{"status": "queued", "package": pkg.Name, "warning": note})
		return
	case "change_quota":
		if body.QuotaMB == nil || *body.QuotaMB < 0 {
			writeError(w, 400, "validation_failed", "quotaMb is required and must be non-negative")
			return
		}
		_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.quota','queued',?)`,
			fmt.Sprintf(`{"accountId":%d,"quotaMb":%d}`, id, *body.QuotaMB))
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.quota.change", "account", security.Itoa(id), map[string]any{"quotaMb": *body.QuotaMB})
		writeJSON(w, 202, map[string]any{"status": "queued", "quotaMb": *body.QuotaMB})
		return
	case "change_features":
		if body.FeatureListID == 0 {
			writeError(w, 400, "validation_failed", "featureListId is required")
			return
		}
		var count int
		if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM feature_lists WHERE id=?", body.FeatureListID).Scan(&count); err != nil || count == 0 {
			writeError(w, 400, "invalid_feature_list", "Feature list not found")
			return
		}
		_, _ = s.Store.DB.Exec("UPDATE accounts SET feature_list_id=? WHERE id=?", body.FeatureListID, id)
		s.Store.QueuePHPSiteApply(id)
		RedisSweepSoon() // a Redis the new list does not allow goes
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.features.change", "account", security.Itoa(id), map[string]any{"featureListId": body.FeatureListID})
		writeJSON(w, 200, map[string]any{"status": "updated", "featureListId": body.FeatureListID})
		return
	case "change_ip":
		ip, denied := parseAccountIP(body.IPAddress)
		if denied == nil {
			denied = s.reservedIP(ip)
		}
		var note string
		if denied == nil {
			note = warning(store.Package{}, ip)
			denied = s.queueIPChange(r, a, ip)
		}
		if denied != nil {
			denied.write(w)
			return
		}
		writeJSON(w, 202, map[string]any{"status": "queued", "ipAddress": ip, "warning": note})
		return
	default:
		writeError(w, 400, "invalid_action", "Unknown action")
	}
}

// listPackages: GET /api/packages.
func (s *Server) listPackages(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT p.id,p.name,p.description,p.disk_mb,p.bandwidth_mb,p.max_domains,p.max_email,p.max_databases,p.max_ftp,p.max_cron,p.php_memory_mb,p.lve_cpu_pct,p.lve_memory_mb,p.lve_iops,p.is_default,COALESCE(p.feature_list_id,0),COALESCE(f.name,''),p.max_inodes,COALESCE(p.reseller_id,0),p.max_processes,p.entry_processes,p.lve_io_mbps,p.mail_per_hour FROM packages p LEFT JOIN feature_lists f ON f.id=p.feature_list_id ORDER BY p.name`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []store.Package{}
	for rows.Next() {
		var p store.Package
		var isDefault int
		if rows.Scan(&p.ID, &p.Name, &p.Description, &p.DiskMB, &p.BandwidthMB, &p.MaxDomains, &p.MaxEmail, &p.MaxDatabases, &p.MaxFTP, &p.MaxCron, &p.PHPMemoryMB, &p.LVECPUPct, &p.LVEMemoryMB, &p.LVEIOPS, &isDefault, &p.FeatureListID, &p.FeatureList, &p.MaxInodes, &p.ResellerID, &p.MaxProcesses, &p.EntryProcesses, &p.LVEIOMbps, &p.MailPerHour) == nil {
			p.IsDefault = isDefault != 0
			items = append(items, p)
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// packageLimits fills process limits an older client left out and keeps them in a range systemd and PHP accept.
func packageLimits(p *store.Package) {
	// max_processes is the slice TasksMax: threads count too (one Node process uses about 11).
	if p.MaxProcesses <= 0 {
		p.MaxProcesses = 512
	}
	if p.MaxProcesses < 50 {
		p.MaxProcesses = 50
	}
	if p.MaxProcesses > 10000 {
		p.MaxProcesses = 10000
	}
	if p.EntryProcesses <= 0 {
		p.EntryProcesses = 10
	}
	if p.EntryProcesses > 200 {
		p.EntryProcesses = 200
	}
	// The agent rejects larger values, which would fail every resources job of the package.
	if p.LVECPUPct < 0 {
		p.LVECPUPct = 0
	}
	if p.LVECPUPct > 6400 {
		p.LVECPUPct = 6400
	}
	if p.LVEMemoryMB < 0 {
		p.LVEMemoryMB = 0
	}
	if p.LVEMemoryMB > 1048576 {
		p.LVEMemoryMB = 1048576
	}
	if p.LVEIOMbps < 0 {
		p.LVEIOMbps = 0
	}
	if p.LVEIOMbps > 100000 {
		p.LVEIOMbps = 100000
	}
	if p.LVEIOPS < 0 {
		p.LVEIOPS = 0
	}
	if p.LVEIOPS > 1000000 {
		p.LVEIOPS = 1000000
	}
}

// packageMailLimit checks mailPerHour of a package request and answers a wrong one itself. A field left out
// (or null, as the list shows an unset one) keeps old; -1 takes the server-wide number, stored as NULL.
func packageMailLimit(w http.ResponseWriter, p *store.Package, old *int) bool {
	switch n := p.MailPerHour; {
	case n == nil:
		p.MailPerHour = old
	case *n == -1:
		p.MailPerHour = nil
	case *n < 0 || *n > mailPerHourMax:
		writeError(w, 400, "validation_failed", fmt.Sprintf("mailPerHour must be 0 to %d, or -1 for the server-wide limit", mailPerHourMax))
		return false
	}
	return true
}

// createPackage: POST /api/packages.
func (s *Server) createPackage(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var p store.Package
	if !decode(w, r, &p) {
		return
	}
	if !packageMailLimit(w, &p, nil) {
		return
	}
	packageLimits(&p)
	res, err := s.Store.DB.Exec(`INSERT INTO packages(name,description,disk_mb,bandwidth_mb,max_domains,max_email,max_databases,max_ftp,max_cron,php_memory_mb,lve_cpu_pct,lve_memory_mb,lve_iops,is_default,feature_list_id,max_inodes,max_processes,entry_processes,lve_io_mbps,mail_per_hour)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, p.Name, p.Description, p.DiskMB, p.BandwidthMB, p.MaxDomains, p.MaxEmail, p.MaxDatabases, p.MaxFTP, p.MaxCron, p.PHPMemoryMB, p.LVECPUPct, p.LVEMemoryMB, p.LVEIOPS, p.IsDefault, nullID(p.FeatureListID), p.MaxInodes, p.MaxProcesses, p.EntryProcesses, p.LVEIOMbps, p.MailPerHour)
	if err != nil {
		if isUnique(err) {
			writeError(w, 409, "conflict", "Package exists")
		} else {
			writeError(w, 500, "internal_error", err.Error())
		}
		return
	}
	id, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "package.create", "package", security.Itoa(id), map[string]any{"name": p.Name, "mailPerHour": p.MailPerHour})
	writeJSON(w, 201, map[string]any{"id": id})
}

// updatePackage: PATCH /api/packages/{id}. A changed resource limit queues one
// account.resources job for each account of the package.
func (s *Server) updatePackage(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid package")
		return
	}
	var p store.Package
	if !decode(w, r, &p) {
		return
	}
	var oldCPU, oldMemory, oldTasks, oldEntry, oldIOPS, oldIO int
	var oldMail *int
	if err := s.Store.DB.QueryRow("SELECT lve_cpu_pct,lve_memory_mb,max_processes,entry_processes,lve_iops,lve_io_mbps,mail_per_hour FROM packages WHERE id=?", id).Scan(&oldCPU, &oldMemory, &oldTasks, &oldEntry, &oldIOPS, &oldIO, &oldMail); err != nil {
		writeError(w, 404, "not_found", "Package not found")
		return
	}
	// A client that does not know the process fields (older UI) keeps the stored values.
	if p.MaxProcesses == 0 {
		p.MaxProcesses = oldTasks
	}
	if p.EntryProcesses == 0 {
		p.EntryProcesses = oldEntry
	}
	if !packageMailLimit(w, &p, oldMail) {
		return
	}
	packageLimits(&p)
	_, err := s.Store.DB.Exec(`UPDATE packages SET name=?,description=?,disk_mb=?,bandwidth_mb=?,max_domains=?,max_email=?,max_databases=?,max_ftp=?,max_cron=?,php_memory_mb=?,lve_cpu_pct=?,lve_memory_mb=?,lve_iops=?,feature_list_id=?,max_inodes=?,max_processes=?,entry_processes=?,lve_io_mbps=?,mail_per_hour=? WHERE id=?`,
		p.Name, p.Description, p.DiskMB, p.BandwidthMB, p.MaxDomains, p.MaxEmail, p.MaxDatabases, p.MaxFTP, p.MaxCron, p.PHPMemoryMB, p.LVECPUPct, p.LVEMemoryMB, p.LVEIOPS, nullID(p.FeatureListID), p.MaxInodes, p.MaxProcesses, p.EntryProcesses, p.LVEIOMbps, p.MailPerHour, id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	mailChanged := (oldMail == nil) != (p.MailPerHour == nil) || oldMail != nil && *oldMail != *p.MailPerHour
	// Only a change of a limit reaches the accounts: CPU, memory and processes on the user
	// slice, and sites are re-applied only when the PHP worker count changed.
	queued := int64(0)
	if oldCPU != p.LVECPUPct || oldMemory != p.LVEMemoryMB || oldTasks != p.MaxProcesses || oldEntry != p.EntryProcesses || oldIOPS != p.LVEIOPS || oldIO != p.LVEIOMbps || mailChanged {
		res, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'account.resources','queued',CONCAT('{"accountId":',id,',"sites":',IF(?,'true','false'),'}') FROM accounts WHERE package_id=? AND status<>'terminated'`, oldEntry != p.EntryProcesses, id)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		queued, _ = res.RowsAffected()
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "package.update", "package", security.Itoa(id), map[string]any{"name": p.Name, "mailPerHour": p.MailPerHour, "resourceJobs": queued})
	writeJSON(w, 200, map[string]any{"ok": true, "resourceJobs": queued})
}

// bindPackageFeatures: POST /api/packages/{id}/features. Sets the package's feature list.
func (s *Server) bindPackageFeatures(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid package")
		return
	}
	var body struct {
		FeatureListID int64 `json:"featureListId"`
	}
	if !decode(w, r, &body) {
		return
	}
	var count int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM feature_lists WHERE id=?", body.FeatureListID).Scan(&count); err != nil || count == 0 {
		writeError(w, 400, "invalid_feature_list", "Feature list not found")
		return
	}
	_, _ = s.Store.DB.Exec("UPDATE packages SET feature_list_id=? WHERE id=?", body.FeatureListID, id)
	s.Store.QueuePHPSiteApply(0)
	RedisSweepSoon()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "package.features", "package", security.Itoa(id), map[string]any{"featureListId": body.FeatureListID})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// deletePackage: DELETE /api/packages/{id}. Refused while an account uses the package.
func (s *Server) deletePackage(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid package")
		return
	}
	var used int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM accounts WHERE package_id=? AND status<>'terminated'", id).Scan(&used)
	if used > 0 {
		writeError(w, 409, "conflict", "Accounts still use this package")
		return
	}
	// Terminated accounts keep their package_id, and the foreign key then refuses the delete.
	if _, err := s.Store.DB.Exec("DELETE FROM packages WHERE id=?", id); err != nil {
		writeError(w, 409, "conflict", "Package is still referenced (an account whose cleanup did not finish keeps its package): "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// listNodes: GET /api/nodes.
func (s *Server) listNodes(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	// ?ready=1: the servers an account can be placed on (not one that is still joining or was replaced).
	ready := ""
	if r.URL.Query().Get("ready") == "1" {
		ready = " WHERE n.status<>'joining' AND n.replaced_by IS NULL"
	}
	rows, err := s.Store.DB.Query(`SELECT n.id,n.name,n.hostname,n.role,n.endpoint,n.fingerprint,n.status,n.is_local,n.last_seen_at,n.address,n.new_accounts,n.join_step,n.cert_expires_at,
		(SELECT COUNT(*) FROM accounts a WHERE a.node_id=n.id),COALESCE((SELECT b.name FROM nodes b WHERE b.id=n.replaced_by),'') FROM nodes n` + ready + ` ORDER BY n.is_local DESC,n.id`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []store.Node{}
	for rows.Next() {
		var n store.Node
		var local int
		var lastSeen, certExpires sql.NullTime
		if rows.Scan(&n.ID, &n.Name, &n.Hostname, &n.Role, &n.Endpoint, &n.Fingerprint, &n.Status, &local, &lastSeen, &n.Address, &n.NewAccounts, &n.JoinStep, &certExpires, &n.Accounts, &n.ReplacedBy) == nil {
			n.IsLocal = local != 0
			n.InternalAddress = !n.IsLocal && n.Address != "" && !publicIP(net.ParseIP(n.Address))
			// Kept until the server answers: "the panel cannot reach port 7443" is the
			// likeliest way a join ends, and it ends after the certificate.
			if n.Status == "online" || n.IsLocal {
				n.JoinStep = ""
			}
			if lastSeen.Valid {
				n.LastSeenAt = &lastSeen.Time
			}
			if certExpires.Valid && !n.IsLocal {
				n.CertExpiresAt = &certExpires.Time
			}
			if version, ok := nodeVersions.Load(n.ID); ok && !n.IsLocal {
				n.Version, _ = version.(string)
			}
			items = append(items, n)
		}
	}
	writeJSON(w, 200, map[string]any{"items": items, "panelVersion": selfupdate.Version, "plannedDns": s.waitingDNS(), "plannedAccounts": s.waitingAccounts()})
}

// createNode: POST /api/nodes. Adds a remote server; enrollNode gives it certificates.
func (s *Server) createNode(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if sessionFrom(r) == nil { // it decides which program the panel trusts as root
		writeError(w, 403, "forbidden", "Sign in to the panel for this")
		return
	}
	var n store.Node
	if !decode(w, r, &n) {
		return
	}
	if n.Name == "" || n.Endpoint == "" {
		writeError(w, 400, "validation_failed", "Name and endpoint are required")
		return
	}
	if n.Role == store.DNSRole { // it needs the installation that comes with the role
		writeError(w, 400, "validation_failed", "A server for DNS only is added with Add server")
		return
	}
	if !s.nodeEndpointFree(w, 0, n.Endpoint) || !s.nodeNameFree(w, 0, n.Name) {
		return
	}
	res, err := s.Store.DB.Exec(`INSERT INTO nodes(name,hostname,role,endpoint,fingerprint,hmac_key,status,is_local) VALUES (?,?,?,?,?,'','unknown',0)`,
		n.Name, n.Hostname, n.Role, n.Endpoint, n.Fingerprint)
	if err != nil {
		if isUnique(err) {
			writeError(w, 409, "conflict", "Node exists")
		} else {
			writeError(w, 500, "internal_error", err.Error())
		}
		return
	}
	id, _ := res.LastInsertId()
	writeJSON(w, 201, map[string]any{"id": id})
}

// nodeEndpointRE is the address of another server's agent. Its own server's socket is set by the installer.
var nodeEndpointRE = regexp.MustCompile(`^tls://([A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:]{2,45}\]):[0-9]{1,5}$`)

// nodeEndpointFree checks an address for a server: valid, and not the one of another server, since
// the panel finds the keys for a connection by it.
func (s *Server) nodeEndpointFree(w http.ResponseWriter, id int64, endpoint string) bool {
	if !nodeEndpointRE.MatchString(endpoint) {
		writeError(w, 400, "validation_failed", "The endpoint must be tls://<host>:<port>")
		return false
	}
	var used int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM nodes WHERE endpoint=? AND id<>?", endpoint, id).Scan(&used); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return false
	}
	if used > 0 {
		writeError(w, 409, "conflict", "Another server has this endpoint")
		return false
	}
	return true
}

// nodeNameRE is what a server may be called: shown in the panel, mails and logs only.
var nodeNameRE = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,38}[\p{L}\p{N}]$|^[\p{L}\p{N}]$`)

// nodeNameFree checks a name for a server. A name another server's keys are filed under is taken
// too: a new server with it would overwrite them.
func (s *Server) nodeNameFree(w http.ResponseWriter, id int64, name string) bool {
	if !nodeNameRE.MatchString(name) {
		writeError(w, 400, "validation_failed", "A server's name has 1 to 40 letters, digits, spaces, dots, - or _, and starts and ends with a letter or digit")
		return false
	}
	var used int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM nodes WHERE id<>? AND (name=? OR key_name=?)", id, name, name).Scan(&used); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return false
	}
	if used > 0 {
		writeError(w, 409, "conflict", "Another server has or had this name: choose another one")
		return false
	}
	return true
}

// updateNode: PATCH /api/nodes/{id}. The panel's own server keeps its role: the installer sets it.
// What is left out stays. Jobs carry passwords to that address, so it changes only
// before a server has joined or holds accounts, and only from a panel session. address is the one visitors
// use, for DNS records and links: the panel goes on connecting to the endpoint.
func (s *Server) updateNode(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid node")
		return
	}
	var n store.Node
	if !decode(w, r, &n) {
		return
	}
	var name, hostname, role, endpoint, fingerprint, address string
	var inUse, local bool
	if err := s.Store.DB.QueryRow(`SELECT name,hostname,role,endpoint,fingerprint,address,is_local=1,is_local=1 OR joined_at IS NOT NULL OR EXISTS(SELECT 1 FROM accounts WHERE node_id=nodes.id)
		FROM nodes WHERE id=?`, id).Scan(&name, &hostname, &role, &endpoint, &fingerprint, &address, &local, &inUse); err != nil {
		writeError(w, 404, "not_found", "Server not found")
		return
	}
	n.Name = strings.TrimSpace(n.Name)
	if n.Name == "" {
		n.Name = name
	}
	if n.Name != name && !s.nodeNameFree(w, id, n.Name) {
		return
	}
	if n.Hostname == "" {
		n.Hostname = hostname
	}
	if n.Role == "" {
		n.Role = role
	}
	if n.Endpoint == "" {
		n.Endpoint = endpoint
	}
	if n.Fingerprint == "" {
		n.Fingerprint = fingerprint
	}
	if n.Hostname != hostname {
		// Sign-on links to webmail and apps on that server are built from this name.
		if sessionFrom(r) == nil {
			writeError(w, 403, "forbidden", "Sign in to the panel for this")
			return
		}
		if net.ParseIP(n.Hostname) == nil && (len(n.Hostname) > 253 || !joinNodeHostRE.MatchString(n.Hostname)) {
			writeError(w, 400, "validation_failed", "hostname must be a host name or an IP address")
			return
		}
	}
	if n.Endpoint != endpoint || n.Fingerprint != fingerprint {
		if sessionFrom(r) == nil {
			writeError(w, 403, "forbidden", "Sign in to the panel for this")
			return
		}
		if inUse {
			writeError(w, 409, "conflict", "This server is in use: its endpoint and fingerprint stay. Add a server with Add server")
			return
		}
		if n.Endpoint != endpoint && !s.nodeEndpointFree(w, id, n.Endpoint) {
			return
		}
	}
	newAddress := ""
	if n.Address != "" && n.Address != address {
		if newAddress, ok = s.nodeAddressFree(w, r, id, local, endpoint, n.Address); !ok {
			return
		}
		if n.Hostname == address { // a server without a name goes by its address
			n.Hostname = newAddress
		}
	}
	// What is installed there decides whether a server is for DNS only.
	if n.Role == store.DNSRole {
		n.Role = "edge"
	}
	// The first name stays the one its keys are filed under (node.sign): with another one, its
	// certificate could not be renewed. key_name is set before name, which it reads.
	_, err := s.Store.DB.Exec(`UPDATE nodes SET key_name=IF(name<>? AND key_name='' AND (cert_fingerprint<>'' OR status='joining'),name,key_name),
		name=?,hostname=?,role=IF(is_local=1 OR role='dns',role,?) WHERE id=?`, n.Name, n.Name, n.Hostname, n.Role, id)
	if err == nil && (n.Endpoint != endpoint || n.Fingerprint != fingerprint) {
		// Not over what a server that joins just now has written.
		_, err = s.Store.DB.Exec("UPDATE nodes SET endpoint=?,fingerprint=? WHERE id=? AND endpoint=? AND joined_at IS NULL", n.Endpoint, n.Fingerprint, id, endpoint)
	}
	if err == nil && newAddress != "" {
		if _, err = s.Store.DB.Exec("UPDATE nodes SET address=? WHERE id=? AND endpoint=?", newAddress, id, endpoint); err == nil {
			if role == store.DNSRole {
				err = s.replacePlannedDNS(address, newAddress)
			}
			auditNote(r, "address", newAddress)
			go func() { // the servers copy each other's DNS zones by these addresses
				if err := s.syncDNSCluster(); err != nil {
					log.Printf("DNS copies after a server's new address: %v", err)
				}
			}()
		}
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// nodeAddressFree checks the public address an administrator gives another server, one behind NAT or
// one that joined over a private network. It returns the address as the records are to have it.
func (s *Server) nodeAddressFree(w http.ResponseWriter, r *http.Request, id int64, local bool, endpoint, text string) (string, bool) {
	if sessionFrom(r) == nil { // new accounts and sign-on links lead there
		writeError(w, 403, "forbidden", "Sign in to the panel for this")
		return "", false
	}
	if local || !strings.HasPrefix(endpoint, "tls://") {
		writeError(w, 409, "conflict", "This is for another server that has joined. The panel's own address is under Server configuration")
		return "", false
	}
	ip := net.ParseIP(strings.TrimSpace(text))
	if ip == nil || !publicIP(ip) {
		writeError(w, 400, "validation_failed", "Enter the public IP address under which visitors reach this server")
		return "", false
	}
	if refused := s.addressElsewhere(chosenServer{id: id}, ip.String()); refused != nil {
		refused.write(w)
		return "", false
	}
	if refused := s.addressOnServer(chosenServer{id: id}, []string{ip.String()}); refused != nil {
		refused.write(w)
		return "", false
	}
	return ip.String(), true
}

// deleteNode: DELETE /api/nodes/{id}. The local node stays. ?lost=1 with {password}: the server is
// gone for good, so what the panel noted of its old copies and local backups goes too. Backups that
// were uploaded stay in the list, under the server their account is on now.
func (s *Server) deleteNode(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid node")
		return
	}
	var local bool
	_ = s.Store.DB.QueryRow("SELECT is_local FROM nodes WHERE id=?", id).Scan(&local)
	if local {
		writeError(w, 409, "conflict", "The local node cannot be removed")
		return
	}
	// A server it replaced still names it: its zones were handed here, and taking it back asks this one.
	var replaced string
	if err := s.Store.DB.QueryRow("SELECT COALESCE(GROUP_CONCAT(name ORDER BY id SEPARATOR ', '),'') FROM nodes WHERE replaced_by=?", id).Scan(&replaced); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if replaced != "" {
		writeError(w, 409, "conflict", "This server replaced "+replaced+", which is still in the list: take that one back or remove it first")
		return
	}
	lost := r.URL.Query().Get("lost") == "1"
	var body struct{ Password string }
	if lost {
		if sessionFrom(r) == nil {
			writeError(w, 403, "session_required", "Sign in to the panel for this")
			return
		}
		if !decode(w, r, &body) {
			return
		}
		extendWriteDeadline(w, 5*time.Minute)
		if _, ok := s.lostServer(w, id); !ok {
			return
		}
	}
	// A move's record goes with the server's entry, and only the move ends the account's state.
	var moves int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM account_transfers WHERE ? IN (from_node,to_node) AND status IN ('running','undoing')", id).Scan(&moves); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if moves > 0 {
		writeError(w, 409, "conflict", fmt.Sprintf("%d accounts are being moved or restored from or to this server: wait until that is done (Jobs)", moves))
		return
	}
	// The panel's reverse zones are not tied to a server: without one of its own for DNS, the first
	// other server serves them (store.SettingEndpoint). leaveServer hands those of a lost one over.
	var endpoint, first string
	var target sql.NullInt64
	if lost {
		if err := s.Store.DB.QueryRow("SELECT MIN(id) FROM nodes WHERE id<>? AND (status='online' OR is_local=1) AND role NOT IN ('dns','panel') AND replaced_by IS NULL", id).Scan(&target); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
	}
	_ = s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=?", id).Scan(&endpoint)
	if !target.Valid && s.Store.PanelOnly() && s.Store.SettingEndpoint("dns.apply", nil, &first) == nil && first == endpoint {
		var zones int
		_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM reverse_zones").Scan(&zones)
		if zones > 0 {
			writeError(w, 409, "conflict", fmt.Sprintf("This server serves %d reverse DNS zones: remove them first, then add them again without it", zones))
			return
		}
	}
	// Its accounts' files, mail and databases are on that server: they are moved or removed first.
	var accounts int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM accounts WHERE node_id=?", id).Scan(&accounts)
	if accounts > 0 {
		writeError(w, 409, "conflict", fmt.Sprintf("This server holds %d accounts: move or remove them first", accounts)+map[bool]string{true: ". Replace brings them back on another server"}[lost])
		return
	}
	if lost {
		if !s.confirmPassword(w, r, currentUser(r), body.Password) {
			return
		}
		// Before its backups and old copies are forgotten: the removal below refuses during a move,
		// and the server would then stay without them.
		var moving int
		_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM account_transfers WHERE ? IN (from_node,to_node) AND status IN ('running','undoing')", id).Scan(&moving)
		if moving > 0 {
			writeError(w, 409, "conflict", "The account is moving to another server: wait until that has finished")
			return
		}
		var err error
		if target.Valid {
			err = s.leaveServer(id, target.Int64) // zones and settings that still lead to it
		}
		for _, query := range []string{
			// 0: made with a key the panel never got. The server they are listed under next has another one
			// (worker keepBackupKey).
			`UPDATE backup_uploads u JOIN backups b ON b.id=u.backup_id SET u.key_id=0 WHERE b.node_id=? AND u.key_id IS NULL AND u.remote_path LIKE '%.enc'`,
			`UPDATE backups b LEFT JOIN accounts a ON a.id=b.account_id SET b.node_id=COALESCE(a.node_id,(SELECT MIN(id) FROM nodes WHERE is_local=1))
				WHERE b.node_id=? AND EXISTS (SELECT 1 FROM backup_uploads u WHERE u.backup_id=b.id AND u.status='completed')`,
			"DELETE FROM backups WHERE node_id=?",
			"UPDATE account_transfers SET status='forgotten' WHERE from_node=? AND status='moved'",
		} {
			if err == nil {
				_, err = s.Store.DB.Exec(query, id)
			}
		}
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
	}
	// An old copy of a moved account: its mail is still brought over, and only this entry leads to it.
	var copies int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM account_transfers WHERE from_node=? AND status='moved'", id).Scan(&copies)
	if copies > 0 {
		writeError(w, 409, "conflict", fmt.Sprintf("This server holds the old copies of %d moved accounts: delete them first (Accounts, Move to another server)", copies))
		return
	}
	// Their rows find their files through this entry: without it they could never be
	// downloaded or deleted.
	var backups int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM backups WHERE node_id=?", id).Scan(&backups)
	if backups > 0 {
		writeError(w, 409, "conflict", fmt.Sprintf("%d backups are stored on this server: delete them first (Backups), or keep the server", backups))
		return
	}
	var name, role, address string
	_ = s.Store.DB.QueryRow("SELECT "+store.NodeKeyName+",role,address FROM nodes WHERE id=?", id).Scan(&name, &role, &address)
	res, err := s.Store.DB.Exec(`DELETE FROM nodes WHERE id=? AND NOT EXISTS (SELECT 1 FROM account_transfers t
		WHERE nodes.id IN (t.from_node,t.to_node) AND t.status IN ('running','undoing'))`, id)
	if err == nil {
		if gone, _ := res.RowsAffected(); gone == 0 { // a move started meanwhile
			err = errors.New("not removed")
		}
	}
	if err != nil {
		log.Printf("remove node %d: %v", id, err)
		writeError(w, 409, "conflict", "This server is still in use: sites, DNS zones or history point to it")
		return
	}
	if name != "" {
		s.forgetNode(name)
	}
	if role == store.DNSRole {
		if err := s.dropPlannedDNS(address); err != nil {
			log.Printf("planned DNS server %s: %v", address, err)
		}
	}
	go func() { // the others stop copying its DNS zones, and sending it theirs
		if err := s.syncDNSCluster(); err != nil {
			log.Printf("DNS copies after a server was removed: %v", err)
		}
	}()
	writeJSON(w, 200, map[string]any{"ok": true})
}

// testNode: POST /api/nodes/{id}/test. Pings the node's agent and stores the result.
func (s *Server) testNode(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid node")
		return
	}
	var endpoint string
	if err := s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=?", id).Scan(&endpoint); err != nil {
		writeError(w, 404, "not_found", "Node not found")
		return
	}
	if _, err := s.Agent.Call(endpoint, "node.ping", map[string]any{}); err != nil {
		_, _ = s.Store.DB.Exec("UPDATE nodes SET status='offline' WHERE id=?", id)
		writeError(w, 502, "agent_unreachable", err.Error())
		return
	}
	s.nodeOnline(id, endpoint)
	writeJSON(w, 200, map[string]any{"ok": true, "status": "online"})
}

// listSites: GET /api/sites.
func (s *Server) listSites(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT s.id,s.account_id,s.node_id,s.domain,s.type,s.document_root,s.php_version,s.engine,s.status,a.domain FROM sites s JOIN accounts a ON a.id=s.account_id ORDER BY s.domain`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []store.Site{}
	for rows.Next() {
		var site store.Site
		if rows.Scan(&site.ID, &site.AccountID, &site.NodeID, &site.Domain, &site.Type, &site.DocumentRoot, &site.PHPVersion, &site.Engine, &site.Status, &site.Account) == nil {
			items = append(items, site)
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// createSite: POST /api/sites. Adds a site to an account and queues site.apply.
func (s *Server) createSite(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		AccountID, NodeID                int64
		Domain, Type, PHPVersion, Engine string
	}
	if !decode(w, r, &body) {
		return
	}
	body.Domain = strings.ToLower(strings.TrimSpace(body.Domain))
	if body.Domain == "" {
		writeError(w, 400, "validation_failed", "Domain is required")
		return
	}
	if body.Type == "" {
		body.Type = "subdomain"
	}
	if body.PHPVersion == "" {
		body.PHPVersion = "8.3"
	}
	var home string
	// A site is on its account's server, whatever the request names.
	if err := s.Store.DB.QueryRow("SELECT home_dir,node_id FROM accounts WHERE id=?", body.AccountID).Scan(&home, &body.NodeID); err != nil {
		writeError(w, 400, "invalid_account", "Account not found")
		return
	}
	engine, ok := s.siteEngine(body.NodeID, body.Engine)
	if !ok {
		s.engineRefused(w, body.NodeID)
		return
	}
	body.Engine = engine
	if !s.phpAvailable(body.NodeID, body.PHPVersion, body.Engine) {
		writeError(w, 400, "validation_failed", phpUnavailableMessage(body.PHPVersion, body.Engine))
		return
	}
	root := home + "/" + body.Domain
	if s.Store.TweakBool("domains.docroot_in_public_html") {
		root = home + "/public_html/" + body.Domain
	}
	res, err := s.Store.DB.Exec(`INSERT INTO sites(account_id,node_id,domain,type,document_root,php_version,engine,status) VALUES (?,?,?,?,?,?,?,'pending')`,
		body.AccountID, body.NodeID, body.Domain, body.Type, root, body.PHPVersion, body.Engine)
	if err != nil {
		if isUnique(err) {
			writeError(w, 409, "conflict", "Site exists")
		} else {
			writeError(w, 500, "internal_error", err.Error())
		}
		return
	}
	siteID, _ := res.LastInsertId()
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('site.apply','queued',?)`, fmt.Sprintf(`{"siteId":%d}`, siteID))
	writeJSON(w, 201, map[string]any{"id": siteID})
}

// updateSite: PATCH /api/sites/{id}. Changes the PHP version, engine or status and queues
// site.apply. Account users reach it too, for their own sites.
func (s *Server) updateSite(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "php_selectors")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid site")
		return
	}
	if !s.ownedRow(w, scope, ownerSite, id) {
		return
	}
	var body struct{ PHPVersion, Engine, Status string }
	if !decode(w, r, &body) {
		return
	}
	// Customers (PHP versions page) may only switch the PHP version.
	if scope != 0 {
		body.Engine, body.Status = "", ""
	}
	if body.Engine != "" {
		// A site may keep an engine from before the stack (sending it back is no change).
		var current string
		_ = s.Store.DB.QueryRow("SELECT engine FROM sites WHERE id=?", id).Scan(&current)
		if _, ok := s.siteEngine(s.siteNode(id), body.Engine); !ok && body.Engine != current {
			s.engineRefused(w, s.siteNode(id))
			return
		}
	}
	if body.PHPVersion != "" || body.Engine != "" {
		// The resulting version must be installed for the resulting engine's PHP handler.
		var version, engine string
		if err := s.Store.DB.QueryRow("SELECT php_version,engine FROM sites WHERE id=?", id).Scan(&version, &engine); err != nil {
			writeError(w, 404, "not_found", "Site not found")
			return
		}
		if body.PHPVersion != "" {
			version = body.PHPVersion
		}
		if body.Engine != "" {
			engine = body.Engine
		}
		if !s.phpAvailable(s.siteNode(id), version, engine) {
			writeError(w, 400, "validation_failed", phpUnavailableMessage(version, engine))
			return
		}
	}
	_, err := s.Store.DB.Exec(`UPDATE sites SET php_version=COALESCE(NULLIF(?,''),php_version), engine=COALESCE(NULLIF(?,''),engine), status=COALESCE(NULLIF(?,''),status) WHERE id=?`,
		body.PHPVersion, body.Engine, body.Status, id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('site.apply','queued',?)`, fmt.Sprintf(`{"siteId":%d}`, id))
	writeJSON(w, 200, map[string]any{"ok": true})
}

// deleteSite: DELETE /api/sites/{id}. Queues site.delete.
func (s *Server) deleteSite(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid site")
		return
	}
	// The worker removes the web server and PHP config first, then the row.
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('site.delete','queued',?)`, fmt.Sprintf(`{"siteId":%d}`, id))
	writeJSON(w, 202, map[string]any{"status": "queued"})
}

// listDatabases: GET /api/databases. All databases for an administrator, the own for an account.
func (s *Server) listDatabases(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "databases")
	if !ok {
		return
	}
	servers, err := s.databaseServerAddresses()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	rows, err := s.Store.DB.Query(`SELECT d.id,d.account_id,d.engine,d.name,d.username,d.status,d.charset,d.remote_hosts,a.domain,
		COALESCE((SELECT l.server_id FROM database_locations l WHERE l.name=d.name),0) FROM account_databases d JOIN accounts a ON a.id=d.account_id
		WHERE (?=0 OR d.account_id=?) ORDER BY d.name`, scope, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []store.Database{}
	for rows.Next() {
		var d store.Database
		var remote []byte
		if rows.Scan(&d.ID, &d.AccountID, &d.Engine, &d.Name, &d.Username, &d.Status, &d.Charset, &remote, &d.Account, &d.ServerID) == nil {
			_ = json.Unmarshal(remote, &d.RemoteHosts)
			d.Host = "localhost"
			if at, ok := servers[d.ServerID]; ok {
				d.Host, d.TLS = at.Host, at.TLS
				if at.Port != 3306 {
					d.Host += ":" + strconv.Itoa(at.Port)
				}
			}
			items = append(items, d)
		}
	}
	used, err := s.databaseServersOf(scope, servers)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "servers": used})
}

// createDatabase: POST /api/databases. The password is generated here and shown once; the
// worker creates the database and its user.
func (s *Server) createDatabase(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "databases")
	if !ok {
		return
	}
	var body struct {
		AccountID             int64
		Name, Engine, Charset string
		RemoteHosts           []string
		ServerID              *int64
	}
	if !decode(w, r, &body) {
		return
	}
	if scope != 0 {
		body.AccountID = scope
	}
	if !s.underLimitFor(w, body.AccountID, "max_databases", databaseCountQuery) {
		return
	}
	body.Name = strings.ToLower(strings.TrimSpace(body.Name))
	if body.Name == "" || !isSafeName(body.Name) {
		writeError(w, 400, "validation_failed", "Invalid database suffix")
		return
	}
	// "mysql" was a second name for the same MariaDB server; older API clients still send it.
	if body.Engine == "" || body.Engine == "mysql" {
		body.Engine = "mariadb"
	}
	if body.Engine != "mariadb" { // PostgreSQL support was removed (docs/DATABASES.md)
		writeError(w, 400, "validation_failed", "Unsupported database engine")
		return
	}
	if body.Charset == "" {
		body.Charset = "utf8mb4"
	}
	if body.Charset != "utf8mb4" && body.Charset != "utf8" && body.Charset != "latin1" {
		writeError(w, 400, "validation_failed", "Unsupported charset")
		return
	}
	for _, host := range body.RemoteHosts {
		if !databaseHost(host) {
			writeError(w, 400, "validation_failed", "Invalid remote host")
			return
		}
	}
	// The name is the account user name, "_", then the suffix the user chose; it is also the
	// database user. MariaDB allows 64 characters for a database (80 for a user).
	name, err := s.accountName(body.AccountID, body.Name, 64)
	if err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	var taken int
	if err := s.Store.DB.QueryRow("SELECT (SELECT COUNT(*) FROM account_database_users WHERE username=?)+(SELECT COUNT(*) FROM account_databases WHERE username=?)+(SELECT COUNT(*) FROM app_services WHERE db_user=?)", name, name, name).Scan(&taken); err != nil || taken > 0 {
		writeError(w, 409, "conflict", "A database user of this name exists")
		return
	}
	server, err := s.newDatabaseServer(body.ServerID, scope == 0)
	if err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	password := security.RandomToken(18)
	remote, _ := json.Marshal(body.RemoteHosts)
	res, err := s.Store.DB.Exec(`INSERT INTO account_databases(account_id,engine,name,username,status,charset,remote_hosts) VALUES (?,?,?,?,'pending',?,?)`, body.AccountID, body.Engine, name, name, body.Charset, remote)
	if err != nil {
		if isUnique(err) {
			writeError(w, 409, "conflict", "Database exists")
		} else {
			writeError(w, 500, "internal_error", err.Error())
		}
		return
	}
	id, _ := res.LastInsertId()
	jobPayload, _ := json.Marshal(map[string]any{"accountId": id, "password": security.SealJobSecret(password), "engine": body.Engine, "remoteHosts": body.RemoteHosts, "charset": body.Charset, "serverId": server})
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('database.create','queued',?)`, jobPayload)
	writeJSON(w, 201, map[string]any{"id": id, "name": name, "username": name, "password": password, "engine": body.Engine})
}

// databaseHost reports whether value is a safe remote host for a database grant: "%", or
// letters, digits and ".-_:%" only.
func databaseHost(value string) bool {
	if value == "%" {
		return true
	}
	if len(value) < 1 || len(value) > 255 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '.' && r != '-' && r != '_' && r != ':' && r != '%' {
			return false
		}
	}
	return true
}

// accountIsolation: POST /api/accounts/{id}/isolation. Turns cgroup limits and the SSH jail
// of an account on or off. Limits not sent are the ones that hold for the
// account (Isolation page, else its package).
func (s *Server) accountIsolation(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var body struct {
		Cgroups, SSHJail, Disable bool
		MemoryMB, CPUPct          int
	}
	if !decode(w, r, &body) {
		return
	}
	var username, home, endpoint string
	var lveMemory, lveCPU int
	if err := s.Store.DB.QueryRow(`SELECT a.username,a.home_dir,n.endpoint,COALESCE(a.lim_memory_mb,d.lim_memory_mb,p.lve_memory_mb),COALESCE(a.lim_cpu_pct,d.lim_cpu_pct,p.lve_cpu_pct)
		FROM accounts a JOIN nodes n ON n.id=a.node_id JOIN packages p ON p.id=a.package_id LEFT JOIN account_limit_defaults d ON d.id=1 WHERE a.id=?`, id).Scan(&username, &home, &endpoint, &lveMemory, &lveCPU); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	if body.MemoryMB <= 0 {
		body.MemoryMB = lveMemory
	}
	if body.CPUPct <= 0 {
		body.CPUPct = lveCPU
	}
	op := "account.isolation"
	if body.Disable {
		op = "account.isolation.disable"
	}
	result, err := s.Agent.Call(endpoint, op, map[string]any{"username": username, "homeDir": home, "cgroups": body.Cgroups, "sshJail": body.SSHJail, "memoryMb": body.MemoryMB, "cpuPct": body.CPUPct})
	if err != nil {
		writeError(w, 500, "agent_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.isolation", "account", security.Itoa(id), map[string]any{"cgroups": body.Cgroups, "sshJail": body.SSHJail, "disabled": body.Disable})
	writeJSON(w, 200, result)
}

// deleteDatabase: DELETE /api/databases/{id}. Queues database.delete.
func (s *Server) deleteDatabase(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "databases")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid database")
		return
	}
	if !s.ownedRow(w, scope, ownerDatabase, id) {
		return
	}
	if _, err := s.Store.DB.Exec("UPDATE account_databases SET status='deleting' WHERE id=?", id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('database.delete','queued',?)`, fmt.Sprintf(`{"databaseId":%d}`, id))
	writeJSON(w, 202, map[string]any{"status": "deleting"})
}

// databasePassword: POST /api/databases/{id}/password. Sets a new generated password.
func (s *Server) databasePassword(w http.ResponseWriter, r *http.Request) {
	// Active only: a database that could not be made may have the name of somebody else's user.
	id, _, _, _, _, ok := s.ownDatabase(w, r)
	if !ok {
		return
	}
	password := security.RandomToken(18)
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('database.password','queued',?)`, fmt.Sprintf(`{"databaseId":%d,"password":%q}`, id, security.SealJobSecret(password)))
	writeJSON(w, 202, map[string]any{"password": password})
}

// databaseRemote: PATCH /api/databases/{id}/remote. Sets the remote hosts. The grants are
// made again, so the answer carries a new password.
func (s *Server) databaseRemote(w http.ResponseWriter, r *http.Request) {
	id, _, _, _, _, ok := s.ownDatabase(w, r)
	if !ok {
		return
	}
	var body struct {
		RemoteHosts []string `json:"remoteHosts"`
	}
	if !decode(w, r, &body) {
		return
	}
	for _, host := range body.RemoteHosts {
		if !databaseHost(host) {
			writeError(w, 400, "validation_failed", "Invalid remote host")
			return
		}
	}
	raw, _ := json.Marshal(body.RemoteHosts)
	password := security.RandomToken(18)
	_, _ = s.Store.DB.Exec("UPDATE account_databases SET remote_hosts=? WHERE id=?", raw, id)
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('database.remote','queued',?)`, fmt.Sprintf(`{"databaseId":%d,"remoteHosts":%s,"password":%q}`, id, raw, security.SealJobSecret(password)))
	writeJSON(w, 202, map[string]any{"status": "queued", "password": password})
}

// databaseStats: GET /api/databases/stats. Sizes of the active databases, from the agent.
func (s *Server) databaseStats(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query("SELECT n.endpoint,d.name,d.engine FROM account_databases d JOIN accounts a ON a.id=d.account_id JOIN nodes n ON n.id=a.node_id WHERE d.status='active' AND (n.is_local=1 OR n.status='online') ORDER BY n.is_local DESC,n.id")
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	endpoints, databases := []string{}, map[string][]map[string]any{}
	for rows.Next() {
		var endpoint, name, engine string
		if rows.Scan(&endpoint, &name, &engine) == nil {
			if databases[endpoint] == nil {
				endpoints = append(endpoints, endpoint)
			}
			databases[endpoint] = append(databases[endpoint], map[string]any{"name": name, "engine": engine})
		}
	}
	// Each server knows its own; one that does not answer leaves its sizes out.
	sizes := map[string]any{}
	for _, endpoint := range endpoints {
		result, err := s.Agent.Call(endpoint, "database.stats", map[string]any{"databases": databases[endpoint]})
		if err != nil {
			log.Printf("database sizes: %v", err)
			continue
		}
		part, _ := result["sizes"].(map[string]any)
		for name, size := range part {
			sizes[name] = size
		}
	}
	writeJSON(w, 200, map[string]any{"sizes": sizes})
}

// databaseRemoteService: GET or PATCH /api/databases/remote-service. Whether MariaDB accepts
// remote connections at all.
func (s *Server) databaseRemoteService(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, 200, map[string]any{"enabled": s.Store.Setting("database.remote_mysql", false)})
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if !decode(w, r, &body) {
		return
	}
	_ = s.Store.SetSetting("database.remote_mysql", body.Enabled)
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('database.remote-service','queued',?)`, fmt.Sprintf(`{"enabled":%t}`, body.Enabled))
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "database.remote_service", "database", "mysql", map[string]any{"enabled": body.Enabled})
	writeJSON(w, 202, map[string]any{"enabled": body.Enabled, "status": "queued"})
}

// phpMyAdminInfo: GET /api/databases/phpmyadmin. Whether phpMyAdmin is installed, and its URL.
func (s *Server) phpMyAdminInfo(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "databases")
	if !ok {
		return
	}
	host := r.Host
	if strings.Contains(host, ":") {
		host = strings.Split(host, ":")[0]
	}
	_, err := os.Stat("/usr/share/phpMyAdmin/index.php")
	answer := map[string]any{"installed": err == nil, "url": "http://" + host + "/phpmyadmin"}
	if scope == 0 { // one per server with customers' databases
		servers, err := s.webServers()
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if len(servers) > 0 && !servers[0].IsLocal {
			answer["installed"] = true // the installer puts it on every server for accounts
		}
		answer["nodes"] = servers
	} else if local, _ := s.accountHost(scope); !local {
		answer["installed"] = true
	}
	writeJSON(w, 200, answer)
}

// phpMyAdminSSO: POST /api/databases/phpmyadmin/sso. Signs the caller in to phpMyAdmin
// (agent pma_sso.go): an administrator with every right on every database, as root; an
// account user with all rights on the account's own MariaDB databases only. The answer is
// a one-time URL (one minute); the MariaDB user behind it lasts one hour, or until the
// caller's next sign-on.
func (s *Server) phpMyAdminSSO(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "databases")
	if !ok {
		return
	}
	// Every right on every database is more than any API token's scope: a token limited to
	// databases could read the panel's own tables and make itself an administrator.
	if scope == 0 && sessionFrom(r) == nil {
		writeError(w, 403, "forbidden", "Sign in to the panel to open phpMyAdmin as administrator")
		return
	}
	payload := map[string]any{"all": scope == 0, "owner": "u" + security.Itoa(currentUser(r).ID)}
	if scope != 0 {
		dbs := []string{}
		rows, err := s.Store.DB.Query(`SELECT name FROM account_databases WHERE account_id=? AND engine='mariadb' AND status='active'
			UNION SELECT db_name FROM app_services WHERE account_id=? AND db_name<>''`, scope, scope)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		for rows.Next() {
			var name string
			if rows.Scan(&name) == nil {
				dbs = append(dbs, name)
			}
		}
		rows.Close()
		if len(dbs) == 0 {
			writeError(w, 400, "no_databases", "Create a database first")
			return
		}
		payload["databases"] = dbs
	}
	dbs, _ := payload["databases"].([]string)
	server, there, err := s.databaseSignOnServer(r.URL.Query().Get("server"), dbs)
	if err != nil || scope != 0 && len(there) == 0 {
		writeError(w, 400, "validation_failed", "None of your databases is on this server")
		return
	}
	if payload["serverId"] = server; scope != 0 {
		payload["databases"] = there
	}
	// phpMyAdmin is opened on the server with the databases: the account's own, or the one an
	// administrator chose (?node=).
	node := s.accountNode(scope)
	if scope == 0 {
		servers, ok := s.accountServers(w, r)
		if !ok {
			return
		}
		node = servers[0].ID
	}
	var endpoint, nodeHost string
	var remote bool
	err = s.Store.DB.QueryRow("SELECT endpoint,is_local=0,COALESCE(NULLIF(hostname,''),address) FROM nodes WHERE id=?", node).Scan(&endpoint, &remote, &nodeHost)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	result, err := s.Agent.Call(endpoint, "pma.sso", payload)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	// Disabled, or the area taken away, while the agent made the sign-on: pma.sso.end came too early.
	if !s.mayKeepPMA(r) {
		s.endPMA(currentUser(r).ID)
		areaDenied(w, "You cannot open phpMyAdmin any more")
		return
	}
	token, _ := result["token"].(string)
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if remote && nodeHost != "" {
		host = nodeHost // the browser goes to the account's server, where the sign-on was made
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // IPv6
	}
	u := currentUser(r)
	_ = s.Store.Audit(u.ID, u.Username, "phpmyadmin.sso", "account", security.Itoa(scope), onNode(r, map[string]any{"all": scope == 0}))
	// https: the token is in the URL (it works once, for a minute).
	writeJSON(w, 200, map[string]any{"url": "https://" + host + "/phpmyadmin/otono-sso.php?t=" + token})
}

// listBackups: GET /api/backups. Account users see their own backups, without server paths.
func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "backup_manager")
	if !ok {
		return
	}
	// A terminated account's backups (account_id NULL) stay listed for the administrator
	// until retention removes them; shortcut: one node, their node is the first one.
	rows, err := s.Store.DB.Query(`SELECT b.id,COALESCE(b.account_id,0),COALESCE(a.domain,b.domain),b.username,b.type,b.kind,b.status,b.path,b.encrypted_path,b.archive_path,b.archive_format,b.size_mb,b.checksum,b.error,b.created_at,b.finished_at,b.pinned,
		(SELECT COUNT(*) FROM backup_uploads u WHERE u.backup_id=b.id AND u.status='completed')
		FROM backups b LEFT JOIN accounts a ON a.id=b.account_id WHERE (?=0 OR b.account_id=?)
		AND (b.pinned=1 OR b.id IN (SELECT id FROM (SELECT id FROM backups WHERE pinned=0 AND (?=0 OR account_id=?) ORDER BY id DESC LIMIT 100) newest))
		ORDER BY b.pinned DESC,b.id DESC`, scope, scope, scope, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []store.Backup{}
	for rows.Next() {
		var b store.Backup
		var finished sql.NullTime
		if rows.Scan(&b.ID, &b.AccountID, &b.Account, &b.Username, &b.Type, &b.Kind, &b.Status, &b.Path, &b.EncryptedPath, &b.ArchivePath, &b.ArchiveFormat, &b.SizeMB, &b.Checksum, &b.Error, &b.CreatedAt, &finished, &b.Pinned, &b.Uploads) == nil {
			if finished.Valid {
				b.FinishedAt = &finished.Time
			}
			if scope != 0 {
				b.Path, b.EncryptedPath, b.ArchivePath = "", "", ""
			}
			items = append(items, b)
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// createBackup: POST /api/backups. Queues backup.create. The backup settings choose full or
// incremental unless the request does.
func (s *Server) createBackup(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "backup_manager")
	if !ok {
		return
	}
	var body struct {
		AccountID   int64 `json:"accountId"`
		Compressed  bool  `json:"compressed"`
		Incremental *bool `json:"incremental"`
	}
	if !decode(w, r, &body) {
		return
	}
	if scope != 0 {
		body.AccountID = scope
	}
	var exists int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM accounts WHERE id=? AND status<>'terminated'", body.AccountID).Scan(&exists); err != nil || exists == 0 {
		writeError(w, 400, "invalid_account", "Account not found")
		return
	}
	incremental := true
	var mode string
	if err := s.Store.DB.QueryRow("SELECT mode FROM backup_settings WHERE id=1").Scan(&mode); err == nil {
		incremental = mode != "full"
	}
	if body.Incremental != nil {
		incremental = *body.Incremental
	}
	kind := "full"
	if incremental {
		kind = "incremental"
	}
	res, err := s.Store.DB.Exec("INSERT INTO backups(account_id,type,kind,status) VALUES (?,'account',?,'queued')", body.AccountID, kind)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	id, _ := res.LastInsertId()
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('backup.create','queued',?)`, fmt.Sprintf(`{"backupId":%d,"compressed":%t,"snapshot":true,"incremental":%t}`, id, body.Compressed, incremental))
	writeJSON(w, 202, map[string]any{"id": id, "kind": kind, "status": "queued"})
}

// restoreAccount: POST /api/backups/{id}/restore-account. A terminated account's backup
// (account_id NULL) builds the account again under its old username and domain: the
// account is created as by createAccount (email, password, package from the body), its
// backups are linked to it, and once provisioned the worker restores this backup into it.
func (s *Server) restoreAccount(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid backup")
		return
	}
	var input struct {
		Email, Password   string
		PackageID, NodeID int64
		IncludeOlder      *bool `json:"includeOlder"`
	}
	if !decode(w, r, &input) {
		return
	}
	var username, domain, status, path, format string
	var account, backupNode int64
	var former sql.NullInt64
	if err := s.Store.DB.QueryRow(`SELECT b.username,b.domain,b.status,b.path,b.archive_format,COALESCE(b.account_id,0),b.former_account_id,`+store.BackupNode+`
		FROM backups b LEFT JOIN accounts a ON a.id=b.account_id WHERE b.id=?`, id).Scan(&username, &domain, &status, &path, &format, &account, &former, &backupNode); err != nil {
		writeError(w, 404, "not_found", "Backup not found")
		return
	}
	switch {
	case account != 0:
		writeError(w, 409, "conflict", "The account of this backup exists: use Restore")
		return
	case status != "completed":
		writeError(w, 409, "conflict", "Backup is not complete")
		return
	case format == "offsite":
		writeError(w, 409, "conflict", "This backup is only at its destination: use Restore from destination")
		return
	case username == "" || domain == "" || !strings.HasPrefix(path, "/var/backups/otono/snapshots/"+username+"/"):
		writeError(w, 409, "conflict", "This backup cannot build an account again (no snapshot of a known account)")
		return
	}
	// Backups of an older terminated account with the same username and domain: the
	// administrator decides whether they are linked too (the UI asks and sends includeOlder).
	// shortcut: backups terminated before migration 076 have no former account id and count
	// as one account; ask per group if two such accounts can share a name.
	var older int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM backups WHERE account_id IS NULL AND username=? AND domain=? AND NOT (former_account_id <=> ?)", username, domain, former).Scan(&older)
	if older > 0 && input.IncludeOlder == nil {
		writeJSON(w, 409, map[string]any{"error": map[string]any{"code": "older_backups", "message": fmt.Sprintf("%d backup(s) of an older account named %s (%s) exist", older, username, domain)}, "olderBackups": older})
		return
	}
	includeOlder := input.IncludeOlder != nil && *input.IncludeOlder
	if input.NodeID == 0 {
		input.NodeID = backupNode
	}
	if input.NodeID != backupNode {
		writeError(w, 409, "not_available", "The backup is on another server: the account can be restored only there")
		return
	}
	accountID, ok := s.createAccountFrom(w, r, accountForm{Domain: domain, Username: username, Email: input.Email, Password: input.Password, PackageID: input.PackageID, NodeID: input.NodeID}, accountRestore{BackupID: id, Former: former, IncludeOlder: includeOlder})
	if !ok {
		return
	}
	writeJSON(w, 201, map[string]any{"id": accountID, "status": "pending"})
}

func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request) {
	// Account users restore their own backups through accountRestoreBackup.
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid backup")
		return
	}
	var status string
	var account int64
	if err := s.Store.DB.QueryRow("SELECT status,COALESCE(account_id,0) FROM backups WHERE id=?", id).Scan(&status, &account); err != nil {
		writeError(w, 404, "not_found", "Backup not found")
		return
	}
	if status != "completed" {
		writeError(w, 409, "conflict", "Backup is not complete")
		return
	}
	if account == 0 {
		writeError(w, 409, "account_terminated", "The account of this backup was terminated: there is no account to restore it into")
		return
	}
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('backup.restore','queued',?)`, fmt.Sprintf(`{"backupId":%d}`, id))
	writeJSON(w, 202, map[string]any{"ok": true})
}

// listJobs: GET /api/jobs. The latest 200 jobs, without their payloads.
func (s *Server) listJobs(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT j.id,j.type,j.status,COALESCE(j.error,''),j.created_at,j.started_at,j.finished_at,COALESCE(n.name,'') FROM
		(SELECT id,type,status,error,created_at,started_at,finished_at,COALESCE(node_id,` + worker.JobServerSQL("q.payload") + `) server FROM jobs q ORDER BY id DESC LIMIT 200) j LEFT JOIN nodes n ON n.id=j.server ORDER BY j.id DESC`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []store.Job{}
	for rows.Next() {
		var j store.Job
		var started, finished sql.NullTime
		if rows.Scan(&j.ID, &j.Type, &j.Status, &j.Error, &j.CreatedAt, &started, &finished, &j.Server) == nil {
			if started.Valid {
				j.StartedAt = &started.Time
			}
			if finished.Valid {
				j.FinishedAt = &finished.Time
			}
			items = append(items, j)
		}
	}
	var servers int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM nodes").Scan(&servers)
	writeJSON(w, 200, map[string]any{"items": items, "servers": servers})
}

// retryableJobs: see store.RetryableJobs.
var retryableJobs = store.RetryableJobs

// cancelJob: POST /api/jobs/{id}/cancel. Takes a queued job that is safe to run again out of
// the queue; it is marked failed ("cancelled") so Retry can queue it again. Other types set a
// pending state on their account, site or mailbox that only the job clears.
func (s *Server) cancelJob(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "bad_request", "invalid job id")
		return
	}
	var jobType string
	if err := s.Store.DB.QueryRow(`SELECT type FROM jobs WHERE id=?`, id).Scan(&jobType); err != nil {
		writeError(w, 404, "not_found", "job not found")
		return
	}
	if !retryableJobs[jobType] {
		writeError(w, 409, "not_cancellable", "This job type cannot be cancelled")
		return
	}
	u := currentUser(r)
	res, err := s.Store.DB.Exec(`UPDATE jobs SET status='failed', finished_at=UTC_TIMESTAMP(3), error=? WHERE id=? AND status='queued'`, "cancelled by "+u.Username, id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, 409, "not_queued", "Only a queued job can be cancelled")
		return
	}
	_ = s.Store.Audit(u.ID, u.Username, "job.cancel", "job", security.Itoa(id), map[string]any{"type": jobType})
	writeJSON(w, 200, map[string]any{"status": "failed"})
}

// retryJob: POST /api/jobs/{id}/retry. Puts a failed job back in the queue with the same
// payload, unless the same job is already queued or running.
func (s *Server) retryJob(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "bad_request", "invalid job id")
		return
	}
	var jobType, status string
	if err := s.Store.DB.QueryRow(`SELECT type,status FROM jobs WHERE id=?`, id).Scan(&jobType, &status); err != nil {
		writeError(w, 404, "not_found", "job not found")
		return
	}
	if !retryableJobs[jobType] {
		writeError(w, 409, "not_retryable", "This job cannot be retried here; start it again from its own page")
		return
	}
	if jobType == "account.package" {
		accountLimitsMu.Lock()
		defer accountLimitsMu.Unlock()
		if denied := s.retryPackageDenied(id); denied != nil {
			denied.write(w)
			return
		}
	}
	res, err := s.Store.DB.Exec(`UPDATE jobs j SET j.status='queued', j.error=NULL, j.started_at=NULL, j.finished_at=NULL WHERE j.id=? AND j.status='failed'
		AND NOT EXISTS (SELECT 1 FROM (SELECT type,payload FROM jobs WHERE status IN ('queued','running')) o WHERE o.type=j.type AND JSON_EQUALS(o.payload,j.payload))`, id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, 409, "not_failed", "Only a failed job can be retried, and only while the same job is not queued or running")
		return
	}
	u := currentUser(r)
	_ = s.Store.Audit(u.ID, u.Username, "job.retry", "job", security.Itoa(id), map[string]any{"type": jobType})
	writeJSON(w, 200, map[string]any{"status": "queued"})
}

// listAudit: GET /api/audit. The latest 200 audit entries.
func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT id,actor_name,action,target_type,target_id,COALESCE(metadata,'{}'),hash,created_at FROM audit_logs ORDER BY id DESC LIMIT 200`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []store.AuditLog{}
	for rows.Next() {
		var a store.AuditLog
		if rows.Scan(&a.ID, &a.ActorName, &a.Action, &a.TargetType, &a.TargetID, &a.Metadata, &a.Hash, &a.CreatedAt) == nil {
			items = append(items, a)
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// verifyAudit: GET /api/audit/verify. Recomputes the hash chain of the audit log and
// reports the first entry that does not match, or that the newest entries are missing.
func (s *Server) verifyAudit(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	// One snapshot for the two marks and the entries: an entry written or old ones deleted
	// meanwhile (store.PruneAudit) would otherwise look like a broken chain.
	tx, err := s.Store.DB.BeginTx(r.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer tx.Rollback()
	// head: the newest hash, empty when not kept yet. start: the hash of the last entry deleted as
	// too old, where the chain of the entries that are left begins.
	var head, start string
	if err := tx.QueryRow(`SELECT COALESCE((SELECT JSON_UNQUOTE(setting_value) FROM settings WHERE setting_key='audit.head'),''),
		COALESCE((SELECT JSON_UNQUOTE(setting_value) FROM settings WHERE setting_key='audit.start'),'')`).Scan(&head, &start); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	rows, err := tx.Query(`SELECT actor_name,action,target_type,target_id,COALESCE(metadata,'{}'),prev_hash,hash,created_at FROM audit_logs ORDER BY id`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	previous, checked, headSeen := start, 0, head == "" || head == start
	for rows.Next() {
		var actor, action, targetType, targetID, metadata, prev, hash string
		var created time.Time
		if err := rows.Scan(&actor, &action, &targetType, &targetID, &metadata, &prev, &hash, &created); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		// Each hash covers the previous entry's hash, so a changed entry breaks the chain from there on.
		expected := security.AuditHash(previous, actor, action, targetType, targetID, metadata, created.UTC().Format("2006-01-02 15:04:05.000"))
		if prev != previous || expected != hash {
			writeJSON(w, 200, map[string]any{"ok": false, "checked": checked, "failedAt": checked + 1})
			return
		}
		headSeen = headSeen || hash == head
		previous = hash
		checked++
	}
	if err := rows.Err(); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if !headSeen {
		writeJSON(w, 200, map[string]any{"ok": false, "checked": checked, "failedAt": checked + 1})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "checked": checked, "head": previous})
}

// listFeatureLists: GET /api/feature-lists. Every list with its items and how many
// accounts and packages use it.
func (s *Server) listFeatureLists(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT id,name,preset,global_disabled,
		(SELECT COUNT(*) FROM accounts a WHERE a.feature_list_id=feature_lists.id),
		(SELECT COUNT(*) FROM packages p WHERE p.feature_list_id=feature_lists.id)
		FROM feature_lists ORDER BY id`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	lists := []store.FeatureList{}
	for rows.Next() {
		var list store.FeatureList
		var disabled, accountCount, packageCount int
		if rows.Scan(&list.ID, &list.Name, &list.Preset, &disabled, &accountCount, &packageCount) == nil {
			list.GlobalDisabled = disabled != 0
			list.AccountCount = accountCount
			list.PackageCount = packageCount
			list.Items = map[string]bool{}
			lists = append(lists, list)
		}
	}
	for i := range lists {
		items, _ := s.Store.DB.Query("SELECT feature_key,enabled FROM feature_items WHERE list_id=?", lists[i].ID)
		if items == nil {
			continue
		}
		for items.Next() {
			var key string
			var enabled int
			if items.Scan(&key, &enabled) == nil {
				lists[i].Items[key] = enabled != 0
			}
		}
		items.Close()
	}
	writeJSON(w, 200, map[string]any{"items": lists, "catalog": store.FeatureCatalogView()})
}

// createFeatureList: POST /api/feature-lists. A new list starts with every available feature on.
func (s *Server) createFeatureList(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &body) {
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeError(w, 400, "validation_failed", "Name is required")
		return
	}
	res, err := s.Store.DB.Exec("INSERT INTO feature_lists(name,preset) VALUES (?,'custom')", body.Name)
	if err != nil {
		if isUnique(err) {
			writeError(w, 409, "conflict", "List exists")
		} else {
			writeError(w, 500, "internal_error", err.Error())
		}
		return
	}
	id, _ := res.LastInsertId()
	for _, feature := range store.FeatureCatalog {
		_, _ = s.Store.DB.Exec("INSERT INTO feature_items(list_id,feature_key,enabled) VALUES (?,?,?)", id, feature.Key, store.FeatureDefault(feature.Key))
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

// updateFeatureList: PATCH /api/feature-lists/{id}. Unknown feature keys are ignored.
func (s *Server) updateFeatureList(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid feature list")
		return
	}
	var body struct {
		Name  string          `json:"name"`
		Items map[string]bool `json:"items"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Name != "" {
		_, _ = s.Store.DB.Exec("UPDATE feature_lists SET name=? WHERE id=?", body.Name, id)
	}
	for key, enabled := range body.Items {
		if !isFeatureKey(key) {
			continue
		}
		_, _ = s.Store.DB.Exec(`INSERT INTO feature_items(list_id,feature_key,enabled) VALUES (?,?,?)
			ON DUPLICATE KEY UPDATE enabled=VALUES(enabled)`, id, key, enabled)
	}
	if _, ok := body.Items["php_selectors"]; ok {
		s.Store.QueuePHPSiteApply(0)
	}
	if _, ok := body.Items["redis"]; ok {
		RedisSweepSoon()
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// deleteFeatureList: DELETE /api/feature-lists/{id}. Refused while accounts or packages use it.
func (s *Server) deleteFeatureList(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid feature list")
		return
	}
	var accounts, packages int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM accounts WHERE feature_list_id=?", id).Scan(&accounts)
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM packages WHERE feature_list_id=?", id).Scan(&packages)
	if accounts > 0 || packages > 0 {
		writeError(w, 409, "in_use", "Feature list is bound to accounts or packages")
		return
	}
	_, _ = s.Store.DB.Exec("DELETE FROM feature_lists WHERE id=?", id)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// effectiveFeatures returns the features an account may use.
func (s *Server) effectiveFeatures(accountID int64) (map[string]bool, error) {
	return s.Store.EffectiveFeatures(accountID)
}

// accountFeatures: GET /api/accounts/{id}/features.
func (s *Server) accountFeatures(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	features, err := s.effectiveFeatures(id)
	if err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	writeJSON(w, 200, map[string]any{"features": features, "catalog": store.FeatureCatalogView()})
}

// isFeatureKey reports whether key is in the feature catalog.
func isFeatureKey(key string) bool {
	for _, feature := range store.FeatureCatalog {
		if feature.Key == key {
			return true
		}
	}
	return false
}

// serverIP is the address new accounts and zones get (Tweak settings).
func (s *Server) serverIP() string {
	if value, ok := s.Store.Setting("server.ip", "127.0.0.1").(string); ok {
		if addr, err := netip.ParseAddr(value); err == nil {
			return addr.String()
		}
	}
	return "127.0.0.1"
}

// addressType is the DNS record type of an IP address.
func addressType(ip string) string {
	if strings.Contains(ip, ":") {
		return "AAAA"
	}
	return "A"
}

// newAccountNameError checks a new account's names with the agent's rules. Refused only
// there, the account would stay "failed" and keep both names taken.
func newAccountNameError(username, domain string) string {
	if !domainNameRE.MatchString(domain) {
		return "Invalid domain"
	}
	if !validMigrationUsername(username) {
		return "The user name needs 3 to 32 characters: a letter, then letters, digits or _"
	}
	return ""
}

// Tweak settings: GET /api/settings lists the registry (store/tweaks.go) with current values;
// PATCH /api/settings {key: value} validates every key first, then saves and audits old -> new.
func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	values := map[string]any{}
	for _, t := range store.Tweaks {
		if t.Kind != "link" {
			values[t.Key] = s.Store.TweakValue(t.Key)
		}
	}
	writeJSON(w, 200, map[string]any{"items": store.Tweaks, "values": values})
}

// updateSettings: PATCH /api/settings. All keys are validated before any is saved.
func (s *Server) updateSettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body map[string]any
	if !decode(w, r, &body) {
		return
	}
	if len(body) == 0 {
		writeError(w, 400, "validation_failed", "Nothing to save")
		return
	}
	for key, value := range body {
		if _, err := store.ValidateTweak(key, value); err != nil {
			writeError(w, 400, "validation_failed", err.Error())
			return
		}
	}
	changes := map[string]any{}
	for key, value := range body {
		before := s.Store.TweakValue(key)
		after, err := s.Store.SetTweak(key, value)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if fmt.Sprint(before) != fmt.Sprint(after) {
			changes[key] = map[string]any{"from": before, "to": after}
		}
	}
	u := currentUser(r)
	if len(changes) > 0 {
		_ = s.Store.Audit(u.ID, u.Username, "settings.update", "settings", "tweaks", map[string]any{"changes": changes, "ip": clientIP(r)})
	}
	if _, ok := changes["redis.memory_mb"]; ok {
		RedisSweepSoon() // gives every running Redis the new limit
	}
	if _, ok := changes["mail.send_from_account_ip"]; ok {
		worker.QueueSenderIPs(s.Store.DB, true) // on: write the maps; off: remove them
	}
	writeJSON(w, 200, map[string]any{"ok": true, "changed": len(changes)})
}

// isSafeName allows 1 to 32 characters of a-z, 0-9 and "_": safe in SQL identifiers and paths.
func isSafeName(value string) bool {
	if value == "" || len(value) > 32 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '_' {
			return false
		}
	}
	return true
}
