package api

// Resellers. An administrator creates a reseller and delegates limits, IP addresses and
// privileges. A reseller creates and manages only the accounts whose reseller_id is its own.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// resellerPrivileges are all privileges an administrator can delegate.
var resellerPrivileges = []string{"create_accounts", "suspend_accounts", "terminate_accounts", "manage_dns", "manage_ssl", "manage_backups", "manage_packages"}

// defaultPrivileges is what a reseller created without a list gets: least privilege, as
// Least privilege: the administrator grants the rest explicitly.
func defaultPrivileges() []string { return []string{"create_accounts", "suspend_accounts"} }

// resellerByUser loads the reseller profile of a user with its current usage: the number
// of accounts, the disk and bandwidth of their packages, and the delegated IPs.
func (s *Server) resellerByUser(userID int64) (store.Reseller, error) {
	r := store.Reseller{IPs: []string{}} // the pages read a list, also an empty one
	var raw []byte
	err := s.Store.DB.QueryRow(`SELECT r.id,r.user_id,u.username,u.email,r.company,r.status,r.max_accounts,r.max_disk_mb,r.max_bandwidth_mb,r.nameserver1,r.nameserver2,r.privileges
		FROM resellers r JOIN users u ON u.id=r.user_id WHERE r.user_id=?`, userID).Scan(
		&r.ID, &r.UserID, &r.Username, &r.Email, &r.Company, &r.Status, &r.MaxAccounts, &r.MaxDiskMB, &r.MaxBandwidthMB, &r.Nameserver1, &r.Nameserver2, &raw)
	if err != nil {
		return r, err
	}
	_ = json.Unmarshal(raw, &r.Privileges)
	// An error must not read as "nothing used": every limit would pass.
	if err := s.Store.DB.QueryRow(resellerUsageSQL, r.ID).Scan(&r.AccountCount, &r.DiskUsedMB, &r.BandwidthUsedMB); err != nil {
		return r, err
	}
	// A reserved address is not offered or given, also when it was delegated before.
	rows, _ := s.Store.DB.Query("SELECT ip_address FROM reseller_ips WHERE reseller_id=? AND ip_address NOT IN (SELECT address FROM reserved_ips) ORDER BY ip_address", r.ID)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var ip string
			if rows.Scan(&ip) == nil {
				r.IPs = append(r.IPs, ip)
			}
		}
	}
	return r, nil
}

// resellerOverview: GET /api/reseller/overview.
func (s *Server) resellerOverview(w http.ResponseWriter, r *http.Request) {
	reseller, err := s.resellerByUser(currentUser(r).ID)
	if err != nil {
		writeError(w, 404, "not_found", "Reseller profile not found")
		return
	}
	writeJSON(w, 200, reseller)
}

// resellerAccounts: GET /api/reseller/accounts. Only the reseller's own accounts.
func (s *Server) resellerAccounts(w http.ResponseWriter, r *http.Request) {
	reseller, err := s.resellerByUser(currentUser(r).ID)
	if err != nil {
		writeError(w, 404, "not_found", "Reseller profile not found")
		return
	}
	rows, err := s.Store.DB.Query(`SELECT a.id,a.domain,a.username,a.status,a.ip_address,p.name,COALESCE(f.name,''),a.created_at
		FROM accounts a JOIN packages p ON p.id=a.package_id LEFT JOIN feature_lists f ON f.id=a.feature_list_id
		WHERE a.reseller_id=? ORDER BY a.id DESC`, reseller.ID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var domain, username, status, ip, pkg, features string
		var created time.Time
		if rows.Scan(&id, &domain, &username, &status, &ip, &pkg, &features, &created) == nil {
			items = append(items, map[string]any{"id": id, "domain": domain, "username": username, "status": status, "ipAddress": ip, "package": pkg, "featureList": features, "createdAt": created})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items, "reseller": reseller})
}

// resellerPackages: GET /api/reseller/packages. The shared packages and the reseller's own.
func (s *Server) resellerPackages(w http.ResponseWriter, r *http.Request) {
	reseller, err := s.resellerByUser(currentUser(r).ID)
	if err != nil {
		writeError(w, 403, "forbidden", "Reseller profile required")
		return
	}
	rows, err := s.Store.DB.Query("SELECT id,name,disk_mb,bandwidth_mb,max_inodes,reseller_id IS NOT NULL FROM packages WHERE reseller_id IS NULL OR reseller_id=? ORDER BY name", reseller.ID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, disk, bandwidth, inodes int64
		var name string
		var own bool
		if rows.Scan(&id, &name, &disk, &bandwidth, &inodes, &own) == nil {
			items = append(items, map[string]any{"id": id, "name": name, "diskMb": disk, "bandwidthMb": bandwidth, "maxInodes": inodes, "own": own})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// resellerNodes: GET /api/reseller/nodes. Ids and names only.
func (s *Server) resellerNodes(w http.ResponseWriter, r *http.Request) {
	if _, err := s.resellerByUser(currentUser(r).ID); err != nil {
		writeError(w, 403, "forbidden", "Reseller profile required")
		return
	}
	rows, err := s.Store.DB.Query("SELECT id,name FROM nodes WHERE status<>'joining' AND new_accounts=1 ORDER BY is_local DESC,id")
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var name string
		if rows.Scan(&id, &name) == nil {
			items = append(items, map[string]any{"id": id, "name": name})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// createResellerAccount: POST /api/reseller/accounts. As createAccount, but inside the
// reseller's limits: a package it may use, its account, disk and bandwidth budget, and one
// of its delegated IPs.
func (s *Server) createResellerAccount(w http.ResponseWriter, r *http.Request) {
	reseller, err := s.resellerByUser(currentUser(r).ID)
	if err != nil || reseller.Status != "active" {
		writeError(w, 403, "forbidden", "Active reseller profile required")
		return
	}
	if !hasPrivilege(reseller, "create_accounts") {
		writeError(w, 403, "forbidden", "create_accounts privilege required")
		return
	}
	var body struct {
		Domain, Email, Username, Password, IPAddress string
		PackageID, NodeID, FeatureListID             int64
	}
	if !decode(w, r, &body) {
		return
	}
	body.FeatureListID = 0 // the package's list: a chosen one could grant what the administrator withheld
	body.Domain = strings.ToLower(strings.TrimSpace(body.Domain))
	body.Email = strings.TrimSpace(body.Email)
	body.Username = strings.ToLower(strings.TrimSpace(body.Username))
	if body.Domain == "" || !strings.Contains(body.Domain, ".") || !strings.Contains(body.Email, "@") {
		writeError(w, 400, "validation_failed", "Domain and owner email are required")
		return
	}
	if body.Username == "" {
		body.Username = strings.Split(body.Domain, ".")[0]
	}
	if message := newAccountNameError(body.Username, body.Domain); message != "" {
		writeError(w, 400, "validation_failed", message)
		return
	}
	if !security.StrongPassword(body.Password, body.Username, body.Domain) {
		writeError(w, 400, "weak_password", passwordPolicyMessage())
		return
	}
	var pkg store.Package
	if err := s.Store.DB.QueryRow("SELECT id,name,disk_mb,bandwidth_mb FROM packages WHERE id=? AND (reseller_id IS NULL OR reseller_id=?)", body.PackageID, reseller.ID).Scan(&pkg.ID, &pkg.Name, &pkg.DiskMB, &pkg.BandwidthMB); err != nil {
		writeError(w, 400, "invalid_package", "Select a valid package")
		return
	}
	if !resellerPackageFits(reseller, pkg.DiskMB, pkg.BandwidthMB) {
		writeError(w, 400, "limit_reached", "Unlimited packages are not available under a limited reseller")
		return
	}
	if reseller.MaxAccounts > 0 && reseller.AccountCount >= reseller.MaxAccounts {
		writeError(w, 409, "limit_reached", "Reseller account limit reached")
		return
	}
	if reseller.MaxDiskMB > 0 && reseller.DiskUsedMB+pkg.DiskMB > reseller.MaxDiskMB {
		writeError(w, 409, "limit_reached", "Reseller disk limit would be exceeded")
		return
	}
	if reseller.MaxBandwidthMB > 0 && reseller.BandwidthUsedMB+pkg.BandwidthMB > reseller.MaxBandwidthMB {
		writeError(w, 409, "limit_reached", "Reseller bandwidth limit would be exceeded")
		return
	}
	if body.IPAddress == "" && len(reseller.IPs) > 0 {
		body.IPAddress = reseller.IPs[0]
	}
	var nodeID int64
	var node store.Node
	if body.NodeID == 0 && len(reseller.IPs) > 0 {
		// The delegated addresses are the panel server's: another one would replace the chosen address.
		_ = s.Store.DB.QueryRow("SELECT id FROM nodes WHERE is_local=1 AND new_accounts=1").Scan(&body.NodeID)
	}
	if body.NodeID == 0 {
		if body.NodeID, _, err = s.defaultAccountNode(); err != nil {
			writeError(w, 409, "node_closed", err.Error())
			return
		}
	}
	if err := s.Store.DB.QueryRow("SELECT id,name,address,is_local,new_accounts FROM nodes WHERE id=? AND status<>'joining'", body.NodeID).Scan(&nodeID, &node.Name, &node.Address, &node.IsLocal, &node.NewAccounts); err != nil {
		writeError(w, 400, "invalid_node", "Select a valid node")
		return
	}
	if !node.NewAccounts {
		writeError(w, 409, "node_closed", nodeClosed(node.Name))
		return
	}
	addr, err := netip.ParseAddr(body.IPAddress)
	if node.IsLocal && (err != nil || !containsString(reseller.IPs, addr.String())) {
		writeError(w, 400, "invalid_ip", "Select an IP delegated to this reseller")
		return
	}
	if !node.IsLocal {
		// The delegated addresses are the panel server's: DNS must name the account's server.
		if addr, err = netip.ParseAddr(node.Address); err != nil || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
			writeError(w, 409, "not_available", "The panel does not know a public address of this server: ask the administrator to create the account")
			return
		}
		body.IPAddress = addr.String()
	}
	if s.reservedAccountName(w, body.Username) {
		return
	}
	// Its own zone here would answer for the name instead of the owner's. No account has the
	// id -1 (0 would own the zones kept after a terminate).
	if taken, err := s.Store.DomainBelongsToOther(-1, body.Domain); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	} else if taken {
		writeError(w, 409, "conflict", "This name is, or is inside, a domain of another account: ask the administrator")
		return
	}
	if reason := s.preHook(r, "pre.account.create", map[string]any{"domain": body.Domain, "username": body.Username, "email": body.Email, "packageId": body.PackageID, "reseller": reseller.Username}); reason != "" {
		writeError(w, 403, "hook_denied", reason)
		return
	}
	home := "/home/" + body.Username
	nameservers := s.zoneNameservers(body.Domain, reseller.Nameserver1, reseller.Nameserver2)
	hash, err := security.HashPassword(body.Password)
	if err != nil {
		writeError(w, 500, "internal_error", "Password hashing failed")
		return
	}
	accountLimitsMu.Lock() // a package change being queued must be in the usage counted below
	defer accountLimitsMu.Unlock()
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
	// Counted again with the reseller's row locked: two requests at once must not both fit.
	var accounts int
	var disk, bandwidth int64
	if err = tx.QueryRow("SELECT id FROM resellers WHERE id=? FOR UPDATE", reseller.ID).Scan(&reseller.ID); err == nil {
		err = tx.QueryRow(resellerUsageSQL, reseller.ID).Scan(&accounts, &disk, &bandwidth)
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if reseller.MaxAccounts > 0 && accounts >= reseller.MaxAccounts || reseller.MaxDiskMB > 0 && disk+pkg.DiskMB > reseller.MaxDiskMB || reseller.MaxBandwidthMB > 0 && bandwidth+pkg.BandwidthMB > reseller.MaxBandwidthMB {
		writeError(w, 409, "limit_reached", "A reseller limit would be exceeded")
		return
	}
	if body.FeatureListID == 0 {
		_ = tx.QueryRow("SELECT COALESCE(feature_list_id,0) FROM packages WHERE id=?", body.PackageID).Scan(&body.FeatureListID)
	}
	if body.FeatureListID == 0 {
		_ = tx.QueryRow("SELECT id FROM feature_lists WHERE name='default'").Scan(&body.FeatureListID)
	}
	res, err = tx.Exec(`INSERT INTO accounts(user_id,package_id,node_id,feature_list_id,reseller_id,domain,username,home_dir,status,ip_address) VALUES (?,?,?,?,?,?,?,?,'pending',?)`,
		userID, body.PackageID, body.NodeID, body.FeatureListID, reseller.ID, body.Domain, body.Username, home, addr.String())
	if err != nil {
		if isUnique(err) {
			writeError(w, 409, "conflict", "Domain or username already exists")
		} else {
			writeError(w, 500, "internal_error", err.Error())
		}
		return
	}
	accountID, _ := res.LastInsertId()
	if _, err := tx.Exec(`INSERT INTO sites(account_id,node_id,domain,type,document_root,php_version,engine,status) VALUES (?,?,?,'main',?,'8.3',?,'pending')`, accountID, body.NodeID, body.Domain, home+"/public_html", s.defaultEngine(body.NodeID)); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	zoneRes, err := tx.Exec(`INSERT INTO dns_zones(account_id,node_id,domain,primary_ns,admin_email,serial,status) VALUES (?,?,?,?,?,1,'pending')`, accountID, body.NodeID, body.Domain, nameservers[0], "hostmaster@"+body.Domain)
	if isUnique(err) { // an administrator's, or kept from a terminated account
		writeError(w, 409, "conflict", "A DNS zone for this domain exists: ask the administrator")
		return
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	zoneID, _ := zoneRes.LastInsertId()
	for _, record := range s.newZoneRecords(body.Domain, addr.String(), nameservers) {
		if _, err := tx.Exec(`INSERT INTO dns_records(zone_id,name,type,content,ttl,priority) VALUES (?,?,?,?,?,?)`, zoneID, record.Name, record.Type, record.Content, record.TTL, record.Priority); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
	}
	if _, err := tx.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.provision','queued',?)`, fmt.Sprintf(`{"accountId":%d,"zoneId":%d}`, accountID, zoneID)); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if err := tx.Commit(); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "reseller.account.create", "account", security.Itoa(accountID), map[string]any{"domain": body.Domain, "reseller": reseller.ID})
	writeJSON(w, 201, map[string]any{"id": accountID, "status": "pending"})
}

// authorizeAccountAction allows an administrator, or the active reseller that owns the
// account and holds the privilege for action. Another reseller's account answers 404, so
// ids leak nothing.
func (s *Server) authorizeAccountAction(w http.ResponseWriter, r *http.Request, accountID int64, action string) bool {
	user := currentUser(r)
	if user == nil {
		writeError(w, 401, "unauthorized", "Sign in required")
		return false
	}
	if user.Role == "admin" {
		return true
	}
	if user.Role != "reseller" {
		writeError(w, 403, "forbidden", "Forbidden")
		return false
	}
	reseller, err := s.resellerByUser(user.ID)
	if err != nil || reseller.Status != "active" {
		writeError(w, 403, "forbidden", "Active reseller profile required")
		return false
	}
	var owner sql.NullInt64
	denied := errAccountNotFound
	if err := s.Store.DB.QueryRow("SELECT reseller_id FROM accounts WHERE id=?", accountID).Scan(&owner); err == nil {
		denied = resellerMayAct(reseller, owner.Int64, action)
	}
	if denied != nil {
		denied.write(w)
		return false
	}
	return true
}

// hasPrivilege reports whether the reseller holds the privilege.
func hasPrivilege(r store.Reseller, key string) bool {
	for _, privilege := range r.Privileges {
		if privilege == key {
			return true
		}
	}
	return false
}

// containsString reports whether value is in values.
func containsString(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}

// listResellers: GET /api/resellers. Every reseller with usage and IPs.
func (s *Server) listResellers(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT r.id,r.user_id,u.username,u.email,r.company,r.status,r.max_accounts,r.max_disk_mb,r.max_bandwidth_mb,r.nameserver1,r.nameserver2,r.privileges
		FROM resellers r JOIN users u ON u.id=r.user_id ORDER BY r.id`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []store.Reseller{}
	for rows.Next() {
		r := store.Reseller{IPs: []string{}}
		var raw []byte
		if rows.Scan(&r.ID, &r.UserID, &r.Username, &r.Email, &r.Company, &r.Status, &r.MaxAccounts, &r.MaxDiskMB, &r.MaxBandwidthMB, &r.Nameserver1, &r.Nameserver2, &raw) == nil {
			_ = json.Unmarshal(raw, &r.Privileges)
			if err := s.Store.DB.QueryRow(resellerUsageSQL, r.ID).Scan(&r.AccountCount, &r.DiskUsedMB, &r.BandwidthUsedMB); err != nil {
				writeError(w, 500, "internal_error", "Reseller usage: "+err.Error()) // not "0 used"
				return
			}
			rowsIP, _ := s.Store.DB.Query("SELECT ip_address FROM reseller_ips WHERE reseller_id=? ORDER BY ip_address", r.ID)
			if rowsIP != nil {
				for rowsIP.Next() {
					var ip string
					if rowsIP.Scan(&ip) == nil {
						r.IPs = append(r.IPs, ip)
					}
				}
				rowsIP.Close()
			}
			items = append(items, r)
		}
	}
	writeJSON(w, 200, map[string]any{"items": items, "privileges": resellerPrivileges})
}

// createReseller: POST /api/resellers. Creates the panel user and the reseller profile
// with its IPs in one transaction.
func (s *Server) createReseller(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		Username, Email, Password, Company, Nameserver1, Nameserver2 string
		MaxAccounts                                                  int
		MaxDiskMB, MaxBandwidthMB                                    int64
		Privileges                                                   []string
		IPs                                                          []string
	}
	if !decode(w, r, &body) {
		return
	}
	body.Username = strings.ToLower(strings.TrimSpace(body.Username))
	body.Email = strings.TrimSpace(body.Email)
	if body.Username == "" || body.Email == "" || !security.StrongPassword(body.Password, body.Username, "") {
		writeError(w, 400, "validation_failed", "Username, email and strong password are required")
		return
	}
	if len(body.Privileges) == 0 {
		body.Privileges = defaultPrivileges()
	}
	for _, privilege := range body.Privileges {
		if !containsString(resellerPrivileges, privilege) {
			writeError(w, 400, "validation_failed", "Unknown privilege "+privilege)
			return
		}
	}
	if body.Nameserver1 != "" && !dnsDomainRE.MatchString(strings.TrimSuffix(strings.ToLower(body.Nameserver1), ".")) {
		writeError(w, 400, "validation_failed", "Invalid nameserver1")
		return
	}
	if body.Nameserver2 != "" && !dnsDomainRE.MatchString(strings.TrimSuffix(strings.ToLower(body.Nameserver2), ".")) {
		writeError(w, 400, "validation_failed", "Invalid nameserver2")
		return
	}
	hash, err := security.HashPassword(body.Password)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	privileges, _ := json.Marshal(body.Privileges)
	tx, err := s.Store.DB.Begin()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,?,'reseller','active')`, body.Username, body.Email, hash)
	if err != nil {
		if isUnique(err) {
			writeError(w, 409, "conflict", "Username or email exists")
		} else {
			writeError(w, 500, "internal_error", err.Error())
		}
		return
	}
	userID, _ := res.LastInsertId()
	res, err = tx.Exec(`INSERT INTO resellers(user_id,company,status,max_accounts,max_disk_mb,max_bandwidth_mb,nameserver1,nameserver2,privileges) VALUES (?,?,'active',?,?,?,?,?,?)`,
		userID, body.Company, body.MaxAccounts, body.MaxDiskMB, body.MaxBandwidthMB, body.Nameserver1, body.Nameserver2, privileges)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	resellerID, _ := res.LastInsertId()
	for _, rawIP := range body.IPs {
		addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil {
			writeError(w, 400, "validation_failed", "Invalid IP "+rawIP)
			return
		}
		if denied := s.reservedIP(addr.String()); denied != nil {
			denied.write(w)
			return
		}
		if _, err := tx.Exec("INSERT INTO reseller_ips(reseller_id,ip_address) VALUES (?,?)", resellerID, addr.String()); err != nil {
			writeError(w, 409, "conflict", "Duplicate IP "+rawIP)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "reseller.create", "reseller", security.Itoa(resellerID), map[string]any{"username": body.Username})
	writeJSON(w, 201, map[string]any{"id": resellerID, "userId": userID})
}

// updateReseller: PATCH /api/resellers/{id}. Only fields that are sent non-empty change.
func (s *Server) updateReseller(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid reseller")
		return
	}
	var body struct {
		Status, Company, Nameserver1, Nameserver2 string
		MaxAccounts, MaxDiskMB, MaxBandwidthMB    *int64 // nil: not sent; 0: no limit
		Privileges                                []string
	}
	if !decode(w, r, &body) {
		return
	}
	for _, limit := range []*int64{body.MaxAccounts, body.MaxDiskMB, body.MaxBandwidthMB} {
		if limit != nil && *limit < 0 {
			writeError(w, 400, "validation_failed", "A limit cannot be negative (0 is no limit)")
			return
		}
	}
	if body.Status != "" && body.Status != "active" && body.Status != "disabled" {
		writeError(w, 400, "validation_failed", "Status must be active or disabled")
		return
	}
	if body.Nameserver1 != "" && !dnsDomainRE.MatchString(strings.TrimSuffix(strings.ToLower(body.Nameserver1), ".")) {
		writeError(w, 400, "validation_failed", "Invalid nameserver1")
		return
	}
	if body.Nameserver2 != "" && !dnsDomainRE.MatchString(strings.TrimSuffix(strings.ToLower(body.Nameserver2), ".")) {
		writeError(w, 400, "validation_failed", "Invalid nameserver2")
		return
	}
	for _, privilege := range body.Privileges {
		if !containsString(resellerPrivileges, privilege) {
			writeError(w, 400, "validation_failed", "Unknown privilege "+privilege)
			return
		}
	}
	if body.Status != "" {
		if _, err := s.Store.DB.Exec("UPDATE resellers SET status=? WHERE id=?", body.Status, id); err != nil {
			writeError(w, 500, "internal_error", "The status was not changed: "+err.Error())
			return
		}
	}
	if body.Status == "disabled" {
		// With the customers' panels it opened, as a sign-out does.
		_, err := s.Store.DB.Exec(`DELETE FROM sessions WHERE user_id=(SELECT user_id FROM resellers WHERE id=?)
			OR parent_hash IN (SELECT token_hash FROM (SELECT s.token_hash FROM sessions s JOIN resellers r ON r.user_id=s.user_id WHERE r.id=?) own)`, id, id)
		if err != nil {
			writeError(w, 500, "internal_error", "Disabled, but the open sessions were not ended: "+err.Error())
			return
		}
	}
	if body.Company != "" {
		_, _ = s.Store.DB.Exec("UPDATE resellers SET company=? WHERE id=?", body.Company, id)
	}
	if body.Nameserver1 != "" {
		_, _ = s.Store.DB.Exec("UPDATE resellers SET nameserver1=? WHERE id=?", strings.TrimSuffix(body.Nameserver1, "."), id)
	}
	if body.Nameserver2 != "" {
		_, _ = s.Store.DB.Exec("UPDATE resellers SET nameserver2=? WHERE id=?", strings.TrimSuffix(body.Nameserver2, "."), id)
	}
	if body.MaxAccounts != nil {
		_, _ = s.Store.DB.Exec("UPDATE resellers SET max_accounts=? WHERE id=?", body.MaxAccounts, id)
	}
	if body.MaxDiskMB != nil {
		_, _ = s.Store.DB.Exec("UPDATE resellers SET max_disk_mb=? WHERE id=?", body.MaxDiskMB, id)
	}
	if body.MaxBandwidthMB != nil {
		_, _ = s.Store.DB.Exec("UPDATE resellers SET max_bandwidth_mb=? WHERE id=?", body.MaxBandwidthMB, id)
	}
	if len(body.Privileges) > 0 {
		raw, _ := json.Marshal(body.Privileges)
		_, _ = s.Store.DB.Exec("UPDATE resellers SET privileges=? WHERE id=?", raw, id)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// addResellerIP: POST /api/resellers/{id}/ips. Delegates one IP address.
func (s *Server) addResellerIP(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid reseller")
		return
	}
	var body struct{ IPAddress, Note string }
	if !decode(w, r, &body) {
		return
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(body.IPAddress))
	if err != nil {
		writeError(w, 400, "validation_failed", "Invalid IP")
		return
	}
	if denied := s.reservedIP(addr.String()); denied != nil {
		denied.write(w)
		return
	}
	if _, err := s.Store.DB.Exec("INSERT INTO reseller_ips(reseller_id,ip_address,note) VALUES (?,?,?)", id, addr.String(), body.Note); err != nil {
		writeError(w, 409, "conflict", "IP already delegated")
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true})
}

// deleteResellerIP: DELETE /api/reseller-ips/{id}.
func (s *Server) deleteResellerIP(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid IP")
		return
	}
	_, _ = s.Store.DB.Exec("DELETE FROM reseller_ips WHERE id=?", id)
	writeJSON(w, 200, map[string]any{"ok": true})
}
