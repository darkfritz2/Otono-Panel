package api

// Changes to hosting accounts, one or many at once: package, owner, IP address, suspend and
// unsuspend. The single actions (handlers.go, account_admin.go) and POST /api/accounts/bulk
// share the checks and the writes below, so a batch can do nothing a single action may not.

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

const (
	// bulkAccountsMax accounts per request (also in web/bulk-accounts.js).
	bulkAccountsMax = 100
	// bulkTimeBudget: blocking webhooks may take seconds per account. Past it the accounts left
	// are skipped, so the caller gets an answer.
	bulkTimeBudget = 3 * time.Minute
)

// accountLimitsMu makes "fits the reseller's limits" and the write that uses the room one step:
// two requests at once must not both take the last of it. Only otonod writes these rows.
var accountLimitsMu sync.Mutex

// resellerUsageSQL: accounts, disk and bandwidth a reseller uses. A package change that is still
// queued counts with the larger of both packages, so its room cannot be given away meanwhile.
// A terminated account counts too: its row only stays while its cleanup left something on the
// server, and is gone once terminating it again finishes.
const resellerUsageSQL = `SELECT COUNT(*),COALESCE(SUM(GREATEST(p.disk_mb,COALESCE(q.disk_mb,0))),0),COALESCE(SUM(GREATEST(p.bandwidth_mb,COALESCE(q.bandwidth_mb,0))),0)
	FROM accounts a JOIN packages p ON p.id=a.package_id
	LEFT JOIN (SELECT CAST(JSON_VALUE(j.payload,'$.accountId') AS UNSIGNED) AS account_id,MAX(n.disk_mb) AS disk_mb,MAX(n.bandwidth_mb) AS bandwidth_mb
		FROM jobs j JOIN packages n ON n.id=CAST(JSON_VALUE(j.payload,'$.packageId') AS UNSIGNED)
		WHERE j.type='account.package' AND j.status IN ('queued','running') GROUP BY 1) q ON q.account_id=a.id
	WHERE a.reseller_id=?`

// actionError is a refusal: the HTTP status and error code of a single action, and the reason
// shown for one account of a batch.
type actionError struct {
	Status        int
	Code, Message string
}

func (e *actionError) write(w http.ResponseWriter) { writeError(w, e.Status, e.Code, e.Message) }

// internalError keeps the database's own words in the log: a reseller sees these refusals too.
func internalError(err error) *actionError {
	log.Printf("account action: %v", err)
	return &actionError{500, "internal_error", "The server could not do this; the reason is in the panel's log"}
}

// bulkRunning holds the users with a batch that is still running. Blocking webhooks can make one
// take minutes, so a user gets one at a time.
var bulkRunning sync.Map

// accountRow is what the checks need to know of one account.
type accountRow struct {
	ID                                  int64
	Username, Home, Domain, Status, IP  string
	PreventUnsuspend                    bool
	ResellerID, PackageID, PackageOwner int64 // resellers: 0 is the administrator
	NodeID                              int64
	Package, Reseller                   string
	DiskMB, BandwidthMB                 int64 // of the package
	PendingPackages, PendingIPs         int   // changes still queued or running
	Bulk                                bool  // noted in the audit log
}

func (s *Server) loadAccountRow(id int64) (*accountRow, *actionError) {
	const pending = `(SELECT COUNT(*) FROM jobs j WHERE j.status IN ('queued','running') AND j.type='%s' AND JSON_VALUE(j.payload,'$.accountId')=a.id)`
	a := &accountRow{ID: id}
	err := s.Store.DB.QueryRow(`SELECT a.username,a.home_dir,a.domain,a.status,a.ip_address,a.prevent_unsuspend,COALESCE(a.reseller_id,0),a.package_id,a.node_id,
		COALESCE(p.reseller_id,0),p.name,COALESCE(NULLIF(r.company,''),u.username,''),p.disk_mb,p.bandwidth_mb,`+fmt.Sprintf(pending, "account.package")+`,`+fmt.Sprintf(pending, "account.ip")+`
		FROM accounts a JOIN packages p ON p.id=a.package_id LEFT JOIN resellers r ON r.id=a.reseller_id LEFT JOIN users u ON u.id=r.user_id WHERE a.id=?`, id).Scan(
		&a.Username, &a.Home, &a.Domain, &a.Status, &a.IP, &a.PreventUnsuspend, &a.ResellerID, &a.PackageID, &a.NodeID,
		&a.PackageOwner, &a.Package, &a.Reseller, &a.DiskMB, &a.BandwidthMB, &a.PendingPackages, &a.PendingIPs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errAccountNotFound
	}
	if err != nil {
		return nil, internalError(err)
	}
	return a, nil
}

// ---- checks: no database, so a batch can keep its running totals in the reseller it passes ----

var (
	// errAccountNotFound answers a missing account and another reseller's account alike.
	errAccountNotFound = &actionError{404, "not_found", "Account not found"}
	errPackageNotFound = &actionError{400, "invalid_package", "Package not found"}
)

// resellerMayAct: the account is the reseller's own and it holds the privilege of the action.
func resellerMayAct(reseller store.Reseller, owner int64, action string) *actionError {
	if owner == 0 || owner != reseller.ID {
		return errAccountNotFound
	}
	required := map[string]string{"suspend": "suspend_accounts", "unsuspend": "suspend_accounts", "terminate": "terminate_accounts", "change_package": "create_accounts", "change_quota": "create_accounts", "change_ip": "create_accounts", "force_password": "suspend_accounts"}[action]
	if required == "" {
		return &actionError{403, "forbidden", "Unknown action"}
	}
	if !hasPrivilege(reseller, required) {
		return &actionError{403, "forbidden", required + " privilege required"}
	}
	return nil
}

// accountStateDenied: an action already runs on the account, or its status does not allow this one.
func accountStateDenied(a *accountRow, action string) *actionError {
	conflict := func(message string) *actionError { return &actionError{409, "conflict", message} }
	switch {
	case (a.Status == "terminated" && action != "terminate") || a.Status == "terminating" || a.Status == "suspending" || a.Status == "unsuspending" || a.Status == "transferring":
		return conflict("Account operation is already in progress or terminated")
	case action == "unsuspend" && a.Status != "suspended":
		return conflict("Account is not suspended")
	case action == "unsuspend" && a.PreventUnsuspend:
		return conflict("Unsuspend protection is enabled")
	case action == "suspend" && a.Status == "suspended":
		return conflict("Account is already suspended")
	}
	return nil
}

// resellerSizeDenied: the disk or bandwidth budget does not hold after adding these sizes.
func resellerSizeDenied(reseller store.Reseller, addDisk, addBandwidth int64) *actionError {
	if reseller.MaxDiskMB > 0 && reseller.DiskUsedMB+addDisk > reseller.MaxDiskMB {
		return &actionError{409, "limit_reached", "Reseller disk limit would be exceeded"}
	}
	if reseller.MaxBandwidthMB > 0 && reseller.BandwidthUsedMB+addBandwidth > reseller.MaxBandwidthMB {
		return &actionError{409, "limit_reached", "Reseller bandwidth limit would be exceeded"}
	}
	return nil
}

// resellerPackageDenied: a reseller may give its account this package, a shared one or its own.
func resellerPackageDenied(reseller store.Reseller, a *accountRow, pkg store.Package) *actionError {
	if pkg.ResellerID != 0 && pkg.ResellerID != reseller.ID {
		return errPackageNotFound
	}
	if !resellerPackageFits(reseller, pkg.DiskMB, pkg.BandwidthMB) {
		return &actionError{400, "limit_reached", "Unlimited packages are not available under a limited reseller"}
	}
	return resellerSizeDenied(reseller, pkg.DiskMB-a.DiskMB, pkg.BandwidthMB-a.BandwidthMB)
}

// resellerIPDenied: a reseller gives out only the addresses delegated to it.
func resellerIPDenied(reseller store.Reseller, ip string) *actionError {
	if !containsString(reseller.IPs, ip) {
		return &actionError{400, "invalid_ip", "Select an IP delegated to this reseller"}
	}
	return nil
}

// ownerChangeDenied: whether the account may go to reseller, or to the administrator (nil).
func ownerChangeDenied(a *accountRow, reseller *store.Reseller) *actionError {
	if a.PendingPackages > 0 || a.PendingIPs > 0 {
		// The checks below would judge a package or an address the account is about to lose.
		return &actionError{409, "conflict", "A package or IP change of this account is still running; try again in a moment"}
	}
	if reseller == nil {
		if a.PackageOwner != 0 {
			return &actionError{409, "conflict", "The account's package belongs to a reseller; change the package first"}
		}
		return nil
	}
	if a.PackageOwner != 0 && a.PackageOwner != reseller.ID {
		return &actionError{409, "conflict", "The account's package belongs to another reseller; change the package first"}
	}
	if !resellerPackageFits(*reseller, a.DiskMB, a.BandwidthMB) {
		return &actionError{409, "limit_reached", "Unlimited packages are not available under a limited reseller"}
	}
	if reseller.MaxAccounts > 0 && reseller.AccountCount >= reseller.MaxAccounts {
		return &actionError{409, "limit_reached", "Reseller account limit reached"}
	}
	if denied := resellerSizeDenied(*reseller, a.DiskMB, a.BandwidthMB); denied != nil {
		return denied
	}
	if !containsString(reseller.IPs, a.IP) {
		return &actionError{409, "invalid_ip", "The account's IP " + a.IP + " is reserved or not delegated to this reseller; delegate it or change the account IP first"}
	}
	return nil
}

// parseAccountIP returns the address in its usual form.
func parseAccountIP(value string) (string, *actionError) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return "", &actionError{400, "validation_failed", "Invalid IP address"}
	}
	// shortcut: accounts are IPv4-only (A records, single nginx listen); add AAAA and dual listen before allowing v6.
	if !addr.Is4() {
		return "", &actionError{400, "validation_failed", "Account IPs must be IPv4 for now"}
	}
	return addr.String(), nil
}

// ---- what the checks compare with ----

func (s *Server) packageByID(id int64) (store.Package, *actionError) {
	var p store.Package
	err := s.Store.DB.QueryRow("SELECT id,name,disk_mb,bandwidth_mb,COALESCE(reseller_id,0) FROM packages WHERE id=?", id).Scan(&p.ID, &p.Name, &p.DiskMB, &p.BandwidthMB, &p.ResellerID)
	if errors.Is(err, sql.ErrNoRows) {
		return p, errPackageNotFound
	}
	if err != nil {
		return p, internalError(err)
	}
	return p, nil
}

func (s *Server) resellerByID(id int64) (store.Reseller, *actionError) {
	var userID int64
	err := s.Store.DB.QueryRow("SELECT user_id FROM resellers WHERE id=?", id).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return store.Reseller{}, &actionError{404, "not_found", "Reseller not found"}
	}
	if err != nil {
		return store.Reseller{}, internalError(err)
	}
	reseller, err := s.resellerByUser(userID)
	if err != nil {
		return reseller, internalError(err)
	}
	return reseller, nil
}

// newOwner loads the reseller that is to get accounts; nil for 0, the administrator.
func (s *Server) newOwner(id int64) (*store.Reseller, *actionError) {
	if id == 0 {
		return nil, nil
	}
	reseller, denied := s.resellerByID(id)
	if denied != nil {
		return nil, denied
	}
	if reseller.Status != "active" {
		return nil, &actionError{409, "conflict", "Reseller is not active"}
	}
	return &reseller, nil
}

// resellerPackagePending: one package change, or one batch of them, at a time per reseller.
func (s *Server) resellerPackagePending(resellerID int64) *actionError {
	var pending int
	if err := s.Store.DB.QueryRow(`SELECT COUNT(*) FROM jobs j JOIN accounts a ON a.id=JSON_VALUE(j.payload,'$.accountId') WHERE j.type='account.package' AND j.status IN ('queued','running') AND a.reseller_id=?`, resellerID).Scan(&pending); err != nil {
		return internalError(err)
	}
	if pending > 0 {
		return &actionError{409, "conflict", "Another package change is still running; try again in a moment"}
	}
	return nil
}

// retryPackageDenied: a failed package change no longer counts in the reseller's usage, so its
// room may be gone by the time an administrator retries it. The caller holds accountLimitsMu.
func (s *Server) retryPackageDenied(jobID int64) *actionError {
	var accountID, packageID int64
	if err := s.Store.DB.QueryRow("SELECT COALESCE(JSON_VALUE(payload,'$.accountId'),0),COALESCE(JSON_VALUE(payload,'$.packageId'),0) FROM jobs WHERE id=?", jobID).Scan(&accountID, &packageID); err != nil {
		return internalError(err)
	}
	a, denied := s.loadAccountRow(accountID)
	if denied != nil || a.ResellerID == 0 {
		return denied
	}
	pkg, denied := s.packageByID(packageID)
	if denied != nil {
		return denied
	}
	reseller, denied := s.resellerByID(a.ResellerID)
	if denied != nil {
		return denied
	}
	return resellerPackageDenied(reseller, a, pkg)
}

// ---- writes: the caller has done the checks ----

func (s *Server) auditAccount(r *http.Request, a *accountRow, action string, detail map[string]any) {
	if a.Bulk {
		detail["bulk"] = true
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, action, "account", security.Itoa(a.ID), detail)
}

// setAccountState asks the blocking webhooks and queues a suspend, unsuspend or terminate.
// options are the extra job fields of a terminate. It returns the status the account has now.
func (s *Server) setAccountState(r *http.Request, a *accountRow, action, reason string, prevent bool, options map[string]any, backupFirst bool) (string, *actionError) {
	pending := map[string]string{"suspend": "suspending", "unsuspend": "unsuspending", "terminate": "terminating"}[action]
	if refused := s.preHook(r, "pre.account."+action, map[string]any{"accountId": a.ID, "domain": a.Domain, "username": a.Username, "reason": reason}); refused != "" {
		return "", &actionError{403, "hook_denied", refused}
	}
	// status=?: another request may have started an action while the webhooks were asked.
	res, err := s.Store.DB.Exec(`UPDATE accounts SET status=?, suspend_reason=?, prevent_unsuspend=?, updated_at=UTC_TIMESTAMP(3) WHERE id=? AND status=?`,
		pending, reason, prevent, a.ID, a.Status)
	if err != nil {
		return "", internalError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", &actionError{409, "conflict", "Account operation is already in progress or terminated"}
	}
	job := map[string]any{"accountId": a.ID, "username": a.Username, "homeDir": a.Home, "domain": a.Domain, "previousStatus": a.Status}
	detail := map[string]any{"reason": reason}
	for key, value := range options {
		job[key], detail[key] = value, value
	}
	if action == "terminate" {
		detail["backupFirst"] = backupFirst
	}
	if err := s.queueAccountJob("account."+action, a.ID, job, backupFirst); err != nil {
		_, _ = s.Store.DB.Exec("UPDATE accounts SET status=? WHERE id=?", a.Status, a.ID)
		return "", internalError(err)
	}
	s.auditAccount(r, a, "account."+action, detail)
	return pending, nil
}

func (s *Server) queuePackageChange(r *http.Request, a *accountRow, pkg store.Package) *actionError {
	if err := s.queueAccountJob("account.package", a.ID, map[string]any{"accountId": a.ID, "packageId": pkg.ID}, false); err != nil {
		return internalError(err)
	}
	s.auditAccount(r, a, "account.package.change", map[string]any{"package": pkg.Name})
	return nil
}

func (s *Server) queueIPChange(r *http.Request, a *accountRow, ip string) *actionError {
	if err := s.queueAccountJob("account.ip", a.ID, map[string]any{"accountId": a.ID, "ipAddress": ip}, false); err != nil {
		return internalError(err)
	}
	s.auditAccount(r, a, "account.ip.change", map[string]any{"ip": ip})
	return nil
}

// setAccountOwner only changes ownership in the panel database; it is done at once.
func (s *Server) setAccountOwner(r *http.Request, a *accountRow, resellerID int64) *actionError {
	if _, err := s.Store.DB.Exec("UPDATE accounts SET reseller_id=? WHERE id=?", nullID(resellerID), a.ID); err != nil {
		return internalError(err)
	}
	s.auditAccount(r, a, "account.owner.change", map[string]any{"username": a.Username, "from": a.ResellerID, "to": resellerID})
	return nil
}

// ---- many accounts at once ----

// bulkRequest is the body of POST /api/accounts/bulk.
type bulkRequest struct {
	IDs              []int64
	Action           string
	Reason           string // suspend
	PreventUnsuspend bool   // suspend
	PackageID        int64
	ResellerID       *int64 // 0: the administrator
	IPAddress        string
	DryRun           bool // only say what would happen
}

// invalid checks and tidies the request. Terminate is not an action here on purpose: it is
// confirmed per account, by typing the domain.
func (b *bulkRequest) invalid() *actionError {
	bad := func(message string) *actionError { return &actionError{400, "validation_failed", message} }
	switch b.Action {
	case "suspend":
		if utf8.RuneCountInString(b.Reason) > 500 { // accounts.suspend_reason
			return bad("The reason can have up to 500 characters")
		}
	case "unsuspend":
		b.Reason, b.PreventUnsuspend = "", false
	case "change_package":
	case "change_owner":
		if b.ResellerID == nil || *b.ResellerID < 0 {
			return bad("Choose the new owner")
		}
	case "change_ip":
		ip, denied := parseAccountIP(b.IPAddress)
		if denied != nil {
			return denied
		}
		b.IPAddress = ip
	default:
		return &actionError{400, "invalid_action", "This action is not available for many accounts at once"}
	}
	if len(b.IDs) == 0 {
		return bad("Select at least one account")
	}
	if len(b.IDs) > bulkAccountsMax {
		return bad(fmt.Sprintf("Up to %d accounts at once; %d are selected", bulkAccountsMax, len(b.IDs)))
	}
	seen := map[int64]bool{}
	unique := []int64{}
	for _, id := range b.IDs {
		if id <= 0 {
			return bad("Invalid account")
		}
		if !seen[id] {
			seen[id] = true
			unique = append(unique, id)
		}
	}
	b.IDs = unique
	return nil
}

// bulkPlan decides for each account of a batch. The usage of reseller and owner grows with each
// account it lets through, so their limits hold for the batch as a whole.
type bulkPlan struct {
	bulkRequest
	reseller *store.Reseller // who asks; nil: an administrator
	pkg      store.Package   // change_package
	owner    *store.Reseller // change_owner; nil: the administrator
	limitsOf func(resellerID int64) (store.Reseller, *actionError)
	notOn    func(nodeID int64, ip string) string // change_ip: addressNotOn
	limits   map[int64]*store.Reseller            // what limitsOf gave, with the usage this batch adds
}

// warning says what the change does that nothing stops: an address the account's server does not
// have, and a limit of the account's reseller.
func (p *bulkPlan) warning(a *accountRow) string {
	text := p.limitWarning(a)
	if p.Action == "change_ip" && p.notOn != nil {
		if missing := p.notOn(a.NodeID, p.IPAddress); missing != "" && text != "" {
			text += ". " + missing
		} else if missing != "" {
			text = missing
		}
	}
	return text
}

// limitWarning tells an administrator, whom no limit stops, what the change does to the account's
// reseller.
func (p *bulkPlan) limitWarning(a *accountRow) string {
	if p.reseller != nil || p.limitsOf == nil || a.ResellerID == 0 || p.Action != "change_package" && p.Action != "change_ip" {
		return ""
	}
	if p.limits == nil {
		p.limits = map[int64]*store.Reseller{}
	}
	reseller := p.limits[a.ResellerID]
	if reseller == nil {
		loaded, denied := p.limitsOf(a.ResellerID)
		if denied != nil {
			return "The limits of the account's reseller could not be read"
		}
		reseller = &loaded
		p.limits[a.ResellerID] = reseller
	}
	if p.Action == "change_ip" {
		if resellerIPDenied(*reseller, p.IPAddress) != nil {
			return "This IP address is not delegated to the account's reseller"
		}
		return ""
	}
	if p.pkg.ResellerID != 0 && p.pkg.ResellerID != reseller.ID {
		return "This package belongs to another reseller"
	}
	denied := resellerPackageDenied(*reseller, a, p.pkg)
	reseller.DiskUsedMB += max(0, p.pkg.DiskMB-a.DiskMB)
	reseller.BandwidthUsedMB += max(0, p.pkg.BandwidthMB-a.BandwidthMB)
	if denied != nil {
		return denied.Message
	}
	return ""
}

// check says why the account is skipped, or nil.
func (p *bulkPlan) check(a *accountRow) *actionError {
	if p.reseller != nil {
		if denied := resellerMayAct(*p.reseller, a.ResellerID, p.Action); denied != nil {
			return denied
		}
	}
	if p.Action == "change_owner" {
		if a.Status == "terminated" {
			return errAccountNotFound
		}
		if a.ResellerID == *p.ResellerID {
			return &actionError{409, "conflict", "The account already belongs to this owner"}
		}
		if denied := ownerChangeDenied(a, p.owner); denied != nil {
			return denied
		}
		if p.owner != nil {
			p.owner.AccountCount++
			p.owner.DiskUsedMB += a.DiskMB
			p.owner.BandwidthUsedMB += a.BandwidthMB
		}
		return nil
	}
	if denied := accountStateDenied(a, p.Action); denied != nil {
		return denied
	}
	switch p.Action {
	case "change_package":
		if a.PackageID == p.pkg.ID && a.PendingPackages == 0 {
			return &actionError{409, "conflict", "The account already has this package"}
		}
		if p.reseller != nil {
			if denied := resellerPackageDenied(*p.reseller, a, p.pkg); denied != nil {
				return denied
			}
			// Only what grows: a smaller package frees its room when its job is done, not before.
			p.reseller.DiskUsedMB += max(0, p.pkg.DiskMB-a.DiskMB)
			p.reseller.BandwidthUsedMB += max(0, p.pkg.BandwidthMB-a.BandwidthMB)
		}
	case "change_ip":
		if a.IP == p.IPAddress && a.PendingIPs == 0 {
			return &actionError{409, "conflict", "The account already has this IP address"}
		}
		if p.reseller != nil {
			return resellerIPDenied(*p.reseller, p.IPAddress)
		}
	}
	return nil
}

// describe returns what the account has now and what it gets.
func (p *bulkPlan) describe(a *accountRow) (from, to string) {
	switch p.Action {
	case "change_package":
		return a.Package, p.pkg.Name
	case "change_ip":
		return a.IP, p.IPAddress
	case "change_owner":
		from, to = "Administrator", "Administrator"
		if a.ResellerID != 0 {
			from = a.Reseller
		}
		if p.owner != nil {
			if to = p.owner.Company; to == "" {
				to = p.owner.Username
			}
		}
		return from, to
	case "suspend":
		return a.Status, "suspended"
	}
	return a.Status, "active"
}

// bulkResult is the outcome for one account: ready (dry run), done, queued or skipped.
type bulkResult struct {
	ID      int64  `json:"id"`
	Domain  string `json:"domain"`
	From    string `json:"from"`
	To      string `json:"to"`
	Result  string `json:"result"`
	Message string `json:"message"` // why it was skipped, or a warning
}

// run handles every account on its own: one that is refused or fails does not stop the rest.
func (p *bulkPlan) run(load func(int64) (*accountRow, *actionError), apply func(*accountRow) *actionError) []bulkResult {
	results := make([]bulkResult, 0, len(p.IDs))
	stop := time.Now().Add(bulkTimeBudget)
	for _, id := range p.IDs {
		result := bulkResult{ID: id}
		if denied := p.one(id, &result, stop, load, apply); denied != nil {
			result.Result, result.Message = "skipped", denied.Message
			if denied.Status == 500 {
				log.Printf("bulk %s: account %d: %s", p.Action, id, denied.Message)
				result.Message = "Something went wrong on the server; try this account again"
			}
		}
		results = append(results, result)
	}
	return results
}

func (p *bulkPlan) one(id int64, result *bulkResult, stop time.Time, load func(int64) (*accountRow, *actionError), apply func(*accountRow) *actionError) *actionError {
	if time.Now().After(stop) {
		return &actionError{503, "timeout", "Not done: the accounts before it took too long. Run it again for this account"}
	}
	a, denied := load(id)
	if denied != nil {
		return denied
	}
	if p.reseller == nil || a.ResellerID == p.reseller.ID { // another reseller's account looks like a missing one
		result.Domain = a.Domain
		result.From, result.To = p.describe(a)
	}
	if denied := p.check(a); denied != nil {
		return denied
	}
	result.Message = p.warning(a)
	if p.DryRun {
		result.Result = "ready"
		return nil
	}
	a.Bulk = true
	result.Result = "queued"
	if p.Action == "change_owner" {
		result.Result = "done"
	}
	return apply(a)
}

// bulkAccounts: POST /api/accounts/bulk {ids, action, ..., dryRun}. The single actions for up to
// bulkAccountsMax accounts, for an administrator or a reseller on its own accounts. The answer
// has one result per account.
func (s *Server) bulkAccounts(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		writeError(w, 401, "unauthorized", "Sign in required")
		return
	}
	if user.Role != "admin" && user.Role != "reseller" {
		writeError(w, 403, "forbidden", "Forbidden")
		return
	}
	var body bulkRequest
	if !decode(w, r, &body) {
		return
	}
	if body.Action == "change_owner" && !requireAdmin(w, r) {
		return
	}
	if denied := body.invalid(); denied != nil {
		denied.write(w)
		return
	}
	if !body.DryRun {
		if _, busy := bulkRunning.LoadOrStore(user.ID, true); busy {
			writeError(w, 409, "conflict", "Your last change of many accounts is still running; try again when it is done")
			return
		}
		defer bulkRunning.Delete(user.ID)
	}
	if body.Action == "change_package" || body.Action == "change_owner" {
		accountLimitsMu.Lock()
		defer accountLimitsMu.Unlock()
	}
	plan := &bulkPlan{bulkRequest: body, limitsOf: s.resellerByID, notOn: s.addressNotOn(user.Role == "admin")}
	if user.Role == "reseller" {
		reseller, err := s.resellerByUser(user.ID)
		if err != nil || reseller.Status != "active" {
			writeError(w, 403, "forbidden", "Active reseller profile required")
			return
		}
		plan.reseller = &reseller
	}
	var denied *actionError
	switch body.Action {
	case "change_package":
		plan.pkg, denied = s.packageByID(body.PackageID)
		if denied == nil && plan.reseller != nil {
			// Refused as a whole: a result would name the other reseller's package.
			if plan.pkg.ResellerID != 0 && plan.pkg.ResellerID != plan.reseller.ID {
				denied = errPackageNotFound
			} else {
				denied = s.resellerPackagePending(plan.reseller.ID)
			}
		}
	case "change_owner":
		plan.owner, denied = s.newOwner(*body.ResellerID)
	case "change_ip":
		denied = s.reservedIP(body.IPAddress)
	}
	if denied != nil {
		denied.write(w)
		return
	}
	extendWriteDeadline(w, bulkTimeBudget+2*time.Minute)
	results := plan.run(s.loadAccountRow, func(a *accountRow) *actionError {
		switch body.Action {
		case "change_package":
			return s.queuePackageChange(r, a, plan.pkg)
		case "change_owner":
			return s.setAccountOwner(r, a, *body.ResellerID)
		case "change_ip":
			return s.queueIPChange(r, a, body.IPAddress)
		}
		_, denied := s.setAccountState(r, a, body.Action, body.Reason, body.PreventUnsuspend, nil, false)
		return denied
	})
	writeJSON(w, 200, map[string]any{"items": results})
}
