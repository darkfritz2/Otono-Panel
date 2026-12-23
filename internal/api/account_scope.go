package api

// Authorization helpers for handlers that serve both the administrator panel and the account
// panel, and the package limit checks.

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// accountScope authorizes a hosting-feature request shared by the administrator and account panels
// routes. Administrators get scope 0 (every account); account owners and their
// sub-users get their own account id, and only when the feature is enabled. A reseller gets the
// account it names, when it may manage it (resellerScope).
func (s *Server) accountScope(w http.ResponseWriter, r *http.Request, feature string) (int64, bool) {
	u := currentUser(r)
	if u == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Sign in required")
		return 0, false
	}
	switch u.Role {
	case "admin":
		return 0, true
	case "account", "reseller":
		return s.requireAccountFeature(w, r, feature)
	}
	writeError(w, http.StatusForbidden, "forbidden", "This operation is not available to your role")
	return 0, false
}

// resellerFeaturePrivileges: the account features a reseller may use on its customers' accounts,
// and the privilege each needs. Any other feature is refused.
var resellerFeaturePrivileges = map[string]string{
	"zone_editor":          "manage_dns",
	"advanced_zone_editor": "manage_dns",
	"ssl_certificates":     "manage_ssl",
	"backup_manager":       "manage_backups",
}

// resellerScope returns the account named by ?accountId= when the signed-in reseller owns it and
// holds the privilege of the feature. The handler then works on that one account, as for its
// owner; the scope is never 0 (every account). The account's feature list is not asked: the
// administrator's privilege decides.
func (s *Server) resellerScope(w http.ResponseWriter, r *http.Request, feature string) (int64, bool) {
	privilege := resellerFeaturePrivileges[feature]
	if privilege == "" {
		writeError(w, http.StatusForbidden, "forbidden", "This operation is not available to your role")
		return 0, false
	}
	reseller, err := s.resellerByUser(currentUser(r).ID)
	if err != nil || reseller.Status != "active" {
		writeError(w, http.StatusForbidden, "forbidden", "Active reseller profile required")
		return 0, false
	}
	if !hasPrivilege(reseller, privilege) {
		writeError(w, http.StatusForbidden, "forbidden", privilege+" privilege required")
		return 0, false
	}
	id, err := strconv.ParseInt(r.URL.Query().Get("accountId"), 10, 64)
	if err != nil || id < 1 {
		writeError(w, http.StatusBadRequest, "invalid_account", "Choose an account")
		return 0, false
	}
	var owned int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM accounts WHERE id=? AND reseller_id=? AND status IN ('active','suspended')", id, reseller.ID).Scan(&owned); err != nil || owned != 1 {
		writeError(w, http.StatusNotFound, "not_found", "Account not found")
		return 0, false
	}
	return id, true
}

// ownedRow checks that the account_id selected by query for id is inside scope.
// It writes a 404 for missing or foreign rows so ids from other accounts leak nothing.
func (s *Server) ownedRow(w http.ResponseWriter, scope int64, query string, id int64) bool {
	var owner int64
	if err := s.Store.DB.QueryRow(query, id).Scan(&owner); err != nil || (scope != 0 && owner != scope) {
		writeError(w, http.StatusNotFound, "not_found", "Not found")
		return false
	}
	return true
}

// accountOwnsDomain reports whether domain is the account's admin-assigned primary domain, or,
// when an admin asks (byAdmin), a site domain of the account (an addon the admin added or checked).
// shortcut: for an account user, addon domains are self-declared and unverified, so they do not
// count; allow them once the panel verifies control (TXT/NS) and rejects names under another
// account's domain.
func (s *Server) accountOwnsDomain(accountID int64, domain string, byAdmin bool) bool {
	var n int
	_ = s.Store.DB.QueryRow(`SELECT COUNT(*) FROM accounts WHERE id=? AND domain=?`, accountID, domain).Scan(&n)
	if n == 0 && byAdmin {
		_ = s.Store.DB.QueryRow(`SELECT COUNT(*) FROM sites WHERE account_id=? AND domain=? AND status<>'terminated'`, accountID, domain).Scan(&n)
	}
	return n > 0
}

// domainOfOthers reports whether another account has the domain, one above it or one below it, as
// its main domain, a site, a mail domain or a DNS zone.
func (s *Server) domainOfOthers(accountID int64, domain string) (bool, error) {
	names := []any{}
	for name := domain; strings.Contains(name, "."); _, name, _ = strings.Cut(name, ".") {
		names = append(names, name)
	}
	if len(names) == 0 {
		return false, errors.New("invalid domain")
	}
	where := "(domain IN (?" + strings.Repeat(",?", len(names)-1) + ") OR RIGHT(domain,?)=?) AND account_id<>?"
	args := append(slices.Clone(names), len(domain)+1, "."+domain, accountID)
	var n int
	err := s.Store.DB.QueryRow(`SELECT COUNT(*) FROM (
		SELECT domain,id AS account_id FROM accounts WHERE status<>'terminated'
		UNION ALL SELECT domain,account_id FROM sites WHERE status<>'terminated'
		UNION ALL SELECT domain,account_id FROM mail_domains
		UNION ALL SELECT domain,account_id FROM dns_zones WHERE account_id IS NOT NULL) d WHERE `+where, args...).Scan(&n)
	return n > 0, err
}

// Ownership lookups: each selects the owning account_id for a row id.
const (
	ownerMailDomain = "SELECT account_id FROM mail_domains WHERE id=?"
	ownerMailbox    = "SELECT m.account_id FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE b.id=?"
	ownerForwarder  = "SELECT m.account_id FROM mail_forwarders f JOIN mail_domains m ON m.id=f.domain_id WHERE f.id=?"
	ownerMailFilter = "SELECT m.account_id FROM mail_filters f JOIN mailboxes b ON b.id=f.mailbox_id JOIN mail_domains m ON m.id=b.domain_id WHERE f.id=?"
	ownerDNSZone    = "SELECT COALESCE(account_id,0) FROM dns_zones WHERE id=?" // 0: kept after its account was terminated
	ownerDNSRecord  = "SELECT COALESCE(z.account_id,0) FROM dns_records r JOIN dns_zones z ON z.id=r.zone_id WHERE r.id=?"
	ownerFTP        = "SELECT account_id FROM ftp_accounts WHERE id=?"
	ownerDatabase   = "SELECT account_id FROM account_databases WHERE id=?"
	ownerBackup     = "SELECT COALESCE(account_id,0) FROM backups WHERE id=?" // 0: a terminated account's
	ownerSite       = "SELECT account_id FROM sites WHERE id=?"
)

// databaseCountQuery counts an account's databases for max_databases: the database
// manager's own plus those of WordPress, staging copies and catalog apps (app rows).
// A WordPress install still queued counts too; staging and catalog run one per account.
const databaseCountQuery = `SELECT (SELECT COUNT(*) FROM account_databases d WHERE d.account_id=x.id) +
	(SELECT COUNT(*) FROM app_services s WHERE s.account_id=x.id AND (s.db_name<>'' OR (s.status='queued' AND s.runtime='wordpress'))) FROM (SELECT ? AS id) x`

// underLimitFor writes 400 when the account already uses the package limit column (0 = unlimited).
func (s *Server) underLimitFor(w http.ResponseWriter, accountID int64, column, countQuery string) bool {
	return s.underLimit(w, column, countQuery, accountID, accountID)
}

// underLimit runs countQuery with args; the last arg is the account id (or a mail domain id for max_email).
func (s *Server) underLimit(w http.ResponseWriter, column, countQuery string, args ...any) bool {
	if used, max := s.limitUsage(column, countQuery, args...); max > 0 && used >= max {
		writeError(w, 400, "limit_reached", "Package limit reached: "+column)
		return false
	}
	return true
}

// limitUsage returns what underLimit compares: the number in use and the package limit.
func (s *Server) limitUsage(column, countQuery string, args ...any) (used, max int) {
	_ = s.Store.DB.QueryRow(countQuery, args[0]).Scan(&used)
	accountQuery := `SELECT p.` + column + ` FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?`
	if len(args) == 1 {
		accountQuery = `SELECT p.` + column + ` FROM mail_domains d JOIN accounts a ON a.id=d.account_id JOIN packages p ON p.id=a.package_id WHERE d.id=?`
	}
	_ = s.Store.DB.QueryRow(accountQuery, args[len(args)-1]).Scan(&max)
	return used, max
}
