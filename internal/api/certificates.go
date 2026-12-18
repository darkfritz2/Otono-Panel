package api

// TLS certificates: AutoSSL settings (admin), and issuing or importing a certificate for
// an account's main domain.

import (
	"database/sql"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"otonopanel/v3/internal/autossl"
	"otonopanel/v3/internal/security"
)

// listCertificates returns certificates: all for an admin, own for an account.
func (s *Server) listCertificates(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "ssl_certificates")
	if !ok {
		return
	}
	// One row per domain the accounts serve (not redirects), with its newest certificate,
	// so a domain without one shows too; then certificates of domains no longer served.
	rows, err := s.Store.DB.Query(`SELECT COALESCE(c.id,0),s.account_id,a.domain,s.domain,COALESCE(c.kind,''),COALESCE(c.status,'none'),COALESCE(c.issuer,''),c.not_after,COALESCE(c.certificate_path,''),COALESCE(c.error,''),c.created_at
		FROM sites s JOIN accounts a ON a.id=s.account_id
		LEFT JOIN certificates c ON c.id=(SELECT MAX(c2.id) FROM certificates c2 WHERE c2.account_id=s.account_id AND c2.domain=s.domain)
		WHERE (?=0 OR s.account_id=?) AND s.site_type<>'redirect' AND a.status<>'terminated'
		UNION ALL
		SELECT c.id,c.account_id,a.domain,c.domain,c.kind,c.status,c.issuer,c.not_after,c.certificate_path,c.error,c.created_at
		FROM certificates c JOIN accounts a ON a.id=c.account_id
		WHERE (?=0 OR c.account_id=?) AND c.id=(SELECT MAX(c2.id) FROM certificates c2 WHERE c2.account_id=c.account_id AND c2.domain=c.domain)
		AND NOT EXISTS (SELECT 1 FROM sites s WHERE s.account_id=c.account_id AND s.domain=c.domain)
		ORDER BY 3,4`, scope, scope, scope, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, accountID int64
		var account, domain, kind, status, issuer, certPath, message string
		var notAfter, created sql.NullTime
		if rows.Scan(&id, &accountID, &account, &domain, &kind, &status, &issuer, &notAfter, &certPath, &message, &created) == nil {
			items = append(items, map[string]any{"id": id, "accountId": accountID, "account": account, "domain": domain, "kind": kind, "status": status, "issuer": issuer, "notAfter": notAfter.Time, "certificatePath": certPath, "error": message, "createdAt": created.Time})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// getAutoSSL returns the AutoSSL settings and certificate counts.
func (s *Server) getAutoSSL(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var enabled, staging, renewDays int
	var email, lastResult, challenge, directory, eabKid, eabHmac string
	var lastRun sql.NullTime
	if err := s.Store.DB.QueryRow("SELECT enabled,email,staging,renew_days,last_run,last_result,challenge,acme_directory,eab_kid,eab_hmac FROM ssl_settings WHERE id=1").Scan(&enabled, &email, &staging, &renewDays, &lastRun, &lastResult, &challenge, &directory, &eabKid, &eabHmac); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	var active, pending, expiring int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM certificates WHERE status='active'").Scan(&active)
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM certificates WHERE status='pending'").Scan(&pending)
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM certificates WHERE status='active' AND not_after < DATE_ADD(UTC_TIMESTAMP(3), INTERVAL 30 DAY)").Scan(&expiring)
	writeJSON(w, 200, map[string]any{"enabled": enabled != 0, "email": email, "staging": staging != 0, "renewDays": renewDays, "challenge": challenge, "lastRun": lastRun.Time, "lastResult": lastResult, "active": active, "pending": pending, "expiring": expiring,
		"acmeDirectory": directory, "eabKid": eabKid, "eabHmacSet": eabHmac != ""}) // the HMAC is a secret: never returned
}

// eabValueRE is the base64/base64url alphabet of ACME external account binding values.
var eabValueRE = regexp.MustCompile(`^[A-Za-z0-9_=+/-]*$`)

// validACMEDirectory: empty (Let's Encrypt) or a plain https URL. The agent passes it to
// certbot --server, so it must not look like a flag.
func validACMEDirectory(v string) bool {
	if v == "" {
		return true
	}
	u, err := url.Parse(v)
	return err == nil && u.Scheme == "https" && u.Host != "" && !strings.ContainsAny(v, " \t\r\n\"'") && len(v) <= 500
}

// saveAutoSSL validates and stores the AutoSSL settings.
func (s *Server) saveAutoSSL(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		Enabled, Staging      bool
		Email                 string
		RenewDays             int
		Challenge             string
		AcmeDirectory, EabKid string
		EabHmac               *string
	}
	if !decode(w, r, &body) {
		return
	}
	body.AcmeDirectory, body.EabKid = strings.TrimSpace(body.AcmeDirectory), strings.TrimSpace(body.EabKid)
	if !validACMEDirectory(body.AcmeDirectory) {
		writeError(w, 400, "validation_failed", "ACME directory must be an https:// URL")
		return
	}
	if !eabValueRE.MatchString(body.EabKid) || len(body.EabKid) > 255 || (body.EabHmac != nil && (!eabValueRE.MatchString(*body.EabHmac) || len(*body.EabHmac) > 500)) {
		writeError(w, 400, "validation_failed", "Invalid EAB key id or HMAC")
		return
	}
	if body.Email != "" && !strings.Contains(body.Email, "@") {
		writeError(w, 400, "validation_failed", "Invalid ACME email")
		return
	}
	if body.RenewDays < 1 || body.RenewDays > 365 {
		writeError(w, 400, "validation_failed", "Renewal window must be 1..365 days")
		return
	}
	if body.Challenge == "" {
		body.Challenge = "http-01"
	}
	if body.Challenge != "http-01" && body.Challenge != "dns-01" {
		writeError(w, 400, "validation_failed", "Challenge must be http-01 or dns-01")
		return
	}
	// eabHmac omitted = keep the stored HMAC; clearing the key id clears the HMAC too.
	hmacSQL, args := "", []any{body.Enabled, body.Email, body.Staging, body.RenewDays, body.Challenge, body.AcmeDirectory, body.EabKid}
	if body.EabHmac != nil {
		hmacSQL, args = ",eab_hmac=?", append(args, *body.EabHmac)
	} else if body.EabKid == "" {
		hmacSQL = ",eab_hmac=''"
	}
	_, err := s.Store.DB.Exec("UPDATE ssl_settings SET enabled=?,email=?,staging=?,renew_days=?,challenge=?,acme_directory=?,eab_kid=?"+hmacSQL+" WHERE id=1", args...)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "ssl.autossl.update", "ssl", "autossl", map[string]any{"enabled": body.Enabled, "staging": body.Staging, "acmeDirectory": body.AcmeDirectory})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// runAutoSSL queues an AutoSSL scan now.
func (s *Server) runAutoSSL(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	queued, err := autossl.QueueScan(s.Store.DB)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if !queued {
		writeJSON(w, 200, map[string]any{"queued": false, "message": "AutoSSL disabled or scan already queued"})
		return
	}
	writeJSON(w, 202, map[string]any{"queued": true})
}

// issueCertificate queues ACME certificates for the account's domains: the ones named in
// domains, or every domain it serves (not redirects). The ACME email and challenge come
// from the SSL settings (else the owner's email and HTTP-01): users are not asked. An
// account always acts on itself: its accountId field is overwritten with the scope.
func (s *Server) issueCertificate(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "ssl_certificates")
	if !ok {
		return
	}
	var body struct {
		AccountID int64    `json:"accountId"`
		Domains   []string `json:"domains"`
	}
	if !decode(w, r, &body) {
		return
	}
	if scope != 0 {
		body.AccountID = scope
	}
	var mainDomain, ownerEmail string
	if err := s.Store.DB.QueryRow(`SELECT a.domain,u.email FROM accounts a JOIN users u ON u.id=a.user_id WHERE a.id=?`, body.AccountID).Scan(&mainDomain, &ownerEmail); err != nil {
		writeError(w, 400, "invalid_account", "Account not found")
		return
	}
	served := map[string]bool{}
	var all []string
	rows, err := s.Store.DB.Query("SELECT domain FROM sites WHERE account_id=? AND site_type<>'redirect' ORDER BY id", body.AccountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	for rows.Next() {
		var d string
		if rows.Scan(&d) == nil {
			served[d] = true
			all = append(all, d)
		}
	}
	rows.Close()
	domains := all
	if len(body.Domains) > 0 {
		domains = nil
		for _, d := range body.Domains {
			d = strings.ToLower(strings.TrimSpace(d))
			if !served[d] {
				writeError(w, 400, "validation_failed", "Not a domain of this account: "+d)
				return
			}
			domains = append(domains, d)
		}
	}
	var email, challenge string
	_ = s.Store.DB.QueryRow("SELECT email,challenge FROM ssl_settings WHERE id=1").Scan(&email, &challenge)
	if email == "" && validMailAddr(ownerEmail) && !strings.HasSuffix(ownerEmail, ".invalid") {
		email = ownerEmail
	}
	if email == "" {
		email = "hostmaster@" + mainDomain
	}
	if challenge != "dns-01" {
		challenge = "http-01"
	}
	queued := []string{}
	for _, d := range domains {
		var busy int
		_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM certificates WHERE account_id=? AND domain=? AND status='pending'", body.AccountID, d).Scan(&busy)
		if busy > 0 {
			continue // already on its way
		}
		res, err := s.Store.DB.Exec(`INSERT INTO certificates(account_id,domain,kind,status) VALUES (?,?,'acme','pending')`, body.AccountID, d)
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		id, _ := res.LastInsertId()
		if s.queueJob("ssl.issue", map[string]any{"certificateId": id, "email": email, "challenge": challenge}) == 0 {
			// A row left "pending" would block every later request for this name.
			_, _ = s.Store.DB.Exec("DELETE FROM certificates WHERE id=?", id)
			writeError(w, 500, "internal_error", "Could not queue the job")
			return
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "ssl.issue", "certificate", security.Itoa(id), map[string]any{"domain": d})
		queued = append(queued, d)
	}
	writeJSON(w, 202, map[string]any{"domains": queued, "status": "queued"})
}

// importCertificate queues the install of a certificate and key the user supplies, for
// the account's main domain.
func (s *Server) importCertificate(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "ssl_certificates")
	if !ok {
		return
	}
	var body struct {
		AccountID               int64 `json:"accountId"`
		Certificate, PrivateKey string
	}
	if !decode(w, r, &body) {
		return
	}
	if scope != 0 {
		body.AccountID = scope
	}
	var domain string
	if err := s.Store.DB.QueryRow("SELECT domain FROM accounts WHERE id=?", body.AccountID).Scan(&domain); err != nil {
		writeError(w, 400, "invalid_account", "Account not found")
		return
	}
	if body.Certificate == "" || body.PrivateKey == "" {
		writeError(w, 400, "validation_failed", "Certificate and private key are required")
		return
	}
	res, err := s.Store.DB.Exec(`INSERT INTO certificates(account_id,domain,kind,status) VALUES (?,?,'imported','pending')`, body.AccountID, domain)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	id, _ := res.LastInsertId()
	if s.queueJob("ssl.install", map[string]any{"certificateId": id, "certificate": body.Certificate, "privateKey": body.PrivateKey}) == 0 {
		_, _ = s.Store.DB.Exec("DELETE FROM certificates WHERE id=?", id)
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	writeJSON(w, 202, map[string]any{"id": id, "domain": domain})
}
