package api

// Certificate requests (CSR) for a certificate bought elsewhere: the agent makes the private key
// and the request, the customer gives the request to a seller and pastes the certificate here.
// The key stays on the account's server: the panel knows only the name of its file.

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"otonopanel/v3/internal/security"
)

const (
	maxRequestNames    = 20
	maxAccountRequests = 10
)

var countryCodeRE = regexp.MustCompile(`^[A-Z]{2}$`)

// listCertificateRequests: GET /api/certificates/requests.
func (s *Server) listCertificateRequests(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "ssl_certificates")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT r.id,r.account_id,a.domain,r.domain,r.names,r.key_type,r.csr,r.created_at,r.installed_at
		FROM certificate_requests r JOIN accounts a ON a.id=r.account_id WHERE (?=0 OR r.account_id=?) ORDER BY r.id DESC`, scope, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, accountID int64
		var account, domain, rawNames, keyType, csr string
		var created time.Time
		var installed *time.Time
		if err := rows.Scan(&id, &accountID, &account, &domain, &rawNames, &keyType, &csr, &created, &installed); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		names := []string{}
		_ = json.Unmarshal([]byte(rawNames), &names)
		items = append(items, map[string]any{"id": id, "accountId": accountID, "account": account, "domain": domain, "names": names, "keyType": keyType, "csr": csr, "createdAt": created, "installedAt": installed})
	}
	if err := rows.Err(); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// servedDomains are the domains an account serves itself (not redirects).
func (s *Server) servedDomains(accountID int64) ([]string, error) {
	rows, err := s.Store.DB.Query("SELECT domain FROM sites WHERE account_id=? AND site_type<>'redirect' AND status<>'terminated' ORDER BY id", accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err != nil {
			return nil, err
		}
		out = append(out, domain)
	}
	return out, rows.Err()
}

// requestNames normalizes the names of a request: each is a domain the account serves, a name
// below one, or a wildcard (*.domain) of these. The domain itself comes first.
func requestNames(domain string, extra, served []string) (names []string, problem string) {
	names = []string{domain}
	for _, name := range extra {
		name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
		if name == "" || slices.Contains(names, name) {
			continue
		}
		base, _ := strings.CutPrefix(name, "*.")
		if len(name) > 253 || !domainNameRE.MatchString(base) {
			return nil, "Not a valid name: " + name
		}
		if !slices.ContainsFunc(served, func(d string) bool { return base == d || strings.HasSuffix(base, "."+d) }) {
			return nil, name + " is not a domain of this account, or a name below one"
		}
		names = append(names, name)
	}
	if len(names) > maxRequestNames {
		return nil, fmt.Sprintf("A request can have at most %d names", maxRequestNames)
	}
	return names, ""
}

// createCertificateRequest: POST /api/certificates/requests {accountId, domain, names, keyType,
// organization, locality, state, country}.
func (s *Server) createCertificateRequest(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "ssl_certificates")
	if !ok {
		return
	}
	var body struct {
		AccountID                              int64
		Domain, KeyType                        string
		Names                                  []string
		Organization, Locality, State, Country string
	}
	if !decode(w, r, &body) {
		return
	}
	if scope != 0 {
		body.AccountID = scope
	}
	body.Domain = strings.ToLower(strings.TrimSpace(body.Domain))
	served, err := s.servedDomains(body.AccountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if !slices.Contains(served, body.Domain) {
		writeError(w, 400, "validation_failed", "Not a domain of this account: "+body.Domain)
		return
	}
	names, problem := requestNames(body.Domain, body.Names, served)
	if problem != "" {
		writeError(w, 400, "validation_failed", problem)
		return
	}
	for _, name := range names {
		other, err := s.Store.DomainBelongsToOther(body.AccountID, strings.TrimPrefix(name, "*."))
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if other {
			writeError(w, 400, "validation_failed", name+" belongs to another account")
			return
		}
	}
	if !slices.Contains([]string{"rsa2048", "rsa4096", "ecdsa"}, body.KeyType) {
		writeError(w, 400, "validation_failed", "The key type must be rsa2048, rsa4096 or ecdsa")
		return
	}
	body.Country = strings.ToUpper(strings.TrimSpace(body.Country))
	if body.Country != "" && !countryCodeRE.MatchString(body.Country) {
		writeError(w, 400, "validation_failed", "The country must be a two-letter code, such as RO")
		return
	}
	for label, value := range map[string]*string{"organization": &body.Organization, "city": &body.Locality, "state or county": &body.State} {
		*value = strings.TrimSpace(*value)
		if utf8.RuneCountInString(*value) > 64 || !utf8.ValidString(*value) || strings.ContainsFunc(*value, unicode.IsControl) {
			writeError(w, 400, "validation_failed", "The "+label+" must be plain text of at most 64 characters")
			return
		}
	}
	var open int
	var endpoint string
	if err := s.Store.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM certificate_requests r WHERE r.account_id=a.id),n.endpoint
		FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, body.AccountID).Scan(&open, &endpoint); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if open >= maxAccountRequests {
		writeError(w, 409, "limit_reached", fmt.Sprintf("An account can have %d certificate requests: delete one that is no longer needed first", maxAccountRequests))
		return
	}
	result, err := s.Agent.Call(endpoint, "ssl.csr.create", map[string]any{"domain": body.Domain, "names": names, "keyType": body.KeyType,
		"organization": body.Organization, "locality": body.Locality, "state": body.State, "country": body.Country})
	if err != nil {
		writeError(w, 502, "agent_error", "The request could not be made: "+err.Error())
		return
	}
	key, _ := result["key"].(string)
	csr, _ := result["csr"].(string)
	rawNames, _ := json.Marshal(names)
	res, err := s.Store.DB.Exec("INSERT INTO certificate_requests(account_id,domain,names,key_type,key_name,csr) VALUES (?,?,?,?,?,?)", body.AccountID, body.Domain, string(rawNames), body.KeyType, key, csr)
	if err != nil {
		_, _ = s.Agent.Call(endpoint, "ssl.csr.delete", map[string]any{"key": key}) // no row would ever lead to it
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	id, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "ssl.request.create", "certificate_request", security.Itoa(id), map[string]any{"names": names, "keyType": body.KeyType})
	writeJSON(w, 201, map[string]any{"id": id, "domain": body.Domain, "names": names, "csr": csr})
}

// deleteCertificateRequest: DELETE /api/certificates/requests/{id}. The key goes with it; a
// certificate already installed from it stays.
func (s *Server) deleteCertificateRequest(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "ssl_certificates")
	if !ok {
		return
	}
	id, _ := parseID(r)
	var key, endpoint, domain string
	if err := s.Store.DB.QueryRow(`SELECT r.key_name,r.domain,n.endpoint FROM certificate_requests r JOIN accounts a ON a.id=r.account_id JOIN nodes n ON n.id=a.node_id
		WHERE r.id=? AND (?=0 OR r.account_id=?)`, id, scope, scope).Scan(&key, &domain, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Certificate request not found")
		return
	}
	// The row stays when the key could not be removed, so the delete can be tried again.
	if _, err := s.Agent.Call(endpoint, "ssl.csr.delete", map[string]any{"key": key}); err != nil {
		writeError(w, 502, "agent_error", "The private key could not be removed: "+err.Error())
		return
	}
	if _, err := s.Store.DB.Exec("DELETE FROM certificate_requests WHERE id=?", id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "ssl.request.delete", "certificate_request", security.Itoa(id), map[string]any{"domain": domain})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// installRequestedCertificate: POST /api/certificates/requests/{id}/install {certificate, chain}.
// The certificate goes to every site of the account it covers, through the job of an import.
func (s *Server) installRequestedCertificate(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "ssl_certificates")
	if !ok {
		return
	}
	id, _ := parseID(r)
	var body struct{ Certificate, Chain string }
	if !decode(w, r, &body) {
		return
	}
	var accountID int64
	var domain, rawNames, csr string
	if err := s.Store.DB.QueryRow("SELECT account_id,domain,names,csr FROM certificate_requests WHERE id=? AND (?=0 OR account_id=?)", id, scope, scope).Scan(&accountID, &domain, &rawNames, &csr); err != nil {
		writeError(w, 404, "not_found", "Certificate request not found")
		return
	}
	leaf, bundle, warnings, problem := checkRequestedCertificate(body.Certificate+"\n"+body.Chain, csr, domain, time.Now(), nil)
	if problem != "" {
		writeError(w, 400, "certificate_refused", problem)
		return
	}
	names := []string{}
	_ = json.Unmarshal([]byte(rawNames), &names)
	for _, name := range names {
		// A wildcard is covered only by the same wildcard, which VerifyHostname does not take.
		if base, wildcard := strings.CutPrefix(name, "*."); wildcard && leaf.VerifyHostname("any-name."+base) != nil || !wildcard && leaf.VerifyHostname(name) != nil {
			warnings = append(warnings, "The certificate does not cover "+name+", which was in the request.")
		}
	}
	served, err := s.servedDomains(accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	covered := slices.DeleteFunc(served, func(d string) bool { return leaf.VerifyHostname(d) != nil })
	if len(covered) == 0 {
		writeError(w, 400, "certificate_refused", "The certificate covers no site of this account")
		return
	}
	tx, err := s.Store.DB.Begin()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer tx.Rollback()
	for _, d := range covered {
		res, err := tx.Exec(`INSERT INTO certificates(account_id,domain,kind,status) VALUES (?,?,'imported','pending')`, accountID, d)
		if err == nil {
			certificateID, _ := res.LastInsertId()
			payload, _ := json.Marshal(map[string]any{"certificateId": certificateID, "certificate": bundle, "requestId": id})
			_, err = tx.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('ssl.install','queued',?)`, string(payload))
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
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "ssl.request.install", "certificate_request", security.Itoa(id), map[string]any{"domains": covered, "issuer": leaf.Issuer.CommonName})
	writeJSON(w, 202, map[string]any{"domains": covered, "issuer": leaf.Issuer.CommonName, "notAfter": leaf.NotAfter, "warnings": warnings})
}

// checkRequestedCertificate checks a pasted certificate and its chain against the request, and
// returns them in the order a server sends them, without the root. problem is a sentence for the
// customer. roots nil: the system's.
func checkRequestedCertificate(pasted, csrPEM, domain string, now time.Time, roots *x509.CertPool) (leaf *x509.Certificate, bundle string, warnings []string, problem string) {
	warnings = []string{}
	refuse := func(text string) (*x509.Certificate, string, []string, string) { return nil, "", nil, text }
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		return refuse("The stored request cannot be read: make a new one")
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		log.Printf("certificate request of %s: %v", domain, err)
		return refuse("The stored request cannot be read: make a new one")
	}
	certs := []*x509.Certificate{}
	for rest := []byte(pasted); ; {
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		switch {
		case strings.Contains(block.Type, "PRIVATE KEY"):
			return refuse("This contains a private key. Paste only the certificate: the key of this request is already on the server. Treat the key you pasted as exposed if others can see this screen.")
		case strings.Contains(block.Type, "CERTIFICATE REQUEST"):
			return refuse("This is the request (CSR), not the certificate. Give the request to the seller, and paste the certificate you get back.")
		case block.Type != "CERTIFICATE" && block.Type != "X509 CERTIFICATE":
			return refuse("This is not a certificate in PEM form (" + block.Type + "). Download the PEM or CRT files from the seller.")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return refuse("One of the certificates is damaged. Copy it again, with its BEGIN and END lines.")
		}
		if len(certs) == 20 {
			return refuse("These are too many certificates. Paste the one for your domain and its chain.")
		}
		if !slices.ContainsFunc(certs, cert.Equal) {
			certs = append(certs, cert)
		}
	}
	if len(certs) == 0 {
		return refuse("No certificate found. Paste the whole text, with the lines BEGIN CERTIFICATE and END CERTIFICATE.")
	}
	public, _ := request.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	i := slices.IndexFunc(certs, func(c *x509.Certificate) bool { return public != nil && public.Equal(c.PublicKey) })
	if i < 0 {
		return refuse("This certificate was not made from this request: it belongs to another private key. Check that you gave the seller this request, or choose the request the certificate was made from.")
	}
	leaf = certs[i]
	if now.After(leaf.NotAfter) {
		return refuse("This certificate expired on " + leaf.NotAfter.Format("2 January 2006") + ". Ask the seller for a new one.")
	}
	if now.Before(leaf.NotBefore) {
		return refuse("This certificate is valid only from " + leaf.NotBefore.Format("2 January 2006 15:04") + " UTC. Install it then.")
	}
	if leaf.VerifyHostname(domain) != nil {
		return refuse("This certificate is not for " + domain + ". It covers: " + strings.Join(leaf.DNSNames, ", ") + ".")
	}
	// The chain in order, from the certificate up.
	selfSigned := func(c *x509.Certificate) bool { return bytes.Equal(c.RawSubject, c.RawIssuer) }
	chain := []*x509.Certificate{leaf}
	for last := leaf; !selfSigned(last); {
		next := slices.IndexFunc(certs, func(c *x509.Certificate) bool {
			return !slices.ContainsFunc(chain, c.Equal) && last.CheckSignatureFrom(c) == nil
		})
		if next < 0 {
			break
		}
		last = certs[next]
		chain = append(chain, last)
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now})
	var unknown x509.UnknownAuthorityError
	switch last := chain[len(chain)-1]; {
	case err == nil:
	case errors.As(err, &unknown) && selfSigned(last):
		warnings = append(warnings, "Browsers do not trust the authority of this certificate ("+last.Subject.CommonName+"), so visitors will see a warning.")
	case errors.As(err, &unknown):
		return refuse("The chain is not complete: the certificate of “" + last.Issuer.CommonName + "” is missing. Paste the intermediate certificates (the CA bundle) from the seller too.")
	default:
		return refuse("The certificate's chain does not pass the check: " + err.Error())
	}
	for i, c := range chain {
		if i == 0 || !selfSigned(c) { // the root is in the browser, not in the answer
			bundle += string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
		}
	}
	return leaf, bundle, warnings, ""
}
