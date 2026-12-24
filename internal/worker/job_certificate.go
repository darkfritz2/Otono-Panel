// Jobs that issue and install certificates.

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"
	"time"

	"otonopanel/v3/internal/autossl"
)

// jobAutoSSLScan queues a certificate for every site that needs one.
func (w *Worker) jobAutoSSLScan(j *job) {
	count, message, err := autossl.QueueIssues(w.Store.DB)
	if err != nil {
		_, _ = w.Store.DB.Exec("UPDATE ssl_settings SET last_run=UTC_TIMESTAMP(3), last_result=? WHERE id=1", err.Error())
		j.fail(err.Error())
		return
	}
	result := fmt.Sprintf("queued %d issuance job(s)", count)
	if message != "" {
		result += ": " + message
	}
	_, _ = w.Store.DB.Exec("UPDATE ssl_settings SET last_run=UTC_TIMESTAMP(3), last_result=? WHERE id=1", result)
	QueueServerCertificates(w.Store, w.Agent, "status='online'")
	j.done()
}

// jobSSLHostname gets the certificate of a server's own host name: the server the job names,
// else the panel's own.
func (w *Worker) jobSSLHostname(j *job) {
	// The mail hostname's certificate, from the server-wide CA settings (mail_tls.go in the agent).
	var endpoint, email string
	var staging int
	node := j.payload.NodeID
	if node == 0 {
		if err := w.Store.ControlEndpoint(&endpoint); err != nil {
			j.fail(err.Error())
			return
		}
	} else if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=? AND status<>'joining'", node).Scan(&endpoint); err != nil {
		j.fail("this server is not in the panel any more")
		return
	}
	_ = w.Store.DB.QueryRow("SELECT email,staging FROM ssl_settings WHERE id=1").Scan(&email, &staging)
	ca, err := w.Store.DefaultACMEAuthority()
	if err != nil {
		j.fail(err.Error())
		return
	}
	result, err := w.Agent.Call(endpoint, "ssl.hostname", map[string]any{"email": email, "staging": staging != 0, "server": ca.Directory, "eabKid": ca.EABKid, "eabHmac": ca.EABHmac, "keyType": w.Store.TweakString("ssl.acme_key_type")})
	if err != nil {
		j.fail(err.Error())
		return
	}
	if host, _ := result["hostname"].(string); node != 0 && serverNameRE.MatchString(host) { // the CA has checked it
		_, _ = w.Store.DB.Exec("UPDATE nodes SET hostname=? WHERE id=?", host, node)
	} else if node == 0 && ValidServerName(host) {
		_ = w.Store.SetSetting(PublicHostKey, host) // links in mail then use the name (api panelHost)
	}
	_ = w.Store.Audit(0, "system", "ssl.hostname.completed", "mail", "tls", map[string]any{"hostname": result["hostname"], "notAfter": result["notAfter"], "nodeId": node})
	j.done()
}

// jobSSLCertificate gets a certificate from the CA, or installs the one the user gave.
func (w *Worker) jobSSLCertificate(j *job) {
	var accountID int64
	var domain, home, endpoint string
	var authority sql.NullInt64
	if err := w.Store.DB.QueryRow(`SELECT a.id,c.domain,a.home_dir,n.endpoint,c.authority_id FROM certificates c JOIN accounts a ON a.id=c.account_id JOIN nodes n ON n.id=a.node_id WHERE c.id=?`, j.payload.CertificateID).Scan(&accountID, &domain, &home, &endpoint, &authority); err != nil {
		j.fail(err.Error())
		return
	}
	op := j.kind
	args := map[string]any{"domain": domain}
	var request struct {
		RequestID int64 `json:"requestId"`
	}
	if j.kind == "ssl.issue" {
		// The http-01 web root is the site's own document root: an addon domain is not served
		// from public_html. A name without a site of its own keeps public_html.
		root := home + "/public_html"
		var siteRoot string
		err := w.Store.DB.QueryRow("SELECT COALESCE(document_root,'') FROM sites WHERE domain=? AND account_id=?", domain, accountID).Scan(&siteRoot)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			j.fail(err.Error())
			return
		}
		if strings.HasPrefix(siteRoot, home+"/") && path.Clean(siteRoot) == siteRoot {
			root = siteRoot
		}
		args["documentRoot"] = root
		noWWW, err := w.wwwIsSite(domain)
		if err != nil {
			j.fail(err.Error())
			return
		}
		args["noWww"] = noWWW
		args["email"] = j.payload.Email
		args["staging"] = j.payload.Staging
		args["challenge"] = j.payload.Challenge
		// The CA is the one chosen for the certificate, else the server-wide one (SSL/TLS
		// settings), never taken from the job payload.
		ca, err := w.Store.DefaultACMEAuthority()
		if authority.Valid {
			ca, err = w.Store.ACMEAuthority(authority.Int64)
		}
		if err != nil {
			_, _ = w.Store.DB.Exec("UPDATE certificates SET status='failed', error=?, finished_at=UTC_TIMESTAMP(3) WHERE id=?", certificateError(domain, err.Error()), j.payload.CertificateID)
			j.fail(err.Error())
			return
		}
		args["server"], args["eabKid"], args["eabHmac"], args["authorityChosen"] = ca.Directory, ca.EABKid, ca.EABHmac, authority.Valid
		args["keyType"] = w.Store.TweakString("ssl.acme_key_type")
	} else {
		args["certificate"] = j.payload.Certificate
		args["privateKey"] = j.payload.PrivateKey
		// A certificate for a request: the agent has the key, the panel only knows its name.
		_ = json.Unmarshal(j.raw, &request)
		if request.RequestID > 0 {
			var keyName string
			if err := w.Store.DB.QueryRow("SELECT key_name FROM certificate_requests WHERE id=? AND account_id=?", request.RequestID, accountID).Scan(&keyName); err != nil {
				_, _ = w.Store.DB.Exec("UPDATE certificates SET status='failed', error='The certificate request was deleted.', finished_at=UTC_TIMESTAMP(3) WHERE id=?", j.payload.CertificateID)
				j.fail("certificate request: " + err.Error())
				return
			}
			args["requestKey"] = keyName
		}
	}
	result, err := w.Agent.Call(endpoint, op, args)
	if err != nil {
		_, _ = w.Store.DB.Exec("UPDATE certificates SET status='failed', error=?, finished_at=UTC_TIMESTAMP(3) WHERE id=?", certificateError(domain, err.Error()), j.payload.CertificateID)
		j.fail(err.Error())
		return
	}
	_, _ = w.Store.DB.Exec(`UPDATE certificates SET status='active', error='', issuer=?, not_after=?, certificate_path=?, finished_at=UTC_TIMESTAMP(3) WHERE id=?`,
		result["issuer"], certificateTime(result["notAfter"]), result["certificatePath"], j.payload.CertificateID)
	if request.RequestID > 0 {
		_, _ = w.Store.DB.Exec("UPDATE certificate_requests SET installed_at=UTC_TIMESTAMP(3) WHERE id=?", request.RequestID)
	}
	_ = w.Store.Audit(0, "system", j.kind+".completed", "certificate", strconv.FormatInt(j.payload.CertificateID, 10), map[string]any{"domain": domain})
	j.done()
}

// certificateTime is the agent's expiry time for the database, NULL when it has none.
func certificateTime(raw any) any {
	text, _ := raw.(string)
	if at, err := time.Parse(time.RFC3339, text); err == nil {
		return at.UTC()
	}
	return nil
}

// selfSignedFallback (Tweak setting ssl.selfsigned_new_domains) gives a new site with no certificate
// a self-signed one, so HTTPS answers until AutoSSL issues; the agent skips a site that has one.
// No certificates row is written, so AutoSSL still picks the domain.
func (w *Worker) selfSignedFallback(endpoint string, siteID int64) {
	if !w.Store.TweakBool("ssl.selfsigned_new_domains") {
		return
	}
	var domain string
	var certs int
	_ = w.Store.DB.QueryRow("SELECT s.domain,(SELECT COUNT(*) FROM certificates c WHERE c.domain=s.domain AND c.status='active') FROM sites s WHERE s.id=?", siteID).Scan(&domain, &certs)
	if domain == "" || certs > 0 {
		return
	}
	if _, err := w.Agent.Call(endpoint, "ssl.selfsigned", map[string]any{"domain": domain}); err != nil {
		_ = w.Store.Audit(0, "system", "ssl.selfsigned.failed", "site", strconv.FormatInt(siteID, 10), map[string]any{"domain": domain, "error": err.Error()})
	}
}

// certificateError turns a failed certbot or install run into a sentence for the
// certificate inventory, with the CA's own detail after it.
func certificateError(domain, raw string) string {
	low := strings.ToLower(raw)
	// certbot's "Detail:" line is the CA's reason; its last line is only a pointer to the log.
	detail := ""
	for _, line := range strings.Split(raw, "\n") {
		if d, ok := strings.CutPrefix(strings.TrimSpace(line), "Detail:"); ok && detail == "" {
			detail = strings.TrimSpace(d)
		}
	}
	if detail == "" {
		// A refused order has no "Detail:": the reason is the last line above the pointer to the log.
		for _, line := range strings.Split(raw, "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "Ask for help") {
				detail = line
			}
		}
	}
	// "203.0.113.9: Invalid response from ...": the address the domain points to.
	pointsTo := ""
	if ip, _, ok := strings.Cut(detail, ": "); ok && net.ParseIP(ip) != nil {
		pointsTo = ip
	}
	var reason string
	switch {
	// First: the agent refused the authority itself, so a "timeout" in it is not about the domain.
	case strings.Contains(low, "the certificate authority ") && strings.Contains(low, " cannot be used: "):
		reason = "No certificate for " + domain + ": the chosen certificate authority cannot be used. An administrator can correct it or choose another under SSL/TLS."
	case strings.Contains(low, "ratelimited") || strings.Contains(low, "rate limit") || strings.Contains(low, "too many certificates") || strings.Contains(low, "too many failed authorizations"):
		reason = "The certificate authority's rate limit was reached for " + domain + ". Try again later (Let's Encrypt allows a new try after up to a week)."
	case strings.Contains(low, "nxdomain") || strings.Contains(low, "no valid a records") || strings.Contains(low, "no valid ip addresses") || strings.Contains(low, "dns problem"):
		reason = domain + " has no DNS record the certificate authority can find. Point it (A record) to this server and try again."
	case pointsTo != "" && !localAddress(pointsTo):
		reason = domain + " points to " + pointsTo + ", which is not this server. Point the domain (A record) to this server and try again."
	case strings.Contains(low, "unauthorized") || strings.Contains(low, "invalid response") || strings.Contains(low, "connection refused") || strings.Contains(low, "timeout"):
		reason = domain + " does not answer on port 80 from the internet, or does not point to this server. Check the domain's A record and the firewall, and try again."
	case strings.Contains(low, "caa"):
		reason = "A CAA record of " + domain + " forbids this certificate authority."
	case strings.Contains(low, "does not cover") || strings.Contains(low, "do not match"):
		reason = "The certificate does not fit " + domain + "."
	default:
		reason = "The certificate for " + domain + " could not be issued."
	}
	if detail != "" {
		reason += " (" + detail + ")"
	}
	if len(reason) > 500 {
		reason = reason[:497] + "..."
	}
	return reason
}
