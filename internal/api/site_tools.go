package api

import (
	"encoding/xml"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Phase 2 account tools: .htaccess managers, SSH keys, default address and mail
// client autoconfig. The agent does the file work; these handlers do ownership.

var htaccessFeature = map[string]string{"hotlink": "hotlink_protection", "errorpages": "error_pages", "indexes": "indexes", "mime": "mime_types"}

// siteHtaccess: GET/PATCH /api/sites/{id}/htaccess/{kind}?subdir=
func (s *Server) siteHtaccess(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	feature, known := htaccessFeature[kind]
	if !known {
		writeError(w, 404, "not_found", "Unknown tool")
		return
	}
	scope, ok := s.accountScope(w, r, feature)
	if !ok {
		return
	}
	siteID, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid site")
		return
	}
	if !s.ownedRow(w, scope, ownerSite, siteID) {
		return
	}
	var accountID int64
	var engine string
	_ = s.Store.DB.QueryRow("SELECT account_id,engine FROM sites WHERE id=?", siteID).Scan(&accountID, &engine)
	// OpenLiteSpeed reads only rewrite rules from .htaccess; hotlink protection is rewrites.
	if (engine == "openlitespeed" || engine == "litespeed") && kind != "hotlink" {
		writeError(w, 409, "not_available", "Not available for sites on OpenLiteSpeed: it ignores these .htaccess directives")
		return
	}
	username, home, _, docroot, endpoint, ok := s.siteAgentTarget(w, accountID, siteID)
	if !ok {
		return
	}
	if docroot != home && !strings.HasPrefix(docroot, home+"/") {
		writeError(w, 409, "conflict", "Site document root is outside the account home")
		return
	}
	payload := map[string]any{"username": username, "homeDir": home, "documentRoot": strings.TrimPrefix(docroot, home), "subdir": r.URL.Query().Get("subdir"), "kind": kind}
	if r.Method == http.MethodPatch {
		var body struct {
			Settings map[string]any `json:"settings"`
		}
		if !decode(w, r, &body) {
			return
		}
		if body.Settings == nil {
			body.Settings = map[string]any{}
		}
		if kind == "mime" && refuseProgramTypes(w, r, body.Settings) {
			return
		}
		if lacksFiles(r) {
			if mode, _ := body.Settings["mode"].(string); kind == "indexes" && mode != "" && mode != "default" && mode != "none" {
				areaDenied(w, "Your access does not include showing the list of files in a folder to visitors")
				return
			}
			// Rewrite rules in a folder replace those of the folders above it, also the ones that deny access.
			if kind == "hotlink" && strings.Trim(r.URL.Query().Get("subdir"), "/ ") != "" {
				areaDenied(w, "Your access includes hotlink protection of the whole site only")
				return
			}
		}
		payload["settings"] = body.Settings
	}
	result, err := s.Agent.Call(endpoint, "site.htaccess", payload)
	if err != nil {
		writeError(w, 400, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// sshKeys: GET/POST/DELETE /api/ssh/keys (admins pass ?accountId=).
func (s *Server) sshKeys(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.scopedAccount(w, r, "ssh_access")
	if !ok {
		return
	}
	var username, home, endpoint string
	if err := s.Store.DB.QueryRow(`SELECT a.username,a.home_dir,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status='active'`, accountID).Scan(&username, &home, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	payload := map[string]any{"username": username, "homeDir": home, "action": "list"}
	switch r.Method {
	case http.MethodPost:
		var body struct {
			Key string `json:"key"`
		}
		if !decode(w, r, &body) {
			return
		}
		payload["action"], payload["key"] = "add", body.Key
	case http.MethodDelete:
		payload["action"], payload["fingerprint"] = "delete", r.URL.Query().Get("fingerprint")
		auditNote(r, "fingerprint", firstRunes(r.URL.Query().Get("fingerprint"), 100))
	}
	auditNote(r, "account", username)
	result, err := s.Agent.Call(endpoint, "ssh.keys", payload)
	if err != nil {
		writeError(w, 400, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// mailCatchall: GET/PUT /api/mail/catchall?domainId= {destination}; empty destination clears it.
func (s *Server) mailCatchall(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "default_address")
	if !ok {
		return
	}
	domainID, err := parseInt64(r.URL.Query().Get("domainId"))
	if err != nil {
		writeError(w, 400, "invalid_id", "domainId is required")
		return
	}
	if !s.ownedRow(w, scope, ownerMailDomain, domainID) {
		return
	}
	var domain, endpoint string
	if err := s.Store.DB.QueryRow(`SELECT m.domain,n.endpoint FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.id=?`, domainID).Scan(&domain, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Mail domain not found")
		return
	}
	payload := map[string]any{"domain": domain, "get": true}
	if r.Method == http.MethodPut {
		var body struct {
			Destination string `json:"destination"`
		}
		if !decode(w, r, &body) {
			return
		}
		body.Destination = strings.ToLower(strings.TrimSpace(body.Destination))
		if body.Destination != "" && !validMailAddr(body.Destination) {
			writeError(w, 400, "validation_failed", "Invalid destination address")
			return
		}
		if strings.HasSuffix(body.Destination, "@"+domain) {
			// A same-domain target must really exist, or every unknown address would bounce (backscatter).
			var n int
			_ = s.Store.DB.QueryRow("SELECT (SELECT COUNT(*) FROM mailboxes WHERE email=?) + (SELECT COUNT(*) FROM mail_forwarders WHERE source=?)", body.Destination, body.Destination).Scan(&n)
			if n == 0 {
				writeError(w, 400, "validation_failed", "Destination must be an existing mailbox or forwarder on "+domain)
				return
			}
		}
		payload = map[string]any{"domain": domain, "destination": body.Destination}
	}
	result, err := s.Agent.Call(endpoint, "mail.catchall", payload)
	if err != nil {
		writeError(w, 400, "agent_error", err.Error())
		return
	}
	if r.Method == http.MethodPut {
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.catchall.set", "mail_domain", domain, map[string]any{"destination": payload["destination"]})
	}
	writeJSON(w, 200, result)
}

// mailHost is the name mail clients of a domain connect to: on the panel's own server the
// mail.hostname setting, else the name of the mail TLS certificate of the domain's server (so
// clients see a matching certificate). ok is false when that server has no mail TLS.
func (s *Server) mailHost(r *http.Request, domain string) (host string, ok bool) {
	var endpoint string
	local := true
	if err := s.Store.DB.QueryRow("SELECT n.endpoint,n.is_local FROM mail_domains m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.domain=?", domain).Scan(&endpoint, &local); err != nil {
		return "", false
	}
	host, on := s.mailTLSState(endpoint)
	if !on {
		return "", false // only TLS ports are advertised
	}
	if !local {
		return host, host != "" // the request's host below is the panel, not that server
	}
	if set, _ := s.Store.Setting("mail.hostname", "").(string); set != "" {
		return set, true
	}
	if host != "" {
		return host, true
	}
	host = r.Host
	if i := strings.LastIndex(host, ":"); i > 0 {
		host = host[:i]
	}
	return host, true
}

// mailPanelSent holds, by server (0: the panel's own), what sendMailPanel sent last.
var mailPanelSent sync.Map

type sentMailPanel struct {
	url string
	at  time.Time
	ok  bool
}

// sendMailPanel tells a server where the panel answers mail programs: autoconfig.<domain> and
// autodiscover.<domain> point at the account's server, which sends them on to the two routes
// below. Once for each start of the panel and each new address; a refusal is tried again after an hour.
func (s *Server) sendMailPanel(id int64, endpoint string) {
	var dnsOnly bool
	if id != 0 && (s.Store.DB.QueryRow("SELECT role='dns' FROM nodes WHERE id=?", id).Scan(&dnsOnly) != nil || dnsOnly) {
		return
	}
	target := ""
	_, port, _ := net.SplitHostPort(s.Cfg.UserAddr)
	if host := s.panelHost(); port != "" && net.ParseIP(host) == nil && domainNameRE.MatchString(host) {
		target = "https://" + net.JoinHostPort(host, port) // a mail program refuses the certificate of a bare address
	}
	if last, ok := mailPanelSent.Load(id); ok {
		if sent := last.(sentMailPanel); sent.url == target && (sent.ok || time.Since(sent.at) < time.Hour) {
			return
		}
	}
	mailPanelSent.Store(id, sentMailPanel{target, time.Now(), false}) // the next check may come before the answer
	_, err := s.Agent.Call(endpoint, "mail.autoconfig", map[string]any{"url": target})
	if err != nil {
		log.Printf("mail program setup on the server %d: %v", id, err)
	}
	mailPanelSent.Store(id, sentMailPanel{target, time.Now(), err == nil})
}

// knownMailAddress returns the lower-cased address and domain when the domain is hosted here.
func (s *Server) knownMailAddress(addr string) (string, string, bool) {
	addr = strings.ToLower(strings.TrimSpace(addr))
	at := strings.LastIndex(addr, "@")
	if at < 1 || !validMailAddr(addr) {
		return "", "", false
	}
	var n int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM mail_domains WHERE domain=?", addr[at+1:]).Scan(&n)
	return addr, addr[at+1:], n > 0
}

func xmlText(value string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(value))
	return b.String()
}

// mailAutoconfig serves the Thunderbird autoconfig format: GET /mail/config-v1.1.xml?emailaddress=
func (s *Server) mailAutoconfig(w http.ResponseWriter, r *http.Request) {
	if !publicLimit(w, r, "mailsetup", mailSetupPerMinute, mailSetupAllPerMinute) {
		return
	}
	addr, domain, ok := s.knownMailAddress(r.URL.Query().Get("emailaddress"))
	if !ok {
		// Clients may omit the address; fall back to the autoconfig.<domain> host name.
		host := strings.ToLower(r.Host)
		if i := strings.LastIndex(host, ":"); i > 0 {
			host = host[:i]
		}
		if _, d, found := s.knownMailAddress("x@" + strings.TrimPrefix(host, "autoconfig.")); found {
			domain, addr, ok = d, "%EMAILADDRESS%", true
		}
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	host, on := s.mailHost(r, domain)
	if !on {
		http.NotFound(w, r)
		return
	}
	host = xmlText(host)
	user := xmlText(addr)
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="`+xmlText(domain)+`">
    <domain>`+xmlText(domain)+`</domain>
    <displayName>`+xmlText(domain)+`</displayName>
    <incomingServer type="imap"><hostname>`+host+`</hostname><port>993</port><socketType>SSL</socketType><authentication>password-cleartext</authentication><username>`+user+`</username></incomingServer>
    <outgoingServer type="smtp"><hostname>`+host+`</hostname><port>465</port><socketType>SSL</socketType><authentication>password-cleartext</authentication><username>`+user+`</username></outgoingServer>
    <outgoingServer type="smtp"><hostname>`+host+`</hostname><port>587</port><socketType>STARTTLS</socketType><authentication>password-cleartext</authentication><username>`+user+`</username></outgoingServer>
  </emailProvider>
</clientConfig>
`)
}

// mailAutodiscover serves the Outlook POX autodiscover format: POST /autodiscover/autodiscover.xml
func (s *Server) mailAutodiscover(w http.ResponseWriter, r *http.Request) {
	if !publicLimit(w, r, "mailsetup", mailSetupPerMinute, mailSetupAllPerMinute) {
		return
	}
	var req struct {
		Email string `xml:"Request>EMailAddress"`
	}
	_ = xml.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req)
	addr, domain, ok := s.knownMailAddress(req.Email)
	if !ok {
		http.NotFound(w, r)
		return
	}
	host, on := s.mailHost(r, domain)
	if !on {
		http.NotFound(w, r)
		return
	}
	host = xmlText(host)
	user := xmlText(addr)
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	_, _ = io.WriteString(w, `<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
    <Account><AccountType>email</AccountType><Action>settings</Action>
      <Protocol><Type>IMAP</Type><Server>`+host+`</Server><Port>993</Port><LoginName>`+user+`</LoginName><SPA>off</SPA><SSL>on</SSL><AuthRequired>on</AuthRequired></Protocol>
      <Protocol><Type>SMTP</Type><Server>`+host+`</Server><Port>465</Port><LoginName>`+user+`</LoginName><SPA>off</SPA><SSL>on</SSL><AuthRequired>on</AuthRequired></Protocol>
    </Account>
  </Response>
</Autodiscover>
`)
}
