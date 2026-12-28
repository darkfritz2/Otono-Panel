package api

// DNS zones and records. Every change bumps the zone serial and queues a dns.apply job,
// which rewrites the zone file through the agent. Accounts reach only their own zones.

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// dnsNameRE is a record name: "@", "*", "*.sub" or lower-case labels, without a trailing dot.
// The zone import strips a trailing dot before this check and stores the name with it.
var dnsNameRE = regexp.MustCompile(`^(\*|@|(\*\.)?[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?)$`)

// dnsDomainRE is a lower-case host or domain name with at least two labels.
var dnsDomainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// listDNSZones returns zones: all for an admin, own for an account.
func (s *Server) listDNSZones(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "zone_editor")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT z.id,COALESCE(z.account_id,0),z.node_id,z.domain,z.primary_ns,z.admin_email,z.serial,z.status,COALESCE(a.domain,''),
		(SELECT COUNT(*) FROM dns_records rr WHERE rr.zone_id=z.id),z.dnssec_enabled,z.ddns_enabled,z.ddns_key_name
		FROM dns_zones z LEFT JOIN accounts a ON a.id=z.account_id WHERE (?=0 OR z.account_id=?) ORDER BY z.domain`, scope, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []store.DNSZone{}
	for rows.Next() {
		var z store.DNSZone
		var dnssec, ddns int
		if rows.Scan(&z.ID, &z.AccountID, &z.NodeID, &z.Domain, &z.PrimaryNS, &z.AdminEmail, &z.Serial, &z.Status, &z.Account, &z.Records, &dnssec, &ddns, &z.DDNSKey) == nil {
			z.DNSSEC = dnssec != 0
			z.DDNS = ddns != 0
			items = append(items, z)
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// createDNSZone creates the zone of an account domain with a starter record set. If the
// zone exists already, its id is returned to its owner.
func (s *Server) createDNSZone(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "zone_editor")
	if !ok {
		return
	}
	var body struct {
		AccountID int64  `json:"accountId"`
		Domain    string `json:"domain"`
	}
	if !decode(w, r, &body) {
		return
	}
	if scope != 0 {
		body.AccountID = scope
	}
	s.makeDNSZone(w, *currentUser(r), scope, body.AccountID, body.Domain, false)
}

// makeDNSZone makes the zone for createDNSZone and for a restore (restore_settings.go). scope is the
// account that asks, 0 for the administrator; an empty domain is the account's main domain.
func (s *Server) makeDNSZone(w http.ResponseWriter, by store.User, scope, accountID int64, wanted string, checked bool) {
	var domain string
	var nodeID int64
	if err := s.Store.DB.QueryRow("SELECT domain,node_id FROM accounts WHERE id=? AND status<>'terminated'", accountID).Scan(&domain, &nodeID); err != nil {
		writeError(w, 400, "invalid_account", "Account not found")
		return
	}
	// Addon domains get their own zone; the domain must already belong to the account.
	if requested := strings.ToLower(strings.TrimSpace(wanted)); requested != "" {
		if !dnsDomainRE.MatchString(requested) || !checked && !s.accountOwnsDomain(accountID, requested, scope == 0) {
			writeError(w, 400, "invalid_domain", "Domain does not belong to the account")
			return
		}
		domain = requested
	}
	// Reverse zones belong to the server (see reverse_dns.go), never to an account.
	if strings.HasSuffix(domain, ".arpa") {
		writeError(w, 400, "invalid_domain", "Reverse zones are managed under Server > Reverse DNS")
		return
	}
	var existing, existingOwner int64
	if err := s.Store.DB.QueryRow("SELECT id,COALESCE(account_id,0) FROM dns_zones WHERE domain=?", domain).Scan(&existing, &existingOwner); err == nil {
		if scope != 0 && existingOwner != scope {
			writeError(w, 409, "conflict", "Zone exists")
			return
		}
		if existingOwner == 0 { // kept when its account was terminated: the new owner takes it as it is
			if _, err := s.Store.DB.Exec("UPDATE dns_zones SET account_id=?,node_id=?,serial=serial+1 WHERE id=? AND account_id IS NULL", accountID, nodeID, existing); err != nil {
				writeError(w, 500, "internal_error", err.Error())
				return
			}
			_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','queued',?)`, fmt.Sprintf(`{"zoneId":%d}`, existing))
		}
		writeJSON(w, 200, map[string]any{"id": existing, "existing": true})
		return
	}
	var ns1, ns2 string // of the account's reseller, if it has one
	_ = s.Store.DB.QueryRow("SELECT r.nameserver1,r.nameserver2 FROM accounts a JOIN resellers r ON r.id=a.reseller_id WHERE a.id=?", accountID).Scan(&ns1, &ns2)
	nameservers := s.zoneNameservers(domain, ns1, ns2)
	primary := nameservers[0]
	res, err := s.Store.DB.Exec(`INSERT INTO dns_zones(account_id,node_id,domain,primary_ns,admin_email,serial,status) VALUES (?,?,?,?,?,1,'pending')`,
		accountID, nodeID, domain, primary, "hostmaster@"+domain)
	if err != nil {
		writeError(w, 409, "conflict", "Zone exists")
		return
	}
	zoneID, _ := res.LastInsertId()
	var ip string
	_ = s.Store.DB.QueryRow("SELECT ip_address FROM accounts WHERE id=?", accountID).Scan(&ip)
	if addr, err := netip.ParseAddr(ip); err != nil || addr.IsLoopback() {
		ip = s.serverIP()
	}
	for _, record := range s.newZoneRecords(domain, ip, nameservers) {
		_, _ = s.Store.DB.Exec(`INSERT INTO dns_records(zone_id,name,type,content,ttl,priority) VALUES (?,?,?,?,?,?)`,
			zoneID, record.Name, record.Type, record.Content, record.TTL, record.Priority)
	}
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','queued',?)`, fmt.Sprintf(`{"zoneId":%d}`, zoneID))
	_ = s.Store.Audit(by.ID, by.Username, "dns.zone.create", "dns_zone", security.Itoa(zoneID), map[string]any{"domain": domain})
	writeJSON(w, 202, map[string]any{"id": zoneID})
}

// getDNSZone returns one zone and its records.
func (s *Server) getDNSZone(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "zone_editor")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid zone")
		return
	}
	if !s.ownedRow(w, scope, ownerDNSZone, id) {
		return
	}
	var z store.DNSZone
	var dnssec, ddns int
	if err := s.Store.DB.QueryRow(`SELECT z.id,COALESCE(z.account_id,0),z.node_id,z.domain,z.primary_ns,z.admin_email,z.serial,z.status,COALESCE(a.domain,''),z.dnssec_enabled,z.ddns_enabled,z.ddns_key_name
		FROM dns_zones z LEFT JOIN accounts a ON a.id=z.account_id WHERE z.id=?`, id).Scan(&z.ID, &z.AccountID, &z.NodeID, &z.Domain, &z.PrimaryNS, &z.AdminEmail, &z.Serial, &z.Status, &z.Account, &dnssec, &ddns, &z.DDNSKey); err != nil {
		writeError(w, 404, "not_found", "Zone not found")
		return
	}
	z.DNSSEC = dnssec != 0
	z.DDNS = ddns != 0
	rows, err := s.Store.DB.Query(`SELECT id,zone_id,name,type,content,ttl,priority,status FROM dns_records WHERE zone_id=? ORDER BY id`, id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	records := []store.DNSRecord{}
	for rows.Next() {
		var rec store.DNSRecord
		if rows.Scan(&rec.ID, &rec.ZoneID, &rec.Name, &rec.Type, &rec.Content, &rec.TTL, &rec.Priority, &rec.Status) == nil {
			records = append(records, rec)
		}
	}
	writeJSON(w, 200, map[string]any{"zone": z, "records": records})
}

// addDNSRecord validates and adds one record to a zone the caller owns.
func (s *Server) addDNSRecord(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "zone_editor")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid zone")
		return
	}
	if !s.ownedRow(w, scope, ownerDNSZone, id) {
		return
	}
	var body struct {
		Name, Type, Content string
		TTL, Priority       int
	}
	if !decode(w, r, &body) {
		return
	}
	body.Name = strings.ToLower(strings.TrimSpace(body.Name))
	if body.Name == "" {
		body.Name = "@"
	}
	body.Type = strings.ToUpper(strings.TrimSpace(body.Type))
	allowed := map[string]bool{"A": true, "AAAA": true, "CNAME": true, "MX": true, "TXT": true, "NS": true, "SRV": true, "CAA": true}
	// A line break in the content would start a new line in the zone file.
	if !allowed[body.Type] || !dnsNameRE.MatchString(body.Name) || body.Content == "" || strings.ContainsAny(body.Content, "\r\n") {
		writeError(w, 400, "validation_failed", "Invalid DNS record")
		return
	}
	// The value goes into the zone file as it is: one bad line stops the whole zone loading.
	if !store.DNSContentOK(body.Type, body.Content) || body.Priority < 0 || body.Priority > 65535 {
		writeError(w, 400, "validation_failed", dnsContentHelp(body.Type))
		return
	}
	if body.TTL <= 0 {
		body.TTL = store.DefaultDNSTTL
	}
	if body.TTL < minDNSTTL || body.TTL > maxDNSTTL {
		writeError(w, 400, "validation_failed", fmt.Sprintf("The TTL must be %d to %d seconds", minDNSTTL, maxDNSTTL))
		return
	}
	res, err := s.Store.DB.Exec(`INSERT INTO dns_records(zone_id,name,type,content,ttl,priority) VALUES (?,?,?,?,?,?)`, id, body.Name, body.Type, body.Content, body.TTL, body.Priority)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_, _ = s.Store.DB.Exec("UPDATE dns_zones SET serial=serial+1,status='pending' WHERE id=?", id)
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','queued',?)`, fmt.Sprintf(`{"zoneId":%d}`, id))
	recordID, _ := res.LastInsertId()
	writeJSON(w, 201, map[string]any{"id": recordID})
}

// deleteDNSRecord removes one record of a zone the caller owns.
func (s *Server) deleteDNSRecord(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "zone_editor")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid record")
		return
	}
	if !s.ownedRow(w, scope, ownerDNSRecord, id) {
		return
	}
	var zoneID int64
	var name, recordType string
	if err := s.Store.DB.QueryRow("SELECT zone_id,name,type FROM dns_records WHERE id=?", id).Scan(&zoneID, &name, &recordType); err != nil {
		writeError(w, 404, "not_found", "Record not found")
		return
	}
	auditNote(r, "zoneId", zoneID)
	auditNote(r, "name", name)
	auditNote(r, "type", recordType)
	_, _ = s.Store.DB.Exec("DELETE FROM dns_records WHERE id=?", id)
	_, _ = s.Store.DB.Exec("UPDATE dns_zones SET serial=serial+1,status='pending' WHERE id=?", zoneID)
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','queued',?)`, fmt.Sprintf(`{"zoneId":%d}`, zoneID))
	writeJSON(w, 200, map[string]any{"ok": true})
}

// queueDNSApply bumps the serial, marks the zone pending and queues its rewrite.
func (s *Server) queueDNSApply(zoneID int64) {
	_, _ = s.Store.DB.Exec("UPDATE dns_zones SET serial=serial+1,status='pending' WHERE id=?", zoneID)
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','queued',?)`, fmt.Sprintf(`{"zoneId":%d}`, zoneID))
}

// setDNSSEC turns DNSSEC signing of a zone on or off.
func (s *Server) setDNSSEC(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "zone_editor")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid zone")
		return
	}
	if !s.ownedRow(w, scope, ownerDNSZone, id) {
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if !decode(w, r, &body) {
		return
	}
	if _, err := s.Store.DB.Exec("UPDATE dns_zones SET dnssec_enabled=? WHERE id=?", body.Enabled, id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	s.queueDNSApply(id)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "dns.dnssec", "dns_zone", security.Itoa(id), map[string]any{"enabled": body.Enabled})
	writeJSON(w, 202, map[string]any{"dnssec": body.Enabled})
}

// enableDDNS creates a TSIG key for dynamic updates of one zone. The secret is shown
// in this response; enabling again replaces it.
func (s *Server) enableDDNS(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "zone_editor")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid zone")
		return
	}
	if !s.ownedRow(w, scope, ownerDNSZone, id) {
		return
	}
	var domain string
	if err := s.Store.DB.QueryRow("SELECT domain FROM dns_zones WHERE id=?", id).Scan(&domain); err != nil {
		writeError(w, 404, "not_found", "Zone not found")
		return
	}
	keyName := "otono-" + strings.ReplaceAll(domain, ".", "_")
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	secret := base64.StdEncoding.EncodeToString(buf)
	if _, err := s.Store.DB.Exec("UPDATE dns_zones SET ddns_enabled=1,ddns_key_name=?,ddns_secret=? WHERE id=?", keyName, security.SealNodeKey(secret), id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	s.queueDNSApply(id)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "dns.ddns.enable", "dns_zone", security.Itoa(id), map[string]any{"key": keyName})
	writeJSON(w, 202, map[string]any{"enabled": true, "keyName": keyName, "secret": secret, "algorithm": "hmac-sha256"})
}

// disableDDNS removes the zone's TSIG key.
func (s *Server) disableDDNS(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "zone_editor")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid zone")
		return
	}
	if !s.ownedRow(w, scope, ownerDNSZone, id) {
		return
	}
	_, _ = s.Store.DB.Exec("UPDATE dns_zones SET ddns_enabled=0,ddns_key_name='',ddns_secret='' WHERE id=?", id)
	s.queueDNSApply(id)
	writeJSON(w, 200, map[string]any{"enabled": false})
}

// updateDNSRecord replaces one record; the same checks as addDNSRecord apply.
func (s *Server) updateDNSRecord(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "zone_editor")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid record")
		return
	}
	if !s.ownedRow(w, scope, ownerDNSRecord, id) {
		return
	}
	var body struct {
		Name, Type, Content string
		TTL, Priority       int
	}
	if !decode(w, r, &body) {
		return
	}
	body.Name = strings.ToLower(strings.TrimSpace(body.Name))
	if body.Name == "" {
		body.Name = "@"
	}
	body.Type = strings.ToUpper(strings.TrimSpace(body.Type))
	allowed := map[string]bool{"A": true, "AAAA": true, "CNAME": true, "MX": true, "TXT": true, "NS": true, "SRV": true, "CAA": true}
	if !allowed[body.Type] || !dnsNameRE.MatchString(body.Name) || body.Content == "" || strings.ContainsAny(body.Content, "\r\n") {
		writeError(w, 400, "validation_failed", "Invalid DNS record")
		return
	}
	// The value goes into the zone file as it is: one bad line stops the whole zone loading.
	if !store.DNSContentOK(body.Type, body.Content) || body.Priority < 0 || body.Priority > 65535 {
		writeError(w, 400, "validation_failed", dnsContentHelp(body.Type))
		return
	}
	if body.TTL <= 0 {
		body.TTL = store.DefaultDNSTTL
	}
	if body.TTL < minDNSTTL || body.TTL > maxDNSTTL {
		writeError(w, 400, "validation_failed", fmt.Sprintf("The TTL must be %d to %d seconds", minDNSTTL, maxDNSTTL))
		return
	}
	var zoneID int64
	if err := s.Store.DB.QueryRow("SELECT zone_id FROM dns_records WHERE id=?", id).Scan(&zoneID); err != nil {
		writeError(w, 404, "not_found", "Record not found")
		return
	}
	auditNote(r, "zoneId", zoneID)
	_, err := s.Store.DB.Exec("UPDATE dns_records SET name=?,type=?,content=?,ttl=?,priority=? WHERE id=?", body.Name, body.Type, body.Content, body.TTL, body.Priority, id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	s.queueDNSApply(zoneID)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// quotedTXT is a TXT value as a zone file writes it: quoted, as elsewhere a ; starts a comment,
// in strings of at most 255 bytes (RFC 1035), never cut inside a character.
func quotedTXT(value string) string {
	parts := []string{}
	for {
		cut := min(len(value), 255)
		for cut < len(value) && cut > 252 && !utf8.RuneStart(value[cut]) {
			cut--
		}
		parts = append(parts, `"`+strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value[:cut])+`"`)
		if value = value[cut:]; value == "" {
			return strings.Join(parts, " ")
		}
	}
}

// deleteDNSZone removes a zone that was kept when its account was terminated. The zone of an
// account goes with the account.
func (s *Server) deleteDNSZone(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid zone")
		return
	}
	var domain, endpoint string
	if err := s.Store.DB.QueryRow("SELECT z.domain,n.endpoint FROM dns_zones z JOIN nodes n ON n.id=z.node_id WHERE z.id=? AND z.account_id IS NULL", id).Scan(&domain, &endpoint); err != nil {
		writeError(w, 404, "not_found", "No zone without an account has this id")
		return
	}
	if _, err := s.Agent.Call(endpoint, "dns.remove", map[string]any{"domain": domain}); err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	if _, err := s.Store.DB.Exec("DELETE FROM dns_zones WHERE id=? AND account_id IS NULL", id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "dns.zone.delete", "dns_zone", security.Itoa(id), map[string]any{"domain": domain})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// exportDNSZone renders the active records as a zone file text.
func (s *Server) exportDNSZone(w http.ResponseWriter, r *http.Request) {
	// Raw zone files are the Advanced Zone Editor; per-record editing stays zone_editor.
	scope, ok := s.accountScope(w, r, "advanced_zone_editor")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid zone")
		return
	}
	if !s.ownedRow(w, scope, ownerDNSZone, id) {
		return
	}
	var domain, primaryNS, adminEmail string
	var serial int64
	if err := s.Store.DB.QueryRow("SELECT domain,primary_ns,admin_email,serial FROM dns_zones WHERE id=?", id).Scan(&domain, &primaryNS, &adminEmail, &serial); err != nil {
		writeError(w, 404, "not_found", "Zone not found")
		return
	}
	rows, _ := s.Store.DB.Query("SELECT name,type,content,ttl,priority FROM dns_records WHERE zone_id=? AND status='active' ORDER BY id", id)
	var text strings.Builder
	fmt.Fprintf(&text, "$TTL %d\n@ IN SOA %s. %s. (\n  %d\n  3600\n  900\n  604800\n  300\n)\n", store.DefaultDNSTTL, primaryNS, strings.ReplaceAll(adminEmail, "@", "."), serial)
	if rows != nil {
		for rows.Next() {
			var name, typ, content string
			var ttl, priority int
			if rows.Scan(&name, &typ, &content, &ttl, &priority) == nil {
				if strings.EqualFold(typ, "MX") {
					fmt.Fprintf(&text, "%s %d IN MX %d %s\n", name, ttl, priority, content)
				} else {
					if typ == "TXT" {
						content = quotedTXT(content)
					}
					fmt.Fprintf(&text, "%s %d IN %s %s\n", name, ttl, typ, content)
				}
			}
		}
		rows.Close()
	}
	writeJSON(w, 200, map[string]any{"domain": domain, "serial": serial, "zoneFile": text.String()})
}

// dnsContentHelp says what a record type's value must look like.
func dnsContentHelp(typ string) string {
	switch typ {
	case "A":
		return "An A record's value must be an IPv4 address, such as 192.0.2.10"
	case "AAAA":
		return "An AAAA record's value must be an IPv6 address, such as 2001:db8::10"
	case "CNAME", "MX", "NS":
		return "A " + typ + " record's value must be a host name, such as mail.example.com"
	case "SRV":
		return "An SRV record's value must be priority, weight, port and target, such as 0 5 443 sip.example.com"
	case "CAA":
		return `A CAA record's value must be flags, tag and a quoted value, such as 0 issue "letsencrypt.org"`
	}
	return "Invalid DNS record value"
}
