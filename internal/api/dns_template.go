package api

// The zone template: the records every new DNS zone starts with (administrators, Zone template
// page). Account creation, a reseller's account, a migration and Create zone all take them from
// newZoneRecords. Existing zones change only through applyZoneTemplate, which adds what is
// missing and never changes or deletes a record.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"otonopanel/v3/internal/store"
)

// zoneRecord is one record of the template, or of a zone made from it. TTL 0 is the default TTL.
type zoneRecord struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Content  string `json:"content"`
	TTL      int    `json:"ttl"`
	Priority int    `json:"priority"`
}

const (
	zoneTemplateKey        = "dns.zone_template"
	maxZoneTemplateRecords = 100
	minDNSTTL, maxDNSTTL   = 60, 604800 // as the cPanel import keeps them: a minute to a week
)

// standardZoneTemplate is used until an administrator saves another one.
var standardZoneTemplate = []zoneRecord{
	{Name: "@", Type: "NS", Content: "{nameserver}"},
	{Name: "@", Type: "A", Content: "{ip}"},
	{Name: "www", Type: "CNAME", Content: "{domain}"},
	{Name: "mail", Type: "A", Content: "{ip}"},
	{Name: "@", Type: "MX", Content: "{mailhost}", Priority: 10},
	{Name: "autoconfig", Type: "CNAME", Content: "{mailhost}"},
	{Name: "autodiscover", Type: "CNAME", Content: "{mailhost}"},
	{Name: "@", Type: "TXT", Content: "v=spf1 a mx ~all"},
}

var zonePlaceholders = []map[string]string{
	{"name": "{domain}", "help": "The domain of the zone"},
	{"name": "{ip}", "help": "The account's IP address (an A record becomes AAAA for an IPv6 address)"},
	{"name": "{nameserver}", "help": "The name servers: an NS record with it becomes one record per name server"},
	{"name": "{mailhost}", "help": "The mail server's name: mail. and the domain"},
}

// placeholderRE finds {word}; with a % before it, it is an SPF macro (%{i}) and stays.
var placeholderRE = regexp.MustCompile(`%?\{[^{}]*\}`)

// renderZone fills the template in for one zone. With glue, a name server inside the domain gets
// its address after the NS records: without it named-checkzone refuses the zone. The first name
// server gets the first address of glue, and so on; they start again when there are fewer.
func renderZone(template []zoneRecord, domain, ip string, nameservers, glue []string) []zoneRecord {
	fill := func(text string) string {
		if strings.Contains(ip, ":") {
			text = strings.ReplaceAll(text, "ip4:{ip}", "ip6:{ip}")
		}
		return placeholderRE.ReplaceAllStringFunc(text, func(p string) string {
			switch p {
			case "{domain}":
				return domain
			case "{ip}":
				return ip
			case "{mailhost}":
				return "mail." + domain
			}
			return p
		})
	}
	out := []zoneRecord{}
	afterNS := 0
	for _, r := range template {
		if r.TTL == 0 {
			r.TTL = store.DefaultDNSTTL
		}
		contents := []string{fill(r.Content)}
		if r.Type == "NS" && r.Content == "{nameserver}" {
			contents = nameservers
		}
		if r.Type == "A" && r.Content == "{ip}" {
			r.Type = addressType(ip)
		}
		for _, content := range contents {
			r.Content = content
			// The agent writes an SRV value as it is, where a name without its final dot is
			// relative to the zone.
			if r.Type == "SRV" && strings.Contains(content, ".") && !strings.HasSuffix(content, ".") {
				r.Content += "."
			}
			out = append(out, r)
		}
		if r.Type == "NS" && r.Name == "@" {
			afterNS = len(out)
		}
	}
	if len(glue) == 0 {
		return out
	}
	missing := []zoneRecord{}
	for _, ns := range out[:afterNS] {
		name := nameInZone(ns.Content, domain)
		if ns.Type != "NS" || ns.Name != "@" || name == "" || name == "@" {
			continue
		}
		has := func(r zoneRecord) bool { return r.Name == name && (r.Type == "A" || r.Type == "AAAA") }
		if slices.ContainsFunc(out, has) || slices.ContainsFunc(missing, has) {
			continue
		}
		address := glue[max(0, slices.Index(nameservers, ns.Content))%len(glue)]
		missing = append(missing, zoneRecord{Name: name, Type: addressType(address), Content: address, TTL: store.DefaultDNSTTL})
	}
	out = slices.Insert(out, afterNS, missing...)
	// A name server's name cannot be a CNAME: its address wins.
	return slices.DeleteFunc(out, func(r zoneRecord) bool {
		return r.Type == "CNAME" && slices.ContainsFunc(missing, func(m zoneRecord) bool { return m.Name == r.Name })
	})
}

// nameInZone is host relative to the zone ("@" for the domain itself), "" when it is outside.
func nameInZone(host, domain string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == domain {
		return "@"
	}
	name, inside := strings.CutSuffix(host, "."+domain)
	if !inside {
		return ""
	}
	return name
}

// recordTarget is the host an MX, NS or SRV record names; "" for other types.
func recordTarget(r zoneRecord) string {
	switch r.Type {
	case "MX", "NS":
		return r.Content
	case "SRV":
		if f := strings.Fields(r.Content); len(f) == 4 {
			return f[3]
		}
	}
	return ""
}

// hasAddress reports whether name has an A or AAAA record, its own or a wildcard's.
func hasAddress(records []zoneRecord, name string) bool {
	owned := false
	for _, r := range records {
		if r.Name == name {
			owned = true
			if r.Type == "A" || r.Type == "AAAA" {
				return true
			}
		}
	}
	if owned || name == "@" { // a wildcard does not answer for a name that has records
		return false
	}
	for more := true; more; {
		wildcard := "*"
		if _, name, more = strings.Cut(name, "."); more {
			wildcard += "." + name
		}
		if slices.ContainsFunc(records, func(r zoneRecord) bool {
			return r.Name == wildcard && (r.Type == "A" || r.Type == "AAAA")
		}) {
			return true
		}
	}
	return false
}

// zoneProblem says in plain words why the name server would refuse the zone, or "". It stands in
// for named-checkzone, which runs only when a zone is published.
func zoneProblem(domain string, records []zoneRecord) string {
	types := map[string][]string{}
	seen := map[string]bool{}
	apexNS, spf := false, map[string]bool{}
	for _, r := range records {
		what := r.Name + " " + r.Type
		badName := !dnsNameRE.MatchString(r.Name) || len(r.Name)+len(domain) > 250
		for _, label := range strings.Split(r.Name, ".") {
			badName = badName || label == "" || len(label) > 63
		}
		if badName {
			return fmt.Sprintf("“%s” is not a valid record name", r.Name)
		}
		if !store.DNSContentOK(r.Type, r.Content) || strings.ContainsFunc(r.Content, func(c rune) bool { return c < ' ' }) {
			return what + ": " + dnsContentHelp(r.Type)
		}
		// dns.apply writes these values with a final dot: "mail" alone would be the name "mail.".
		if (r.Type == "CNAME" || r.Type == "MX" || r.Type == "NS") && !strings.Contains(strings.TrimSuffix(r.Content, "."), ".") {
			return what + ": enter the full host name, such as {mailhost} or mail.example.com"
		}
		if r.Type == "SRV" && !strings.HasSuffix(r.Content, ".") {
			return what + ": enter the full host name of the target, such as sip.{domain}"
		}
		if r.Type == "CAA" {
			var flags int
			if _, err := fmt.Sscanf(r.Content, "%d", &flags); err != nil || flags > 255 {
				return what + ": the first number must be 0 to 255"
			}
		}
		if r.Priority < 0 || r.Priority > 65535 {
			return what + ": the priority must be 0 to 65535"
		}
		if r.TTL < minDNSTTL || r.TTL > maxDNSTTL {
			return fmt.Sprintf("%s: the TTL must be %d to %d seconds", what, minDNSTTL, maxDNSTTL)
		}
		key := fmt.Sprint(r.Name, "|", r.Type, "|", strings.TrimSuffix(r.Content, "."), "|", r.Priority)
		if seen[key] {
			return what + ": the same record is there twice"
		}
		seen[key] = true
		if r.Type == "TXT" && strings.HasPrefix(strings.ToLower(r.Content), "v=spf1") {
			if spf[r.Name] {
				return r.Name + ": a name can have only one SPF record (v=spf1), put both into one"
			}
			spf[r.Name] = true
		}
		types[r.Name] = append(types[r.Name], r.Type)
		apexNS = apexNS || (r.Type == "NS" && r.Name == "@")
	}
	if !apexNS {
		return "The zone needs a name server: an NS record for @ with the value {nameserver}"
	}
	for _, r := range records {
		if r.Type == "CNAME" && r.Name == "@" {
			return "@ cannot be a CNAME: use an A record with {ip}"
		}
		if r.Type == "CNAME" && len(types[r.Name]) > 1 {
			return r.Name + ": a CNAME must be the only record of its name"
		}
		if name := nameInZone(recordTarget(r), domain); name != "" && !hasAddress(records, name) {
			return fmt.Sprintf("%s %s points to %s, which has no A record in the zone", r.Name, r.Type, strings.TrimSuffix(recordTarget(r), "."))
		}
	}
	return ""
}

// checkZoneTemplate normalizes the records of a template and renders them for every kind of zone:
// a template that any of them would break is refused.
func checkZoneTemplate(template []zoneRecord) ([]zoneRecord, string) {
	if len(template) == 0 || len(template) > maxZoneTemplateRecords {
		return nil, fmt.Sprintf("The template needs 1 to %d records", maxZoneTemplateRecords)
	}
	out := make([]zoneRecord, 0, len(template))
	for _, r := range template {
		r.Name = strings.ToLower(strings.TrimSpace(r.Name))
		if r.Name == "" {
			r.Name = "@"
		}
		r.Type = strings.ToUpper(strings.TrimSpace(r.Type))
		r.Content = strings.TrimSpace(r.Content)
		if r.Type != "MX" {
			r.Priority = 0
		}
		what := r.Name + " " + r.Type
		for _, p := range placeholderRE.FindAllString(r.Content, -1) {
			known := slices.ContainsFunc(zonePlaceholders, func(k map[string]string) bool { return k["name"] == p })
			if !known && !(strings.HasPrefix(p, "%") && r.Type == "TXT") {
				return nil, fmt.Sprintf("%s: unknown placeholder %s", what, p)
			}
			if p == "{nameserver}" && (r.Type != "NS" || r.Content != p) {
				return nil, what + ": {nameserver} can only be the whole value of an NS record"
			}
		}
		if r.Type == "AAAA" && strings.Contains(r.Content, "{ip}") {
			return nil, what + ": use type A with {ip}; it becomes AAAA for an IPv6 address"
		}
		out = append(out, r)
	}
	const domain = "example.com"
	for _, ip := range []string{"192.0.2.10", "2001:db8::10"} {
		for _, ns := range [][]string{{"ns1.example.net", "ns2.example.net"}, {"ns1." + domain, "ns2." + domain}} {
			if problem := zoneProblem(domain, renderZone(out, domain, ip, ns, []string{ip})); problem != "" {
				return nil, problem
			}
		}
	}
	return out, ""
}

// zoneTemplate is the saved template, else the standard one; saved reports which.
func (s *Server) zoneTemplate() (template []zoneRecord, saved bool) {
	value := s.Store.Setting(zoneTemplateKey, nil)
	if value == nil {
		return standardZoneTemplate, false
	}
	raw, _ := json.Marshal(value)
	if json.Unmarshal(raw, &template) == nil {
		// Written into zone files: checked again, whatever stored it.
		if checked, problem := checkZoneTemplate(template); problem == "" {
			return checked, true
		}
	}
	log.Print("DNS zone template: the saved one cannot be used, so the standard one is")
	return standardZoneTemplate, false
}

// newZoneRecords are the records a new zone starts with: the template, without the SPF and
// autoconfig/autodiscover records the tweak settings turn off (dns.spf_new_zones,
// dns.autoconfig_new_zones).
func (s *Server) newZoneRecords(domain, ip string, nameservers []string) []zoneRecord {
	template, saved := s.zoneTemplate()
	records := renderZone(s.tweakedTemplate(template), domain, ip, nameservers, s.nameserverAddresses(ip))
	if saved {
		if problem := zoneProblem(domain, records); problem != "" {
			// A zone with the standard records is better than one that is never published.
			log.Printf("DNS zone template for %s: %s; the standard one is used", domain, problem)
			return renderZone(s.tweakedTemplate(standardZoneTemplate), domain, ip, nameservers, s.nameserverAddresses(ip))
		}
	}
	return records
}

func (s *Server) tweakedTemplate(template []zoneRecord) []zoneRecord {
	return filterTemplate(template, s.Store.TweakBool("dns.spf_new_zones"), s.Store.TweakBool("dns.autoconfig_new_zones"))
}

func filterTemplate(template []zoneRecord, spf, autoconfig bool) []zoneRecord {
	out := []zoneRecord{}
	for _, r := range template {
		if !spf && r.Type == "TXT" && strings.HasPrefix(r.Content, "v=spf1") ||
			!autoconfig && (r.Name == "autoconfig" || r.Name == "autodiscover") {
			continue
		}
		out = append(out, r)
	}
	return out
}

// getZoneTemplate: GET /api/dns/template.
func (s *Server) getZoneTemplate(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	template, saved := s.zoneTemplate()
	writeJSON(w, 200, map[string]any{"records": template, "standard": !saved, "placeholders": zonePlaceholders,
		"defaultTtl": store.DefaultDNSTTL, "spf": s.Store.TweakBool("dns.spf_new_zones"), "autoconfig": s.Store.TweakBool("dns.autoconfig_new_zones")})
}

// saveZoneTemplate: PUT /api/dns/template {records}. Existing zones do not change.
func (s *Server) saveZoneTemplate(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		Records []zoneRecord `json:"records"`
	}
	if !decode(w, r, &body) {
		return
	}
	template, problem := checkZoneTemplate(body.Records)
	if problem != "" {
		writeError(w, 400, "validation_failed", problem)
		return
	}
	if err := s.Store.SetSetting(zoneTemplateKey, template); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "dns.template.update", "dns", "template", map[string]any{"records": template})
	writeJSON(w, 200, map[string]any{"records": template})
}

// resetZoneTemplate: DELETE /api/dns/template. Back to the standard template.
func (s *Server) resetZoneTemplate(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if _, err := s.Store.DB.Exec("DELETE FROM settings WHERE setting_key=?", zoneTemplateKey); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "dns.template.reset", "dns", "template", nil)
	writeJSON(w, 200, map[string]any{"records": standardZoneTemplate})
}

// previewZoneTemplate: POST /api/dns/template/preview {records, domain}. What a new zone of domain
// would get; nothing is saved.
func (s *Server) previewZoneTemplate(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		Records []zoneRecord `json:"records"`
		Domain  string       `json:"domain"`
	}
	if !decode(w, r, &body) {
		return
	}
	domain := strings.ToLower(strings.TrimSpace(body.Domain))
	if domain == "" {
		domain = "example.com"
	}
	if !domainNameRE.MatchString(domain) || len(domain) > 200 {
		writeError(w, 400, "validation_failed", "Invalid domain")
		return
	}
	template, problem := checkZoneTemplate(body.Records)
	if problem != "" {
		writeError(w, 400, "validation_failed", problem)
		return
	}
	ip := s.serverIP()
	if addr, err := netip.ParseAddr(ip); err != nil || addr.IsLoopback() {
		ip = "192.0.2.10" // no server address is set yet: an example one
	}
	writeJSON(w, 200, map[string]any{"domain": domain, "records": renderZone(s.tweakedTemplate(template), domain, ip, s.zoneNameservers(domain, "", ""), s.nameserverAddresses(ip))})
}

// missingZoneRecords picks the records of wanted that a zone lacks. The zone's own records always
// win: a name and type the zone has in any form is left alone (its A may point to another server,
// its MX to another mail service), and so is a name held by a CNAME. skipped says what was left
// out although the zone lacks it.
func missingZoneRecords(domain string, existing, wanted []zoneRecord) (add []zoneRecord, skipped []string) {
	has := map[string]bool{} // name; name|type; name|TXT|content; name|policy
	policy := func(r zoneRecord) string {
		low := strings.ToLower(r.Content)
		switch {
		case strings.HasPrefix(low, "v=spf1"):
			return r.Name + "|spf"
		case strings.HasPrefix(low, "v=dmarc1"):
			return r.Name + "|dmarc"
		}
		return r.Name + "|TXT|" + r.Content
	}
	for _, r := range existing {
		has[r.Name], has[r.Name+"|"+r.Type] = true, true
		if r.Type == "TXT" {
			has[policy(r)] = true
		}
	}
	candidates := []zoneRecord{}
	for _, r := range wanted {
		what := r.Name + " " + r.Type
		switch {
		case r.Type == "TXT" && has[policy(r)], r.Type != "TXT" && has[r.Name+"|"+r.Type]:
		case has[r.Name+"|CNAME"]:
			skipped = append(skipped, what+": the zone has a CNAME for this name")
		case r.Type == "CNAME" && has[r.Name]:
			skipped = append(skipped, what+": the zone has other records for this name")
		default:
			candidates = append(candidates, r)
		}
	}
	// An MX, NS or SRV whose target has no address would make the name server refuse the zone.
	merged := append(slices.Clone(existing), candidates...)
	add = []zoneRecord{}
	for _, r := range candidates {
		if name := nameInZone(recordTarget(r), domain); name != "" && !hasAddress(merged, name) {
			skipped = append(skipped, r.Name+" "+r.Type+": "+strings.TrimSuffix(recordTarget(r), ".")+" has no A record in this zone")
			continue
		}
		add = append(add, r)
	}
	return add, skipped
}

// zoneRecordsOf reads every record of a zone, whatever its status.
func zoneRecordsOf(tx *sql.Tx, zoneID int64) ([]zoneRecord, error) {
	rows, err := tx.Query("SELECT LOWER(name),UPPER(type),content,ttl,priority FROM dns_records WHERE zone_id=? ORDER BY id", zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []zoneRecord{}
	for rows.Next() {
		var r zoneRecord
		if err := rows.Scan(&r.Name, &r.Type, &r.Content, &r.TTL, &r.Priority); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// publishZoneTx raises the serial and queues the zone's dns.apply in the same transaction as the
// record change, so neither goes without the other.
func publishZoneTx(tx *sql.Tx, zoneID int64) error {
	if _, err := tx.Exec("UPDATE dns_zones SET serial=serial+1,status='pending' WHERE id=?", zoneID); err != nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','queued',?)`, fmt.Sprintf(`{"zoneId":%d}`, zoneID))
	return err
}

// applyZoneTemplate: POST /api/dns/template/apply {zoneIds | all, confirm}. Without confirm it only
// says what each zone lacks. With it, the missing records are added, one transaction per zone.
func (s *Server) applyZoneTemplate(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		zoneChoice
		Confirm bool `json:"confirm"`
	}
	if !decode(w, r, &body) {
		return
	}
	zones, ok := s.chosenZones(w, "1=1", nil, body.zoneChoice)
	if !ok {
		return
	}
	template, _ := s.zoneTemplate()
	template = s.tweakedTemplate(template)
	items, total, changed, failed := []map[string]any{}, 0, 0, []string{}
	for _, z := range zones {
		add, skipped, err := s.applyTemplateToZone(z, template, body.Confirm)
		if err != nil {
			log.Printf("DNS zone template on %s: %v", z.Domain, err)
			failed = append(failed, z.Domain)
			continue
		}
		total += len(add)
		if len(add) > 0 {
			changed++
		}
		if len(add) > 0 || len(skipped) > 0 {
			items = append(items, map[string]any{"id": z.ID, "domain": z.Domain, "add": add, "skipped": skipped})
		}
	}
	if body.Confirm && changed > 0 {
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "dns.template.apply", "dns", "template", map[string]any{"zones": changed, "records": total})
	}
	writeJSON(w, 200, map[string]any{"items": items, "zones": len(zones), "zonesChanged": changed, "records": total, "failed": failed, "applied": body.Confirm})
}

// applyTemplateToZone finds what one zone lacks and, with confirm, adds it.
func (s *Server) applyTemplateToZone(z chosenZone, template []zoneRecord, confirm bool) (add []zoneRecord, skipped []string, err error) {
	ip := z.IP
	if addr, perr := netip.ParseAddr(ip); perr != nil || addr.IsLoopback() {
		ip = s.serverIP()
	}
	nameservers, nsAddresses := s.zoneNameservers(z.Domain, z.NS1, z.NS2), s.nameserverAddresses(ip)
	tx, err := s.Store.DB.Begin()
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	var id int64
	if err := tx.QueryRow("SELECT id FROM dns_zones WHERE id=? FOR UPDATE", z.ID).Scan(&id); err != nil {
		return nil, nil, err
	}
	existing, err := zoneRecordsOf(tx, z.ID)
	if err != nil {
		return nil, nil, err
	}
	// The addresses of name servers come along only when the zone gets the NS records too.
	var glue []string
	if !slices.ContainsFunc(existing, func(r zoneRecord) bool { return r.Name == "@" && r.Type == "NS" }) {
		glue = nsAddresses
	}
	add, skipped = missingZoneRecords(z.Domain, existing, renderZone(template, z.Domain, ip, nameservers, glue))
	if !confirm || len(add) == 0 {
		return add, skipped, nil
	}
	for _, r := range add {
		if _, err := tx.Exec(`INSERT INTO dns_records(zone_id,name,type,content,ttl,priority) VALUES (?,?,?,?,?,?)`, z.ID, r.Name, r.Type, r.Content, r.TTL, r.Priority); err != nil {
			return nil, nil, fmt.Errorf("%s %s: %w", r.Name, r.Type, err)
		}
	}
	if err := publishZoneTx(tx, z.ID); err != nil {
		return nil, nil, err
	}
	return add, skipped, tx.Commit()
}
