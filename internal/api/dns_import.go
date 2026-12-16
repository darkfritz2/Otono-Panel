package api

// Zone file import (Advanced Zone Editor) and the plain record list of a zone.

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"otonopanel/v3/internal/store"
)

// importDNSZone replaces every record of a zone with the records parsed from a zone
// file. It is a simple line parser: the SOA record, $ directives and record types the
// panel does not support are skipped. The swap runs in one transaction.
func (s *Server) importDNSZone(w http.ResponseWriter, r *http.Request) {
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
	var body struct {
		ZoneFile string `json:"zoneFile"`
	}
	if !decode(w, r, &body) {
		return
	}
	if strings.TrimSpace(body.ZoneFile) == "" {
		writeError(w, 400, "validation_failed", "Zone file is empty")
		return
	}
	allowed := map[string]bool{"A": true, "AAAA": true, "CNAME": true, "MX": true, "TXT": true, "NS": true, "SRV": true, "CAA": true}
	type parsedRecord struct {
		Name, Type, Content string
		TTL, Priority       int
	}
	records := []parsedRecord{}
	var bad []string // lines whose value the zone file could not load
	inSOA := false
	for _, rawLine := range strings.Split(body.ZoneFile, "\n") {
		line := strings.TrimSpace(rawLine)
		// $ directives are skipped: $INCLUDE would make the name server read another file.
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "$") {
			continue
		}
		upper := strings.ToUpper(line)
		if inSOA {
			if strings.Contains(line, ")") {
				inSOA = false
			}
			continue
		}
		if strings.Contains(upper, " IN SOA ") || strings.HasPrefix(upper, "@ IN SOA") {
			if !strings.Contains(line, ")") {
				inSOA = true
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		name := strings.ToLower(fields[0]) // a trailing dot (FQDN) is kept as written
		if !dnsNameRE.MatchString(strings.TrimSuffix(name, ".")) {
			continue
		}
		index := 1
		ttl := store.DefaultDNSTTL
		if parsed, err := strconv.Atoi(fields[index]); err == nil {
			ttl = parsed
			index++
		}
		if index < len(fields) && strings.EqualFold(fields[index], "IN") {
			index++
		}
		if index >= len(fields) {
			continue
		}
		typ := strings.ToUpper(fields[index])
		index++
		if !allowed[typ] || index >= len(fields) {
			continue
		}
		priority := 0
		if typ == "MX" {
			if parsed, err := strconv.Atoi(fields[index]); err == nil {
				priority = parsed
				index++
			}
		}
		content := strings.Join(fields[index:], " ")
		content = strings.Trim(content, "\"")
		if content == "" {
			continue
		}
		if !store.DNSContentOK(typ, content) || priority < 0 || priority > 65535 {
			if len(bad) < 5 {
				bad = append(bad, line)
			}
			continue
		}
		records = append(records, parsedRecord{Name: name, Type: typ, Content: content, TTL: ttl, Priority: priority})
	}
	// The import replaces the zone: a record left out would be lost, so nothing is changed.
	if len(bad) > 0 {
		writeError(w, 400, "validation_failed", "Invalid values, nothing imported: "+strings.Join(bad, " | "))
		return
	}
	if len(records) == 0 {
		writeError(w, 400, "validation_failed", "No valid records found")
		return
	}
	tx, err := s.Store.DB.Begin()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM dns_records WHERE zone_id=?", id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	for _, record := range records {
		if _, err := tx.Exec(`INSERT INTO dns_records(zone_id,name,type,content,ttl,priority) VALUES (?,?,?,?,?,?)`, id, record.Name, record.Type, record.Content, record.TTL, record.Priority); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
	}
	if _, err := tx.Exec("UPDATE dns_zones SET serial=serial+1,status='pending' WHERE id=?", id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if err := tx.Commit(); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_, _ = s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','queued',?)`, fmt.Sprintf(`{"zoneId":%d}`, id))
	writeJSON(w, 202, map[string]any{"records": len(records)})
}

// dnsZoneRecords lists the records of a zone the caller owns.
func (s *Server) dnsZoneRecords(w http.ResponseWriter, r *http.Request) {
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
	rows, err := s.Store.DB.Query("SELECT id,zone_id,name,type,content,ttl,priority,status FROM dns_records WHERE zone_id=? ORDER BY id", id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []store.DNSRecord{}
	for rows.Next() {
		var rec store.DNSRecord
		if rows.Scan(&rec.ID, &rec.ZoneID, &rec.Name, &rec.Type, &rec.Content, &rec.TTL, &rec.Priority, &rec.Status) == nil {
			items = append(items, rec)
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}
