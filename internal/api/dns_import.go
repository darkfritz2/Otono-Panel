package api

// Zone file import (Advanced Zone Editor) and the plain record list of a zone.

import (
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"otonopanel/v3/internal/store"
)

// zoneFileRecord is one record of an imported zone file.
type zoneFileRecord struct {
	Name, Type, Content string
	TTL, Priority       int
}

// unquotedTXTRE matches a TXT record whose value has no quotes. The panel's own export writes
// TXT this way, so a ";" in it (DKIM, DMARC) is part of the value and not a comment.
var unquotedTXTRE = regexp.MustCompile(`(?i)^\S*\s+(?:(?:IN|[0-9]\S*)\s+){0,2}TXT\s+[^"(\s]`)

// parseZoneFile reads the records of a zone file. The SOA record and $ directives are skipped
// ($INCLUDE would make the name server read another file). bad names up to five lines that
// cannot be imported: an unknown type, a bad name, TTL or value. Names come back relative to zone,
// as the panel stores them, so a record is found whichever way the file wrote it.
func parseZoneFile(zone, text string) (records []zoneFileRecord, bad []string) {
	reject := func(line string) {
		if len(line) > 200 {
			line = line[:200] + "..."
		}
		if len(bad) < 5 {
			bad = append(bad, strings.ToValidUTF8(strings.TrimSpace(line), ""))
		}
	}
	last, open, depth := "", "", 0 // the previous name; the record so far and its open "("
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, " \t\r")
		if depth == 0 {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || trimmed[0] == ';' {
				continue
			}
			if trimmed[0] == '$' {
				// Records read from another file or under another origin would be lost or misplaced.
				f := strings.Fields(trimmed)
				if !strings.EqualFold(f[0], "$TTL") && !(strings.EqualFold(f[0], "$ORIGIN") && len(f) > 1 && strings.EqualFold(f[1], zone+".")) {
					reject(line)
				}
				continue
			}
			open = ""
		}
		if depth > 0 || !unquotedTXTRE.MatchString(line) {
			clean, change := cleanZoneLine(line)
			line = clean
			depth = max(depth+change, 0)
		}
		open += line + " "
		if depth > 0 {
			continue
		}
		rest := open
		take := func() string {
			rest = strings.TrimLeft(rest, " \t")
			end := strings.IndexAny(rest, " \t")
			if end < 0 {
				end = len(rest)
			}
			token := rest[:end]
			rest = rest[end:]
			return token
		}
		// A line that starts with a space belongs to the name of the record before it.
		if open[0] != ' ' && open[0] != '\t' {
			last = strings.ToLower(take())
			if last == zone+"." {
				last = "@"
			}
			last = strings.TrimSuffix(last, "."+zone+".") // another zone's name keeps its dot and is refused
		}
		// TTL and class come in either order; both are optional.
		record := zoneFileRecord{Name: last, TTL: store.DefaultDNSTTL}
		token := take()
		for range 2 {
			if strings.EqualFold(token, "IN") {
				token = take()
			} else if ttl, ok := zoneTTL(token); ok {
				record.TTL = ttl
				token = take()
			}
		}
		record.Type = strings.ToUpper(token)
		if record.Type == "SOA" {
			continue // the panel writes its own
		}
		if record.Type == "MX" {
			before := rest
			if parsed, err := strconv.Atoi(take()); err == nil {
				record.Priority = parsed
			} else {
				rest = before
			}
		}
		record.Content = strings.TrimSpace(rest)
		ok := true
		if record.Type != "TXT" {
			record.Content = strings.Join(strings.Fields(record.Content), " ")
		} else if strings.HasPrefix(record.Content, `"`) {
			record.Content, ok = joinTXT(record.Content)
		}
		// A one-word host is relative to the zone; the panel writes every host as a full name.
		// shortcut: "mail.sub" is taken as a full name, as the panel's older exports wrote them so.
		if at := strings.LastIndex(record.Content, " ") + 1; slices.Contains([]string{"MX", "CNAME", "NS", "SRV"}, record.Type) {
			if host := record.Content[at:]; host == "@" {
				record.Content = record.Content[:at] + zone + "."
			} else if host != "" && !strings.Contains(host, ".") {
				record.Content += "." + zone + "."
			}
		}
		// DNSContentOK refuses the types the panel does not support.
		if !ok || !dnsNameRE.MatchString(record.Name) || !store.DNSContentOK(record.Type, record.Content) || record.Priority < 0 || record.Priority > 65535 {
			reject(open)
			continue
		}
		records = append(records, record)
	}
	if depth > 0 {
		reject(open) // a "(" that is never closed
	}
	return records, bad
}

// cleanZoneLine removes the comment and the parentheses outside quotes, and returns how many
// more "(" than ")" the line has.
func cleanZoneLine(line string) (string, int) {
	out, depth, quoted := []byte{}, 0, false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '\\' && i+1 < len(line):
			out = append(out, c, line[i+1])
			i++
		case c == '"':
			quoted = !quoted
			out = append(out, c)
		case quoted:
			out = append(out, c)
		case c == ';':
			return string(out), depth
		case c == '(':
			depth++
			out = append(out, ' ')
		case c == ')':
			depth--
			out = append(out, ' ')
		default:
			out = append(out, c)
		}
	}
	return string(out), depth
}

// zoneTTL reads a TTL: seconds, or numbers with units such as 1h or 1d12h. 0 means the default,
// as in the record editor.
func zoneTTL(token string) (int, bool) {
	if token == "" || token[0] < '0' || token[0] > '9' {
		return 0, false
	}
	units := map[rune]int{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}
	total, number, digits := 0, 0, false
	for _, c := range strings.ToLower(token) {
		if c >= '0' && c <= '9' {
			number, digits = number*10+int(c-'0'), true
		} else if unit := units[c]; unit > 0 && digits {
			total, number, digits = total+number*unit, 0, false
		} else {
			return 0, false
		}
		if number > math.MaxInt32 || total > math.MaxInt32 {
			return 0, false // RFC 2181: at most 2^31-1
		}
	}
	if total += number; total > math.MaxInt32 {
		return 0, false
	}
	if total == 0 {
		total = store.DefaultDNSTTL
	}
	return total, true
}

// joinTXT joins the quoted strings of a TXT value ("a" "b" is ab) and resolves the escapes.
func joinTXT(value string) (string, bool) {
	out, quoted := []byte{}, false
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c == '"':
			quoted = !quoted
		case !quoted:
			if c != ' ' && c != '\t' {
				return "", false
			}
		case c == '\\':
			if i+3 < len(value) {
				if n, err := strconv.ParseUint(value[i+1:i+4], 10, 8); err == nil { // \DDD
					out = append(out, byte(n))
					i += 3
					continue
				}
			}
			if i++; i < len(value) {
				out = append(out, value[i])
			}
		default:
			out = append(out, c)
		}
	}
	return string(out), !quoted
}

// importDNSZone replaces every record of a zone with the records parsed from a zone
// file, or changes nothing when a line cannot be imported. The swap runs in one transaction.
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
	var domain string
	if err := s.Store.DB.QueryRow("SELECT domain FROM dns_zones WHERE id=?", id).Scan(&domain); err != nil {
		writeError(w, 404, "not_found", "Zone not found")
		return
	}
	records, bad := parseZoneFile(domain, body.ZoneFile)
	auditNote(r, "domain", domain)
	auditNote(r, "records", len(records))
	// The import replaces the zone: a record left out would be lost, so nothing is changed.
	if len(bad) > 0 {
		writeError(w, 400, "validation_failed", "These lines cannot be imported, so nothing was changed: "+strings.Join(bad, " | "))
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
