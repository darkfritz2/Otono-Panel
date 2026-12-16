package main

// cPanel zone files (dnszones/<domain>.db in an account archive) read into records, so an
// import keeps the zone's own records (subdomains, TXT, SRV): the panel's zone editor and
// dns.apply work from the database, which rewrites the zone file. The worker decides which
// records to keep (cPanel's own names are dropped, the old server's IP becomes the new one).

import (
	"errors"
	"strconv"
	"strings"
)

type cpZoneRecord struct {
	Name     string `json:"name"` // relative to the zone, "@" for the apex
	Type     string `json:"type"`
	Content  string `json:"content"`
	TTL      int    `json:"ttl"`
	Priority int    `json:"priority"`
}

const cpZoneMaxRecords = 5000

// parseCPanelZone reads a BIND master file of zone. Types other than A, AAAA, CNAME, MX,
// TXT, SRV, CAA and NS are left out (SOA is the panel's own).
func parseCPanelZone(zone, text string) ([]cpZoneRecord, error) {
	zone = strings.ToLower(strings.TrimSuffix(zone, "."))
	origin, ttl, owner := zone, 14400, zone
	var records []cpZoneRecord
	for _, line := range zoneLogicalLines(text) {
		fields := zoneFields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "$TTL":
			if len(fields) > 1 {
				if v, err := strconv.Atoi(fields[1]); err == nil && v > 0 {
					ttl = v
				}
			}
			continue
		case "$ORIGIN":
			if len(fields) > 1 {
				origin = strings.ToLower(strings.TrimSuffix(absoluteName(fields[1], origin), "."))
			}
			continue
		case "$INCLUDE", "$GENERATE":
			continue
		}
		// A line that starts with blank space has the previous owner.
		if line[0] != ' ' && line[0] != '\t' {
			owner = strings.TrimSuffix(absoluteName(fields[0], origin), ".")
			fields = fields[1:]
		}
		recTTL := ttl
		for len(fields) > 0 {
			if v, err := strconv.Atoi(fields[0]); err == nil {
				recTTL = v
				fields = fields[1:]
			} else if strings.EqualFold(fields[0], "IN") {
				fields = fields[1:]
			} else {
				break
			}
		}
		if len(fields) < 2 {
			continue
		}
		typ, data := strings.ToUpper(fields[0]), fields[1:]
		name := relativeName(strings.ToLower(owner), zone)
		if name == "" {
			continue // outside the zone
		}
		rec := cpZoneRecord{Name: name, Type: typ, TTL: recTTL}
		switch typ {
		case "A", "AAAA":
			rec.Content = data[0]
		case "CNAME", "NS":
			rec.Content = strings.TrimSuffix(absoluteName(data[0], origin), ".")
		case "MX":
			if len(data) < 2 {
				continue
			}
			p, err := strconv.Atoi(data[0])
			if err != nil {
				continue
			}
			rec.Priority, rec.Content = p, strings.TrimSuffix(absoluteName(data[1], origin), ".")
		case "TXT":
			var b strings.Builder
			for _, f := range data {
				b.WriteString(unquoteZone(f))
			}
			rec.Content = b.String()
		case "SRV":
			// Stored as the panel stores it: "priority weight port target." (dns.apply
			// writes the content as it is, so the target keeps its final dot).
			if len(data) < 4 {
				continue
			}
			rec.Content = strings.Join(data[:3], " ") + " " + absoluteName(data[3], origin)
		case "CAA":
			rec.Content = strings.Join(data, " ")
		default:
			continue
		}
		if rec.Content == "" || len(rec.Content) > 4000 || strings.ContainsAny(rec.Content, "\r\n") {
			continue
		}
		if len(records) >= cpZoneMaxRecords {
			return records, errors.New("zone has too many records")
		}
		records = append(records, rec)
	}
	return records, nil
}

// zoneLogicalLines drops comments and joins the lines of a "( ... )" group.
func zoneLogicalLines(text string) []string {
	var out []string
	var cur strings.Builder
	depth := 0
	for _, raw := range strings.Split(text, "\n") {
		inQuote, escaped := false, false
		var line strings.Builder
	scan:
		for _, r := range raw {
			switch {
			case escaped:
				escaped = false
			case r == '\\':
				escaped = true
			case r == '"':
				inQuote = !inQuote
			case r == ';' && !inQuote:
				break scan
			case r == '(' && !inQuote:
				depth++
				r = ' '
			case r == ')' && !inQuote:
				depth--
				r = ' '
			}
			line.WriteRune(r)
		}
		if cur.Len() == 0 {
			cur.WriteString(strings.TrimRight(line.String(), " \t\r"))
		} else {
			cur.WriteString(" " + strings.TrimSpace(line.String()))
		}
		if depth <= 0 {
			depth = 0
			if strings.TrimSpace(cur.String()) != "" {
				out = append(out, cur.String())
			}
			cur.Reset()
		}
	}
	return out
}

// zoneFields splits a line on blank space; a quoted string stays one field, quotes kept.
func zoneFields(line string) []string {
	var fields []string
	var cur strings.Builder
	inQuote, escaped, has := false, false, false
	for _, r := range line {
		switch {
		case escaped:
			escaped = false
			cur.WriteRune(r)
		case r == '\\':
			escaped = true
			cur.WriteRune(r)
		case r == '"':
			inQuote = !inQuote
			cur.WriteRune(r)
			has = true
		case (r == ' ' || r == '\t' || r == '\r') && !inQuote:
			if has {
				fields = append(fields, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(r)
			has = true
		}
	}
	if has {
		fields = append(fields, cur.String())
	}
	return fields
}

// unquoteZone removes the quotes of a TXT string and its \" \; \\ escapes.
func unquoteZone(s string) string {
	s = strings.TrimSuffix(strings.TrimPrefix(s, `"`), `"`)
	var b strings.Builder
	escaped := false
	for _, r := range s {
		if !escaped && r == '\\' {
			escaped = true
			continue
		}
		escaped = false
		b.WriteRune(r)
	}
	return b.String()
}

// absoluteName is name with a final dot: "@" is the origin, a name without a dot at the
// end is below the origin.
func absoluteName(name, origin string) string {
	if name == "@" {
		return origin + "."
	}
	if strings.HasSuffix(name, ".") {
		return name
	}
	return name + "." + origin + "."
}

// relativeName is owner below zone ("@" for the apex), "" outside it.
func relativeName(owner, zone string) string {
	if owner == zone {
		return "@"
	}
	if strings.HasSuffix(owner, "."+zone) {
		return strings.TrimSuffix(owner, "."+zone)
	}
	return ""
}
