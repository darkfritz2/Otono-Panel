package api

// Changing the TTL of many zones at once (Change TTL page), and the choice of zones it shares
// with the zone template.

import (
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// zoneChoice is the part of a request that picks zones: the listed ones, or all the caller reaches.
type zoneChoice struct {
	ZoneIDs []int64 `json:"zoneIds"`
	All     bool    `json:"all"`
}

type chosenZone struct {
	ID       int64
	Domain   string
	IP       string
	NS1, NS2 string // of the account's reseller
}

// zonesFrom joins what dnsBulkScope's condition names. Zones of terminated accounts are gone from
// the name server; a zone kept without an account is an administrator's.
const zonesFrom = ` FROM dns_zones z LEFT JOIN accounts a ON a.id=z.account_id LEFT JOIN resellers rs ON rs.id=a.reseller_id
	WHERE z.status<>'terminated' AND (a.id IS NULL OR a.status<>'terminated') AND `

// dnsBulkScope is the condition (for zonesFrom) of the zones the caller may change in bulk: every
// zone for an administrator, those of all its own customers for a reseller that may manage DNS,
// and its own for an account.
func (s *Server) dnsBulkScope(w http.ResponseWriter, r *http.Request) (where string, args []any, ok bool) {
	u := currentUser(r)
	if u != nil && u.Role == "reseller" {
		reseller, err := s.resellerByUser(u.ID)
		if err != nil || reseller.Status != "active" {
			writeError(w, http.StatusForbidden, "forbidden", "Active reseller profile required")
			return "", nil, false
		}
		if !hasPrivilege(reseller, "manage_dns") {
			writeError(w, http.StatusForbidden, "forbidden", "manage_dns privilege required")
			return "", nil, false
		}
		return "a.reseller_id=? AND a.status IN ('active','suspended')", []any{reseller.ID}, true
	}
	scope, ok := s.accountScope(w, r, "zone_editor")
	if !ok {
		return "", nil, false
	}
	if scope == 0 {
		return "1=1", nil, true
	}
	return "z.account_id=?", []any{scope}, true
}

// chosenZones returns the chosen zones inside the scope. An id outside it refuses the request, with
// the same answer for a foreign zone and for one that does not exist.
func (s *Server) chosenZones(w http.ResponseWriter, where string, args []any, choice zoneChoice) ([]chosenZone, bool) {
	if !choice.All {
		slices.Sort(choice.ZoneIDs)
		choice.ZoneIDs = slices.Compact(choice.ZoneIDs)
		if len(choice.ZoneIDs) == 0 {
			writeError(w, 400, "validation_failed", "Choose at least one zone")
			return nil, false
		}
		ids := make([]string, len(choice.ZoneIDs))
		for i, id := range choice.ZoneIDs {
			ids[i] = strconv.FormatInt(id, 10)
		}
		where += " AND z.id IN (" + strings.Join(ids, ",") + ")" // numbers only
	}
	rows, err := s.Store.DB.Query("SELECT z.id,z.domain,COALESCE(a.ip_address,''),COALESCE(rs.nameserver1,''),COALESCE(rs.nameserver2,'')"+zonesFrom+where+" ORDER BY z.domain", args...)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return nil, false
	}
	defer rows.Close()
	zones := []chosenZone{}
	for rows.Next() {
		var z chosenZone
		if err := rows.Scan(&z.ID, &z.Domain, &z.IP, &z.NS1, &z.NS2); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return nil, false
		}
		zones = append(zones, z)
	}
	if err := rows.Err(); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return nil, false
	}
	if !choice.All && len(zones) != len(choice.ZoneIDs) {
		writeError(w, 404, "not_found", "One of the zones was not found: reload the page")
		return nil, false
	}
	return zones, true
}

// listZoneTTLs: GET /api/dns/ttl. The zones the caller may change, with the shortest and longest
// TTL of their records.
func (s *Server) listZoneTTLs(w http.ResponseWriter, r *http.Request) {
	where, args, ok := s.dnsBulkScope(w, r)
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT z.id,z.domain,COALESCE(a.domain,''),
		(SELECT COUNT(*) FROM dns_records d WHERE d.zone_id=z.id),
		(SELECT COALESCE(MIN(d.ttl),0) FROM dns_records d WHERE d.zone_id=z.id),
		(SELECT COALESCE(MAX(d.ttl),0) FROM dns_records d WHERE d.zone_id=z.id)`+zonesFrom+where+" ORDER BY z.domain", args...)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, records, shortest, longest int64
		var domain, account string
		if rows.Scan(&id, &domain, &account, &records, &shortest, &longest) == nil {
			items = append(items, map[string]any{"id": id, "domain": domain, "account": account, "records": records, "minTtl": shortest, "maxTtl": longest})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items, "min": minDNSTTL, "max": maxDNSTTL})
}

// ttlTypes are the record types a TTL change may be limited to.
var ttlTypes = []string{"A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA"}

// ttlFilter is the condition of the records a TTL change touches, shared by the preview and the
// change itself.
func ttlFilter(ttl int, types []string) (where string, args []any, problem string) {
	if ttl < minDNSTTL || ttl > maxDNSTTL {
		return "", nil, fmt.Sprintf("The TTL must be %d seconds (1 minute) to %d seconds (1 week)", minDNSTTL, maxDNSTTL)
	}
	where, args = "ttl<>?", []any{ttl}
	if len(types) > 0 {
		for _, t := range types {
			if !slices.Contains(ttlTypes, t) {
				return "", nil, "Unknown record type " + t
			}
			args = append(args, t)
		}
		where += " AND type IN (?" + strings.Repeat(",?", len(types)-1) + ")"
	}
	return where, args, ""
}

// changeZoneTTLs: POST /api/dns/ttl {zoneIds | all, ttl, types, confirm}. Without confirm it only
// counts. oldTtl is the longest TTL that changes: other servers may keep the old records that long.
func (s *Server) changeZoneTTLs(w http.ResponseWriter, r *http.Request) {
	scope, scopeArgs, ok := s.dnsBulkScope(w, r)
	if !ok {
		return
	}
	var body struct {
		zoneChoice
		TTL     int      `json:"ttl"`
		Types   []string `json:"types"`
		Confirm bool     `json:"confirm"`
	}
	if !decode(w, r, &body) {
		return
	}
	filter, filterArgs, problem := ttlFilter(body.TTL, body.Types)
	if problem != "" {
		writeError(w, 400, "validation_failed", problem)
		return
	}
	zones, ok := s.chosenZones(w, scope, scopeArgs, body.zoneChoice)
	if !ok {
		return
	}
	var records, oldTTL int64
	changed, failed := 0, []string{}
	for _, z := range zones {
		n, longest, err := s.zoneTTLChange(z.ID, body.TTL, filter, filterArgs, body.Confirm)
		if err != nil {
			log.Printf("TTL of %s: %v", z.Domain, err)
			failed = append(failed, z.Domain)
			continue
		}
		if n > 0 {
			changed++
			records += n
			oldTTL = max(oldTTL, longest)
		}
	}
	if body.Confirm && changed > 0 {
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "dns.ttl", "dns", "zones", map[string]any{"zones": changed, "records": records, "ttl": body.TTL, "types": body.Types})
	}
	writeJSON(w, 200, map[string]any{"zones": len(zones), "zonesChanged": changed, "records": records, "oldTtl": oldTTL, "failed": failed, "applied": body.Confirm})
}

// zoneTTLChange counts the records of one zone the change touches and, with confirm, changes them.
func (s *Server) zoneTTLChange(zoneID int64, ttl int, filter string, filterArgs []any, confirm bool) (records, longest int64, err error) {
	tx, err := s.Store.DB.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	args := append([]any{zoneID}, filterArgs...)
	if err := tx.QueryRow("SELECT COUNT(*),COALESCE(MAX(ttl),0) FROM dns_records WHERE zone_id=? AND "+filter, args...).Scan(&records, &longest); err != nil {
		return 0, 0, err
	}
	if !confirm || records == 0 {
		return records, longest, nil
	}
	if _, err := tx.Exec("UPDATE dns_records SET ttl=? WHERE zone_id=? AND "+filter, append([]any{ttl}, args...)...); err != nil {
		return 0, 0, err
	}
	if err := publishZoneTx(tx, zoneID); err != nil {
		return 0, 0, err
	}
	return records, longest, tx.Commit()
}
