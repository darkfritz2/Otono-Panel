package api

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/netip"
	"strconv"
	"strings"

	"otonopanel/v3/internal/store"
)

// Reverse DNS: zones under in-addr.arpa / ip6.arpa that the provider delegated to this
// server, with PTR records per address. Without that delegation the zone is served but
// nobody asks this server; the PTR check (GET /api/server/ptr) shows what resolvers see.

// reverseName is the full reverse lookup name of an address.
func reverseName(addr netip.Addr) string {
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
	}
	b := addr.As16()
	nibbles := hex.EncodeToString(b[:])
	labels := make([]string, 0, 32)
	for i := len(nibbles) - 1; i >= 0; i-- {
		labels = append(labels, string(nibbles[i]))
	}
	return strings.Join(labels, ".") + ".ip6.arpa"
}

// reverseZone maps a network to its reverse zone. IPv4 needs /8, /16 or /24; IPv6 a
// nibble boundary between /16 and /124 (classless delegation is not supported).
func reverseZone(network string) (netip.Prefix, string, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(network))
	if err != nil {
		return netip.Prefix{}, "", fmt.Errorf("invalid network")
	}
	prefix = prefix.Masked()
	full := strings.Split(reverseName(prefix.Addr()), ".")
	if prefix.Addr().Is4() {
		if prefix.Bits() != 8 && prefix.Bits() != 16 && prefix.Bits() != 24 {
			return netip.Prefix{}, "", fmt.Errorf("IPv4 reverse zones need a /8, /16 or /24 network")
		}
		return prefix, strings.Join(full[(32-prefix.Bits())/8:], "."), nil
	}
	if prefix.Addr().Is4In6() || prefix.Bits()%4 != 0 || prefix.Bits() < 16 || prefix.Bits() > 124 {
		return netip.Prefix{}, "", fmt.Errorf("IPv6 reverse zones need a prefix length that is a multiple of 4, from /16 to /124")
	}
	return prefix, strings.Join(full[(128-prefix.Bits())/4:], "."), nil
}

type reverseZoneRow struct {
	id                                   int64
	network, zone, primaryNS, adminEmail string
	serial                               int64
}

func (s *Server) reverseZoneByID(id int64) (reverseZoneRow, error) {
	var z reverseZoneRow
	err := s.Store.DB.QueryRow("SELECT id,network,zone,primary_ns,admin_email,serial FROM reverse_zones WHERE id=?", id).Scan(&z.id, &z.network, &z.zone, &z.primaryNS, &z.adminEmail, &z.serial)
	return z, err
}

// applyReverseZone bumps the serial and writes the zone through the local agent.
func (s *Server) applyReverseZone(w http.ResponseWriter, id int64) (map[string]any, bool) {
	payload, err := s.reverseZonePayload(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, 404, "not_found", "Zone not found")
		return nil, false
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return nil, false
	}
	return s.serverCall(w, "dns.apply", payload)
}

// reverseZonePayload bumps the serial and is what the agent writes the zone from.
func (s *Server) reverseZonePayload(id int64) (map[string]any, error) {
	if _, err := s.Store.DB.Exec("UPDATE reverse_zones SET serial=serial+1 WHERE id=?", id); err != nil {
		return nil, err
	}
	z, err := s.reverseZoneByID(id)
	if err != nil {
		return nil, err
	}
	records := []map[string]any{{"name": "@", "type": "NS", "content": z.primaryNS, "ttl": store.DefaultDNSTTL}}
	rows, err := s.Store.DB.Query("SELECT address,ptr FROM reverse_records WHERE zone_id=? ORDER BY id", id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var address, ptr string
		if rows.Scan(&address, &ptr) != nil {
			continue
		}
		addr, err := netip.ParseAddr(address)
		if err != nil {
			continue
		}
		name := strings.TrimSuffix(reverseName(addr), "."+z.zone)
		records = append(records, map[string]any{"name": name, "type": "PTR", "content": ptr, "ttl": store.DefaultDNSTTL})
	}
	rows.Close()
	return map[string]any{"domain": z.zone, "primaryNs": z.primaryNS, "adminEmail": z.adminEmail, "serial": z.serial, "records": records, "reverse": true}, nil
}

func (s *Server) reverseZones(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		rows, err := s.Store.DB.Query("SELECT id,network,zone,primary_ns,admin_email,serial FROM reverse_zones ORDER BY zone")
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		zones := []map[string]any{}
		ids := []int64{}
		for rows.Next() {
			var z reverseZoneRow
			if rows.Scan(&z.id, &z.network, &z.zone, &z.primaryNS, &z.adminEmail, &z.serial) == nil {
				zones = append(zones, map[string]any{"id": z.id, "network": z.network, "zone": z.zone, "primaryNs": z.primaryNS, "adminEmail": z.adminEmail, "serial": z.serial, "records": []map[string]any{}})
				ids = append(ids, z.id)
			}
		}
		rows.Close()
		for i, id := range ids {
			list := []map[string]any{}
			if recs, err := s.Store.DB.Query("SELECT address,ptr FROM reverse_records WHERE zone_id=? ORDER BY id", id); err == nil {
				for recs.Next() {
					var address, ptr string
					if recs.Scan(&address, &ptr) == nil {
						list = append(list, map[string]any{"address": address, "ptr": ptr})
					}
				}
				recs.Close()
			}
			zones[i]["records"] = list
		}
		writeJSON(w, 200, map[string]any{"zones": zones})
		return
	}
	var body struct {
		Network    string `json:"network"`
		PrimaryNS  string `json:"primaryNs"`
		AdminEmail string `json:"adminEmail"`
	}
	if !decode(w, r, &body) {
		return
	}
	prefix, zone, err := reverseZone(body.Network)
	if err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	primary := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(body.PrimaryNS)), ".")
	if !dnsDomainRE.MatchString(primary) {
		writeError(w, 400, "validation_failed", "Primary nameserver must be a host name")
		return
	}
	email := strings.TrimSpace(body.AdminEmail)
	if email == "" {
		email = "hostmaster@" + primary
	}
	if addr, err := mail.ParseAddress(email); err != nil || addr.Address != email || strings.ContainsAny(email, " ;\"") {
		writeError(w, 400, "validation_failed", "Invalid admin email")
		return
	}
	// The SOA mailbox turns "@" into "."; a dot before the "@" would read as a label break.
	if strings.Contains(email[:strings.LastIndex(email, "@")], ".") {
		writeError(w, 400, "validation_failed", "The admin email may not have a dot before the @")
		return
	}
	var clash int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM dns_zones WHERE domain=?", zone).Scan(&clash)
	if clash > 0 {
		writeError(w, 409, "conflict", "An account zone uses this name")
		return
	}
	res, err := s.Store.DB.Exec("INSERT INTO reverse_zones(network,zone,primary_ns,admin_email) VALUES (?,?,?,?)", prefix.String(), zone, primary, email)
	if err != nil {
		writeError(w, 409, "conflict", "This reverse zone exists")
		return
	}
	id, _ := res.LastInsertId()
	if _, ok := s.applyReverseZone(w, id); !ok {
		_, _ = s.Store.DB.Exec("DELETE FROM reverse_zones WHERE id=?", id)
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "dns.reverse.create", "reverse_zone", strconv.FormatInt(id, 10), map[string]any{"network": prefix.String(), "zone": zone})
	writeJSON(w, 201, map[string]any{"id": id, "network": prefix.String(), "zone": zone})
}

func (s *Server) deleteReverseZone(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid zone")
		return
	}
	z, err := s.reverseZoneByID(id)
	if err != nil {
		writeError(w, 404, "not_found", "Zone not found")
		return
	}
	if _, ok := s.serverCall(w, "dns.remove", map[string]any{"domain": z.zone}); !ok {
		return
	}
	_, _ = s.Store.DB.Exec("DELETE FROM reverse_zones WHERE id=?", id)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "dns.reverse.delete", "reverse_zone", strconv.FormatInt(id, 10), map[string]any{"zone": z.zone})
	writeJSON(w, 200, map[string]any{"removed": true})
}

// reverseRecord sets (PUT {address, ptr}) or removes (DELETE ?address=) one PTR record.
func (s *Server) reverseRecord(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid zone")
		return
	}
	z, err := s.reverseZoneByID(id)
	if err != nil {
		writeError(w, 404, "not_found", "Zone not found")
		return
	}
	network, _ := netip.ParsePrefix(z.network)
	address := r.URL.Query().Get("address")
	var ptr string
	if r.Method == http.MethodPut {
		var body struct {
			Address string `json:"address"`
			PTR     string `json:"ptr"`
		}
		if !decode(w, r, &body) {
			return
		}
		address = body.Address
		ptr = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(body.PTR)), ".")
		if !dnsDomainRE.MatchString(ptr) {
			writeError(w, 400, "validation_failed", "PTR must be a host name")
			return
		}
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil || addr.Zone() != "" {
		writeError(w, 400, "validation_failed", "Invalid address")
		return
	}
	addr = addr.Unmap()
	if !network.Contains(addr) {
		writeError(w, 400, "validation_failed", "Address is outside "+z.network)
		return
	}
	if r.Method == http.MethodPut {
		_, err = s.Store.DB.Exec("INSERT INTO reverse_records(zone_id,address,ptr) VALUES (?,?,?) ON DUPLICATE KEY UPDATE ptr=VALUES(ptr)", id, addr.String(), ptr)
	} else {
		_, err = s.Store.DB.Exec("DELETE FROM reverse_records WHERE zone_id=? AND address=?", id, addr.String())
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if _, ok := s.applyReverseZone(w, id); !ok {
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "dns.reverse.record", "reverse_zone", strconv.FormatInt(id, 10), map[string]any{"address": addr.String(), "ptr": ptr})
	writeJSON(w, 200, map[string]any{"address": addr.String(), "ptr": ptr})
}
