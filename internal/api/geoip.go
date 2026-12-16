package api

// GeoIP (admin): database status and update, address lookup, and CIDR overrides that
// assign a country to a network by hand.

import (
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

// geoipStatus returns the state of the GeoIP database and its source.
func (s *Server) geoipStatus(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	status := s.GeoIP.Status()
	status["lastUpdate"] = s.Store.Setting("geoip.last_update", "")
	status["lastSource"] = s.Store.Setting("geoip.last_source", "")
	if path, ok := status["path"].(string); ok {
		if raw, err := os.ReadFile(path + ".source"); err == nil {
			status["source"] = strings.TrimSpace(string(raw))
		} else if raw, err := os.ReadFile(strings.TrimSuffix(path, "/dbip-country-lite.mmdb") + "/source.txt"); err == nil {
			status["source"] = strings.TrimSpace(string(raw))
		}
	}
	writeJSON(w, 200, status)
}

// updateGeoIP queues a download of the GeoIP database.
func (s *Server) updateGeoIP(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	_, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('geoip.update','queued','{}')`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "geoip.update", "geoip", "database", nil)
	writeJSON(w, 202, map[string]any{"status": "queued"})
}

// geoipLookup shows the country and login policy of one address, and where they come from.
func (s *Server) geoipLookup(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	value := strings.TrimSpace(r.URL.Query().Get("ip"))
	addr, err := netip.ParseAddr(value)
	if err != nil {
		writeError(w, 400, "validation_failed", "Invalid IP")
		return
	}
	country, policy := s.countryPolicy(value)
	source := ""
	if rows, err := s.Store.DB.Query("SELECT cidr FROM geoip_overrides"); err == nil {
		for rows.Next() {
			var cidr string
			if rows.Scan(&cidr) == nil {
				if prefix, ok := parsePrefix(cidr); ok && prefix.Contains(addr) {
					source = "override"
					break
				}
			}
		}
		rows.Close()
	}
	if source == "" {
		var count int
		_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM country_cidrs").Scan(&count)
		if count > 0 {
			source = "country-cidr"
		}
	}
	if source == "" && country != "" {
		source = "geoip"
	}
	writeJSON(w, 200, map[string]any{"ip": addr.String(), "country": country, "policy": policy, "source": source})
}

// listGeoIPOverrides returns the manual CIDR-to-country overrides.
func (s *Server) listGeoIPOverrides(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query("SELECT id,cidr,country_code,note,created_at FROM geoip_overrides ORDER BY cidr")
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var cidr, country, note string
		var created time.Time
		if rows.Scan(&id, &cidr, &country, &note, &created) == nil {
			items = append(items, map[string]any{"id": id, "cidr": cidr, "country": country, "note": note, "createdAt": created})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// addGeoIPOverride adds one override.
func (s *Server) addGeoIPOverride(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct{ CIDR, Country, Note string }
	if !decode(w, r, &body) {
		return
	}
	body.Country = strings.ToUpper(strings.TrimSpace(body.Country))
	if _, ok := parsePrefix(strings.TrimSpace(body.CIDR)); !ok || len(body.Country) != 2 {
		writeError(w, 400, "validation_failed", "Invalid CIDR or country code")
		return
	}
	_, err := s.Store.DB.Exec("INSERT INTO geoip_overrides(cidr,country_code,note) VALUES (?,?,?)", strings.TrimSpace(body.CIDR), body.Country, body.Note)
	if err != nil {
		writeError(w, 409, "conflict", "Override already exists")
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true})
}

// deleteGeoIPOverride removes one override.
func (s *Server) deleteGeoIPOverride(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid override")
		return
	}
	_, _ = s.Store.DB.Exec("DELETE FROM geoip_overrides WHERE id=?", id)
	writeJSON(w, 200, map[string]any{"ok": true})
}
