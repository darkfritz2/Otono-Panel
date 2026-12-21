package api

// Brute-force protection: failed sign-ins per user name and per address, the
// address allowlist, and country policies from manual CIDRs, overrides and the GeoIP database.

import (
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/securitysched"
)

// parsePrefix accepts a CIDR, or one address as a /32 or /128.
func parsePrefix(value string) (netip.Prefix, bool) {
	if strings.Contains(value, "/") {
		p, err := netip.ParsePrefix(value)
		return p, err == nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

// ipAllowed reports whether ip is on the allowlist. Such addresses are never blocked.
func (s *Server) ipAllowed(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	rows, err := s.Store.DB.Query("SELECT cidr FROM security_allowlist")
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var cidr string
		if rows.Scan(&cidr) == nil {
			if prefix, ok := parsePrefix(cidr); ok && prefix.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// policyForCountry returns the stored policy of a country, or "unspecified".
func (s *Server) policyForCountry(code string) string {
	var policy string
	if err := s.Store.DB.QueryRow("SELECT policy FROM country_policies WHERE country_code=?", code).Scan(&policy); err != nil {
		return "unspecified"
	}
	return policy
}

// countryPolicy returns the country of ip and its policy. Order: manual override, then the
// most specific administrator CIDR, then the GeoIP database.
func (s *Server) countryPolicy(ip string) (string, string) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", ""
	}
	// Manual override table has highest priority.
	overrideRows, err := s.Store.DB.Query("SELECT country_code,cidr FROM geoip_overrides")
	if err == nil {
		bestBits := -1
		bestOverride := ""
		for overrideRows.Next() {
			var country, cidr string
			if overrideRows.Scan(&country, &cidr) != nil {
				continue
			}
			prefix, ok := parsePrefix(cidr)
			if !ok || !prefix.Contains(addr) {
				continue
			}
			if prefix.Bits() > bestBits {
				bestBits = prefix.Bits()
				bestOverride = country
			}
		}
		overrideRows.Close()
		if bestOverride != "" {
			return bestOverride, s.policyForCountry(bestOverride)
		}
	}
	rows, err := s.Store.DB.Query(`SELECT cc.country_code,cc.cidr,COALESCE(cp.policy,'unspecified')
		FROM country_cidrs cc LEFT JOIN country_policies cp ON cp.country_code=cc.country_code`)
	if err != nil {
		return "", ""
	}
	defer rows.Close()
	bestBits := -1
	bestCountry, bestPolicy := "", ""
	for rows.Next() {
		var country, cidr, policy string
		if rows.Scan(&country, &cidr, &policy) != nil {
			continue
		}
		prefix, ok := parsePrefix(cidr)
		if !ok || !prefix.Contains(addr) {
			continue
		}
		if prefix.Bits() > bestBits {
			bestBits = prefix.Bits()
			bestCountry = country
			bestPolicy = policy
		}
	}
	if bestCountry != "" {
		return bestCountry, bestPolicy
	}
	if s.GeoIP != nil {
		if country, ok := s.GeoIP.Lookup(addr); ok {
			return country, s.policyForCountry(country)
		}
	}
	return "", ""
}

// settingInt reads a numeric setting. JSON stores numbers as float64.
func settingInt(s *Server, key string, fallback int) int {
	switch value := s.Store.Setting(key, fallback).(type) {
	case float64:
		return int(value)
	case int:
		return value
	case string:
		if parsed, err := strconv.Atoi(value); err == nil {
			return parsed
		}
	}
	return fallback
}

// loginBlocked returns why a sign-in from ip as username is refused, or "". Allowlisted
// addresses skip every check. The counts cover panel sign-ins only.
func (s *Server) loginBlocked(ip, username string) string {
	return s.loginBlockedOver(ip, username, 0)
}

// loginBlockedOver is loginBlocked for a caller that has already recorded own failures for
// this try (login counts the try before it checks the password).
func (s *Server) loginBlockedOver(ip, username string, own int) string {
	if s.ipAllowed(ip) {
		return ""
	}
	if _, policy := s.countryPolicy(ip); policy == "blacklisted" {
		return "country_blacklisted"
	}
	accountWindow := time.Now().UTC().Add(-time.Duration(settingInt(s, "security.account_window_minutes", 15)) * time.Minute)
	ipWindow := time.Now().UTC().Add(-time.Duration(settingInt(s, "security.ip_window_minutes", 5)) * time.Minute)
	var accountFailures, ipFailures int
	// Service log ingestion is recorded and displayed separately. It must not
	// lock the panel account, because no service-level interceptor is installed
	// for SSH/Dovecot/Postfix/Pure-FTPd in this build.
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM login_failures WHERE username=? AND service='panel' AND created_at > ?", username, accountWindow).Scan(&accountFailures)
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM login_failures WHERE ip=? AND service='panel' AND created_at > ?", ip, ipWindow).Scan(&ipFailures)
	// Names starting with "#" are internal keys (password reset); anyone can send them as a
	// sign-in name, so a per-name lock on them would lock everyone out.
	// The lock on a name does not hold for an address that user has signed in from in the last
	// 90 days: otherwise anyone could keep "admin" locked out with 8 wrong passwords per window.
	// The limit per address still applies there.
	if !strings.HasPrefix(username, "#") && accountFailures-own >= settingInt(s, "security.account_max_failures", 8) && !s.knownAddress(ip, username) {
		return "account_locked"
	}
	if ipFailures-own >= settingInt(s, "security.ip_max_failures", 25) {
		return "ip_locked"
	}
	return ""
}

// loginSlots counts the sign-ins in progress per address: one address gets 4 at a time, so it
// cannot fill the queue for password checks alone.
var loginSlots = struct {
	sync.Mutex
	n map[string]int
}{n: map[string]int{}}

// loginSlot takes a slot for ip; the caller runs release when ok.
func loginSlot(ip string) (release func(), ok bool) {
	loginSlots.Lock()
	defer loginSlots.Unlock()
	if loginSlots.n[ip] >= 4 {
		return nil, false
	}
	loginSlots.n[ip]++
	return func() {
		loginSlots.Lock()
		defer loginSlots.Unlock()
		if loginSlots.n[ip]--; loginSlots.n[ip] <= 0 {
			delete(loginSlots.n, ip)
		}
	}, true
}

// knownAddress reports whether username signed in from ip before (audit log, 90 days).
func (s *Server) knownAddress(ip, username string) bool {
	var one int
	return s.Store.DB.QueryRow(`SELECT 1 FROM audit_logs WHERE actor_name=? AND action='auth.login'
		AND JSON_VALUE(metadata,'$.ip')=? AND created_at > UTC_TIMESTAMP(3) - INTERVAL 90 DAY LIMIT 1`, username, ip).Scan(&one) == nil
}

// recordTry stores a sign-in try as a failure before the password is checked and returns its
// row; forgetTry removes it after a success. Counting first closes the gap in which a burst of
// parallel tries all passed the limit.
func (s *Server) recordTry(ip, username string) int64 {
	res, err := s.Store.DB.Exec("INSERT INTO login_failures(username,ip,service) VALUES (?,?,'panel')", username, ip)
	if err != nil {
		log.Printf("login failure not recorded: %v", err)
		return 0
	}
	id, _ := res.LastInsertId()
	return id
}

func (s *Server) forgetTry(id int64) {
	if id != 0 {
		_, _ = s.Store.DB.Exec("DELETE FROM login_failures WHERE id=?", id)
	}
}

// recordFailure stores one failed sign-in. loginBlocked counts these rows.
func (s *Server) recordFailure(ip, username, service string) {
	if _, err := s.Store.DB.Exec("INSERT INTO login_failures(username,ip,service) VALUES (?,?,?)", username, ip, service); err != nil {
		log.Printf("login failure not recorded: %v", err) // uncounted tries are never locked out
	}
}

// bruteForce: GET /api/security/bruteforce. Settings, allowlist, country CIDRs and the current
// failure counts per user, address and service.
func (s *Server) bruteForce(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	allow, _ := s.Store.DB.Query("SELECT id,cidr,note FROM security_allowlist ORDER BY cidr")
	allowItems := []map[string]any{}
	if allow != nil {
		defer allow.Close()
		for allow.Next() {
			var id int64
			var cidr, note string
			if allow.Scan(&id, &cidr, &note) == nil {
				allowItems = append(allowItems, map[string]any{"id": id, "cidr": cidr, "note": note})
			}
		}
	}
	countries, _ := s.Store.DB.Query(`SELECT cc.id,cc.country_code,cc.cidr,COALESCE(cp.policy,'unspecified')
		FROM country_cidrs cc LEFT JOIN country_policies cp ON cp.country_code=cc.country_code ORDER BY cc.country_code,cc.cidr`)
	countryItems := []map[string]any{}
	if countries != nil {
		defer countries.Close()
		for countries.Next() {
			var id int64
			var code, cidr, policy string
			if countries.Scan(&id, &code, &cidr, &policy) == nil {
				countryItems = append(countryItems, map[string]any{"id": id, "country": code, "cidr": cidr, "policy": policy})
			}
		}
	}
	userWindow := time.Now().UTC().Add(-time.Duration(settingInt(s, "security.account_window_minutes", 15)) * time.Minute)
	ipWindow := time.Now().UTC().Add(-time.Duration(settingInt(s, "security.ip_window_minutes", 5)) * time.Minute)
	accountMax := settingInt(s, "security.account_max_failures", 8)
	ipMax := settingInt(s, "security.ip_max_failures", 25)
	users := []map[string]any{}
	userRows, _ := s.Store.DB.Query(`SELECT username,COUNT(*),SUM(service='panel'),MAX(created_at) FROM login_failures WHERE created_at > ? AND username<>'' GROUP BY username ORDER BY COUNT(*) DESC LIMIT 25`, userWindow)
	if userRows != nil {
		for userRows.Next() {
			var username string
			var count, panelCount int
			var last time.Time
			if userRows.Scan(&username, &count, &panelCount, &last) == nil {
				users = append(users, map[string]any{"username": username, "count": count, "panelCount": panelCount, "lastSeen": last, "blocked": panelCount >= accountMax})
			}
		}
		userRows.Close()
	}
	ips := []map[string]any{}
	ipRows, _ := s.Store.DB.Query(`SELECT ip,COUNT(*),SUM(service='panel'),MAX(created_at) FROM login_failures WHERE created_at > ? AND ip<>'' GROUP BY ip ORDER BY COUNT(*) DESC LIMIT 25`, ipWindow)
	if ipRows != nil {
		for ipRows.Next() {
			var ip string
			var count, panelCount int
			var last time.Time
			if ipRows.Scan(&ip, &count, &panelCount, &last) == nil {
				ips = append(ips, map[string]any{"ip": ip, "count": count, "panelCount": panelCount, "lastSeen": last, "blocked": panelCount >= ipMax})
			}
		}
		ipRows.Close()
	}
	var failures int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM login_failures WHERE created_at > ?", time.Now().UTC().Add(-24*time.Hour)).Scan(&failures)
	serviceItems := []map[string]any{}
	serviceRows, _ := s.Store.DB.Query(`SELECT service,COUNT(*),MAX(created_at) FROM login_failures WHERE created_at > ? GROUP BY service ORDER BY COUNT(*) DESC`, time.Now().UTC().Add(-24*time.Hour))
	if serviceRows != nil {
		for serviceRows.Next() {
			var service string
			var count int
			var last time.Time
			if serviceRows.Scan(&service, &count, &last) == nil {
				serviceItems = append(serviceItems, map[string]any{"service": service, "count": count, "lastSeen": last})
			}
		}
		serviceRows.Close()
	}
	writeJSON(w, 200, map[string]any{
		"settings": map[string]any{
			"accountWindowMinutes": settingInt(s, "security.account_window_minutes", 15),
			"accountMaxFailures":   accountMax,
			"ipWindowMinutes":      settingInt(s, "security.ip_window_minutes", 5),
			"ipMaxFailures":        ipMax,
		},
		"allowlist": allowItems, "countries": countryItems, "users": users, "ips": ips, "services": serviceItems, "failures24h": failures,
	})
}

// collectBruteForceEvents: POST /api/security/bruteforce/collect. Reads the service logs now.
func (s *Server) collectBruteForceEvents(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if err := securitysched.Collect(s.Store.DB); err != nil {
		writeError(w, 500, "collect_failed", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "security.bruteforce.collect", "security", "bruteforce", nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// resetBruteForceCounters: POST /api/security/bruteforce/reset. Deletes the failures of a user
// name, an address, or both: this lifts the block.
func (s *Server) resetBruteForceCounters(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct{ Username, IP string }
	if !decode(w, r, &body) {
		return
	}
	if body.Username == "" && body.IP == "" {
		writeError(w, 400, "validation_failed", "Username or IP is required")
		return
	}
	query := "DELETE FROM login_failures WHERE 1=1"
	args := []any{}
	if body.Username != "" {
		query += " AND username=?"
		args = append(args, body.Username)
	}
	if body.IP != "" {
		query += " AND ip=?"
		args = append(args, body.IP)
	}
	_, _ = s.Store.DB.Exec(query, args...)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "security.bruteforce.reset", "security", "bruteforce", map[string]any{"username": body.Username, "ip": body.IP})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// updateBruteForce: PATCH /api/security/bruteforce. Saves the windows and thresholds.
func (s *Server) updateBruteForce(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		AccountWindowMinutes int `json:"accountWindowMinutes"`
		AccountMaxFailures   int `json:"accountMaxFailures"`
		IPWindowMinutes      int `json:"ipWindowMinutes"`
		IPMaxFailures        int `json:"ipMaxFailures"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.AccountWindowMinutes < 1 || body.IPWindowMinutes < 1 || body.AccountMaxFailures < 1 || body.IPMaxFailures < 1 {
		writeError(w, 400, "validation_failed", "All windows and thresholds are required")
		return
	}
	_ = s.Store.SetSetting("security.account_window_minutes", body.AccountWindowMinutes)
	_ = s.Store.SetSetting("security.account_max_failures", body.AccountMaxFailures)
	_ = s.Store.SetSetting("security.ip_window_minutes", body.IPWindowMinutes)
	_ = s.Store.SetSetting("security.ip_max_failures", body.IPMaxFailures)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "security.bruteforce.update", "security", "bruteforce", map[string]any{"account": body.AccountMaxFailures, "ip": body.IPMaxFailures})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// addAllowlist: POST /api/security/allowlist.
func (s *Server) addAllowlist(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct{ CIDR, Note string }
	if !decode(w, r, &body) {
		return
	}
	if _, ok := parsePrefix(strings.TrimSpace(body.CIDR)); !ok {
		writeError(w, 400, "validation_failed", "Invalid IP or CIDR")
		return
	}
	_, err := s.Store.DB.Exec("INSERT INTO security_allowlist(cidr,note) VALUES (?,?)", strings.TrimSpace(body.CIDR), body.Note)
	if err != nil {
		writeError(w, 409, "conflict", "Address already allowlisted")
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true})
}

// deleteAllowlist: DELETE /api/security/allowlist/{id}.
func (s *Server) deleteAllowlist(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid entry")
		return
	}
	_, _ = s.Store.DB.Exec("DELETE FROM security_allowlist WHERE id=?", id)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "security.allowlist.delete", "security", securityID(id), nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// deleteCountryCIDR: DELETE /api/security/countries/cidr/{id}.
func (s *Server) deleteCountryCIDR(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid CIDR")
		return
	}
	_, _ = s.Store.DB.Exec("DELETE FROM country_cidrs WHERE id=?", id)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "security.country.cidr.delete", "security", securityID(id), nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// securityID formats an id for the audit log.
func securityID(value int64) string { return strconv.FormatInt(value, 10) }

// setCountryPolicy: PATCH /api/security/countries. Sets the policy of one country.
func (s *Server) setCountryPolicy(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct{ Country, Policy string }
	if !decode(w, r, &body) {
		return
	}
	body.Country = strings.ToUpper(strings.TrimSpace(body.Country))
	if len(body.Country) != 2 {
		writeError(w, 400, "validation_failed", "Country code must be 2 letters")
		return
	}
	if body.Policy != "whitelisted" && body.Policy != "blacklisted" && body.Policy != "unspecified" {
		writeError(w, 400, "validation_failed", "Policy must be whitelisted, blacklisted or unspecified")
		return
	}
	_, err := s.Store.DB.Exec(`INSERT INTO country_policies(country_code,policy) VALUES (?,?)
		ON DUPLICATE KEY UPDATE policy=VALUES(policy)`, body.Country, body.Policy)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// addCountryCIDR: POST /api/security/countries/cidr. Assigns a CIDR to a country.
func (s *Server) addCountryCIDR(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct{ Country, CIDR string }
	if !decode(w, r, &body) {
		return
	}
	body.Country = strings.ToUpper(strings.TrimSpace(body.Country))
	if len(body.Country) != 2 {
		writeError(w, 400, "validation_failed", "Country code must be 2 letters")
		return
	}
	if _, ok := parsePrefix(strings.TrimSpace(body.CIDR)); !ok {
		writeError(w, 400, "validation_failed", "Invalid CIDR")
		return
	}
	_, err := s.Store.DB.Exec("INSERT INTO country_cidrs(country_code,cidr) VALUES (?,?)", body.Country, strings.TrimSpace(body.CIDR))
	if err != nil {
		writeError(w, 409, "conflict", "CIDR already assigned")
		return
	}
	_, _ = s.Store.DB.Exec("INSERT IGNORE INTO country_policies(country_code,policy) VALUES (?,'unspecified')", body.Country)
	writeJSON(w, 201, map[string]any{"ok": true})
}
