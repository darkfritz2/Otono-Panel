package api

// Network tools (DNS lookup, traceroute) run by otonod on the panel host, and the
// signed-in user's contact information and notification preferences.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/security"
)

var (
	netHostRE      = regexp.MustCompile(`^(?i)[a-z0-9_]([a-z0-9_-]{0,62})?(\.[a-z0-9_]([a-z0-9_-]{0,62})?)*\.?$`)
	netDNSTypes    = map[string]bool{"A": true, "AAAA": true, "CNAME": true, "MX": true, "NS": true, "TXT": true, "SOA": true, "CAA": true, "SRV": true, "PTR": true}
	netToolSlots   = make(chan struct{}, 3) // at most 3 lookups at once on the panel host
	netToolMu      sync.Mutex
	netToolUses    = map[int64][]time.Time{}
	netToolRunning = map[int64]bool{} // one run per user at a time
	contactFails   = map[int64][]time.Time{}
)

// netToolAllowed limits each user to 10 runs per minute.
func netToolAllowed(userID int64) bool {
	netToolMu.Lock()
	defer netToolMu.Unlock()
	recent := []time.Time{}
	for _, at := range netToolUses[userID] {
		if time.Since(at) < time.Minute {
			recent = append(recent, at)
		}
	}
	if len(recent) >= 10 {
		netToolUses[userID] = recent
		return false
	}
	netToolUses[userID] = append(recent, time.Now())
	return true
}

func validNetHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	return len(host) <= 253 && netHostRE.MatchString(host) && !strings.HasPrefix(host, "-")
}

// publicIP is false for loopback, private, link-local, CGNAT and other internal addresses.
func publicIP(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64 {
		return false
	} // 100.64.0.0/10
	return true
}

// publicTarget resolves host and returns one of its addresses, refusing internal ones, so
// customers cannot probe the provider's network from the panel host. The tool then gets
// the address, not the name (no second lookup to a different answer).
func publicTarget(ctx context.Context, host string) (string, error) {
	ips := []net.IP{}
	if ip := net.ParseIP(host); ip != nil {
		ips = append(ips, ip)
	} else {
		lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(lookup, host)
		if err != nil || len(addrs) == 0 {
			return "", errors.New("the name does not resolve")
		}
		for _, addr := range addrs {
			ips = append(ips, addr.IP)
		}
	}
	for _, ip := range ips {
		if !publicIP(ip) {
			return "", errors.New("internal and private addresses are not allowed")
		}
	}
	return ips[0].String(), nil
}

// netAccess checks the role and feature; restricted is true for account users.
func (s *Server) netAccess(w http.ResponseWriter, r *http.Request) (userID int64, restricted, ok bool) {
	user := currentUser(r)
	if user == nil {
		writeError(w, 401, "unauthorized", "Sign in required")
		return 0, false, false
	}
	if user.Role == "account" {
		if _, ok := s.requireAccountFeature(w, r, "network_tools"); !ok {
			return 0, false, false
		}
		return user.ID, true, true
	}
	if user.Role != "admin" && user.Role != "reseller" {
		writeError(w, 403, "forbidden", "Not available to your role")
		return 0, false, false
	}
	return user.ID, user.Role == "reseller", true
}

// netTool runs one command with a deadline, within the per-user and global limits.
func (s *Server) netTool(w http.ResponseWriter, r *http.Request, userID int64, timeout time.Duration, name string, args ...string) {
	if !netToolAllowed(userID) {
		writeError(w, 429, "rate_limited", "At most 10 lookups per minute")
		return
	}
	netToolMu.Lock()
	busy := netToolRunning[userID]
	if !busy {
		netToolRunning[userID] = true
	}
	netToolMu.Unlock()
	if busy {
		writeError(w, 429, "rate_limited", "Wait for your previous lookup to finish")
		return
	}
	defer func() { netToolMu.Lock(); delete(netToolRunning, userID); netToolMu.Unlock() }()
	select {
	case netToolSlots <- struct{}{}:
		defer func() { <-netToolSlots }()
	case <-time.After(5 * time.Second):
		writeError(w, 503, "busy", "Too many lookups are running; try again shortly")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.CombinedOutput()
	if len(out) > 64<<10 {
		out = out[:64<<10]
	}
	if err != nil && len(out) == 0 {
		out = []byte(err.Error())
	} // such as a missing binary
	result := map[string]any{"output": string(out), "ok": err == nil}
	if ctx.Err() != nil {
		result["timedOut"] = true
	}
	writeJSON(w, 200, result)
}

// dnsLookup runs dig for one name and record type, optionally against one server.
func (s *Server) dnsLookup(w http.ResponseWriter, r *http.Request) {
	userID, restricted, ok := s.netAccess(w, r)
	if !ok {
		return
	}
	var body struct{ Name, Type, Server string }
	if !decode(w, r, &body) {
		return
	}
	name := strings.TrimSpace(body.Name)
	kind := strings.ToUpper(strings.TrimSpace(body.Type))
	if kind == "" {
		kind = "A"
	}
	if !validNetHost(name) {
		writeError(w, 400, "validation_failed", "Enter a domain name or IP address")
		return
	}
	if !netDNSTypes[kind] {
		writeError(w, 400, "validation_failed", "Record type must be one of A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, SRV, PTR")
		return
	}
	args := []string{"+time=3", "+tries=1", "+nocmd", "+noall", "+answer", "+authority", "+comments"}
	if server := strings.TrimSpace(body.Server); server != "" {
		if !validNetHost(server) {
			writeError(w, 400, "validation_failed", "Invalid DNS server")
			return
		}
		if restricted {
			address, err := publicTarget(r.Context(), server)
			if err != nil {
				writeError(w, 400, "validation_failed", "DNS server: "+err.Error())
				return
			}
			server = address
		}
		args = append(args, "@"+server)
	}
	if kind == "PTR" || net.ParseIP(name) != nil {
		if net.ParseIP(name) == nil {
			writeError(w, 400, "validation_failed", "PTR lookups need an IP address")
			return
		}
		if restricted {
			if _, err := publicTarget(r.Context(), name); err != nil {
				writeError(w, 400, "validation_failed", "PTR lookups are for public addresses: "+err.Error())
				return
			}
		}
		args = append(args, "-x", name)
	} else {
		args = append(args, "-t", kind, "-q", name)
	}
	s.netTool(w, r, userID, 15*time.Second, "dig", args...)
}

// traceroute traces the route from the panel host to a host (UDP, no root needed).
func (s *Server) traceroute(w http.ResponseWriter, r *http.Request) {
	userID, restricted, ok := s.netAccess(w, r)
	if !ok {
		return
	}
	var body struct{ Host string }
	if !decode(w, r, &body) {
		return
	}
	host := strings.TrimSpace(body.Host)
	if !validNetHost(host) {
		writeError(w, 400, "validation_failed", "Enter a domain name or IP address")
		return
	}
	if restricted {
		address, err := publicTarget(r.Context(), host)
		if err != nil {
			writeError(w, 400, "validation_failed", err.Error())
			return
		}
		host = address
	}
	if path, err := exec.LookPath("traceroute"); err == nil {
		s.netTool(w, r, userID, 45*time.Second, path, "-n", "-q", "1", "-w", "2", "-m", "20", "--", host)
		return
	}
	s.netTool(w, r, userID, 45*time.Second, "tracepath", "-n", "-m", "20", "--", host)
}

// Optional user notifications; security notices (password changes) are always sent.
var optionalUserEvents = map[string]bool{"account_welcome": true, "account_suspended": true, "account_over_limit": true}

// myContact reads (GET) or updates (PUT) the signed-in user's contact information and
// notification preferences. Changing the main address needs the current password.
func (s *Server) myContact(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		writeError(w, 401, "unauthorized", "Sign in required")
		return
	}
	var email, secondary, optout, hash string
	if err := s.Store.DB.QueryRow("SELECT email,secondary_email,COALESCE(notify_optout,'[]'),password_hash FROM users WHERE id=?", user.ID).Scan(&email, &secondary, &optout, &hash); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	off := []string{}
	_ = json.Unmarshal([]byte(optout), &off)
	if r.Method == http.MethodGet {
		events := []map[string]any{}
		for key := range optionalUserEvents {
			events = append(events, map[string]any{"event": key, "label": notify.Events[key]})
		}
		writeJSON(w, 200, map[string]any{"email": email, "secondaryEmail": secondary, "optOut": off, "optionalEvents": events})
		return
	}
	var body struct {
		Email           *string   `json:"email"`
		SecondaryEmail  *string   `json:"secondaryEmail"`
		OptOut          *[]string `json:"optOut"`
		CurrentPassword string    `json:"currentPassword"`
	}
	if !decode(w, r, &body) {
		return
	}
	changes := map[string]any{}
	newEmail, newSecondary := email, secondary
	if body.Email != nil {
		newEmail = strings.TrimSpace(*body.Email)
	}
	if body.SecondaryEmail != nil {
		newSecondary = strings.TrimSpace(*body.SecondaryEmail)
	}
	if newEmail != email {
		if len(newEmail) > 254 || !notify.AddrRE.MatchString(newEmail) {
			writeError(w, 400, "validation_failed", "Invalid e-mail address")
			return
		}
		changes["email"] = newEmail
	}
	if newSecondary != secondary {
		if newSecondary != "" && (len(newSecondary) > 254 || !notify.AddrRE.MatchString(newSecondary)) {
			writeError(w, 400, "validation_failed", "Invalid secondary e-mail address")
			return
		}
		changes["secondaryEmail"] = newSecondary
	}
	addressChanged := len(changes) > 0
	if addressChanged {
		// Both addresses receive security notices: changing either needs the password.
		// The attempt is counted before the check, so parallel requests cannot pass the limit;
		// a right password takes its attempt back.
		netToolMu.Lock()
		recent := []time.Time{}
		for _, at := range contactFails[user.ID] {
			if time.Since(at) < 15*time.Minute {
				recent = append(recent, at)
			}
		}
		limited := len(recent) >= 5
		attempt := time.Now()
		if !limited {
			recent = append(recent, attempt)
		}
		contactFails[user.ID] = recent
		netToolMu.Unlock()
		if limited {
			writeError(w, 429, "rate_limited", "Too many wrong passwords; try again later")
			return
		}
		if !security.VerifyPassword(body.CurrentPassword, hash) {
			writeError(w, 400, "invalid_password", "Current password is incorrect")
			return
		}
		netToolMu.Lock()
		kept := contactFails[user.ID][:0]
		for _, at := range contactFails[user.ID] {
			if !at.Equal(attempt) {
				kept = append(kept, at)
			}
		}
		contactFails[user.ID] = kept
		netToolMu.Unlock()
	}
	if body.OptOut != nil {
		off = []string{}
		for _, event := range *body.OptOut {
			if !optionalUserEvents[event] {
				writeError(w, 400, "validation_failed", fmt.Sprintf("%q cannot be switched off", event))
				return
			}
			off = append(off, event)
		}
		changes["optOut"] = off
	}
	raw, _ := json.Marshal(off)
	if _, err := s.Store.DB.Exec("UPDATE users SET email=?, secondary_email=?, notify_optout=? WHERE id=?", newEmail, newSecondary, string(raw), user.ID); err != nil {
		if strings.Contains(err.Error(), "Duplicate") {
			writeError(w, 409, "conflict", "This e-mail address is used by another user")
			return
		}
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(user.ID, user.Username, "user.contact", "user", security.Itoa(user.ID), changes)
	if addressChanged {
		s.spendResets(user.ID) // a link already sent to the old address stops working
		// The old main address hears about it, so a hijacked session cannot change it silently.
		notify.AddressLimited(s.Store.DB, "contact:"+security.Itoa(user.ID), email, "Your Otono Panel contact addresses were changed", fmt.Sprintf("The contact addresses of panel user %s were changed from %s.\nMain: %s\nSecondary: %s\nIf this was not you, contact your provider now.", user.Username, clientIP(r), newEmail, newSecondary))
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
