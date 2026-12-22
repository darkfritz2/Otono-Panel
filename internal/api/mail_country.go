package api

// Incoming mail by the country of the sending server (docs/EMAIL_TOOLS.md). Admin only: it
// applies to every domain of the server.

import (
	"net/http"
	"net/netip"
	"regexp"
	"strings"
)

var mailCountryCodeRE = regexp.MustCompile(`^[A-Z]{2}$`)

// mailCountryProblem checks the settings; the agent checks them again.
func mailCountryProblem(refuse, junk, allow []string) string {
	if len(refuse)+len(junk) > 250 || len(allow) > 200 {
		return "At most 250 countries and 200 allowed addresses"
	}
	seen := map[string]bool{}
	for _, list := range [][]string{refuse, junk} {
		for _, code := range list {
			if !mailCountryCodeRE.MatchString(code) {
				return "Invalid country code"
			}
			if seen[code] {
				return code + " is listed twice"
			}
			seen[code] = true
		}
	}
	for _, v := range allow {
		if _, err := netip.ParsePrefix(v); err == nil {
			continue
		}
		if addr, err := netip.ParseAddr(v); err != nil || addr.Zone() != "" {
			return "Allowed addresses: one IP address or range (like 192.0.2.0/24) per line"
		}
	}
	return ""
}

// mailCountryFilter: GET and PUT /api/mail/country-filter {refuse, junk, allow}.
func (s *Server) mailCountryFilter(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	payload := map[string]any{"action": "status"}
	if r.Method == http.MethodPut {
		var body struct {
			Refuse []string `json:"refuse"`
			Junk   []string `json:"junk"`
			Allow  []string `json:"allow"`
		}
		if !decode(w, r, &body) {
			return
		}
		allow := []string{}
		for _, v := range body.Allow {
			if v = strings.TrimSpace(v); v != "" {
				allow = append(allow, v)
			}
		}
		if problem := mailCountryProblem(body.Refuse, body.Junk, allow); problem != "" {
			writeError(w, 400, "validation_failed", problem)
			return
		}
		payload = map[string]any{"action": "save", "refuse": body.Refuse, "junk": body.Junk, "allow": allow}
	}
	result, ok := s.serverCall(w, "mail.country", payload)
	if !ok {
		return
	}
	if r.Method == http.MethodPut {
		s.toOtherServers(result, "mail.country", "mail.country", payload)
	}
	if r.Method == http.MethodPut {
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.country", "server", "mail", map[string]any{"refuse": payload["refuse"], "junk": payload["junk"], "allow": payload["allow"]})
	}
	writeJSON(w, 200, result)
}
