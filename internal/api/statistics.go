package api

// Web statistics of a site, computed by the agent from the access log.

import (
	"net/http"
	"strconv"
	"strings"
)

// statsFor returns the statistics of ?domain= (default: the account's first site) for
// the last ?days= days (1..90, default 30).
func (s *Server) statsFor(w http.ResponseWriter, r *http.Request, accountID int64) {
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days < 1 || days > 90 {
		days = 30
	}
	var endpoint string
	if err := s.Store.DB.QueryRow(`SELECT n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, accountID).Scan(&endpoint); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	if domain == "" {
		_ = s.Store.DB.QueryRow("SELECT domain FROM sites WHERE account_id=? ORDER BY id LIMIT 1", accountID).Scan(&domain)
	}
	if domain == "" {
		writeError(w, 400, "no_domain", "No site domain for this account")
		return
	}
	// The agent reads the log by domain only, so the domain must belong to this account.
	var owned int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM sites WHERE account_id=? AND domain=?", accountID, domain).Scan(&owned); err != nil || owned == 0 {
		writeError(w, 404, "not_found", "Site not found")
		return
	}
	result, err := s.Agent.Call(endpoint, "web.stats", map[string]any{"domain": domain, "days": days, "ioPriority": s.Store.TweakString("system.background_io")})
	if err != nil {
		writeError(w, 502, "stats_failed", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// adminStats is the admin entry: the account comes from ?accountId=.
func (s *Server) adminStats(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accountID, err := parseInt64(r.URL.Query().Get("accountId"))
	if err != nil {
		writeError(w, 400, "invalid_account", "Invalid account")
		return
	}
	s.statsFor(w, r, accountID)
}

// accountStats is the account entry (feature awstats).
func (s *Server) accountStats(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "awstats")
	if !ok {
		return
	}
	s.statsFor(w, r, accountID)
}
