package api

// Mail operations: the Postfix queue and mail log search (admin), an account's own mail
// log view, and small helpers other mail files use.

import (
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// mailQueue lists the Postfix queue (GET) or acts on messages (POST). Admin only.
func (s *Server) mailQueue(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	server, ok := s.chosenServer(w, r)
	if !ok {
		return
	}
	endpoint := server.endpoint
	if r.Method == http.MethodGet {
		q := r.URL.Query()
		payload := map[string]any{"action": "list", "queue": q.Get("queue"), "sender": q.Get("sender"), "recipient": q.Get("recipient"), "bounces": q.Get("bounces") == "1",
			"direction": q.Get("direction"), "field": q.Get("field"), "match": q.Get("match"), "text": q.Get("text"), "not": q.Get("not") == "1", "subjects": q.Get("subjects") == "1"}
		if id := q.Get("id"); id != "" {
			payload = map[string]any{"action": "view", "id": id}
		}
		if m, err := strconv.Atoi(q.Get("olderMinutes")); err == nil {
			payload["olderMinutes"] = m
		}
		if h, err := strconv.Atoi(q.Get("olderHours")); err == nil {
			payload["olderHours"] = h
		}
		if a, err := strconv.ParseInt(q.Get("account"), 10, 64); err == nil && a > 0 {
			if !s.queueAccountFilter(w, a, server, payload) {
				return
			}
		}
		result, err := s.Agent.Call(endpoint, "mail.queue", payload)
		if err != nil {
			writeError(w, 502, "agent_error", err.Error())
			return
		}
		if payload["action"] == "view" { // someone's mail was read
			s.mailFilterAudit(r, "mail.queue.view", q.Get("id"), nil)
		}
		writeJSON(w, 200, result)
		return
	}
	var body struct {
		Action, ID, Op, Queue, Sender, Recipient string
		Direction, Field, Match, Text            string
		OlderHours, OlderMinutes                 int
		Account                                  int64
		Bounces, All, Not                        bool
		Selected                                 []struct {
			ID      string `json:"id"`
			Arrival string `json:"arrival"`
		}
	}
	if !decode(w, r, &body) {
		return
	}
	payload := map[string]any{"action": body.Action, "id": body.ID, "op": body.Op, "queue": body.Queue,
		"sender": body.Sender, "recipient": body.Recipient, "olderHours": body.OlderHours, "bounces": body.Bounces, "all": body.All,
		"olderMinutes": body.OlderMinutes, "direction": body.Direction, "field": body.Field, "match": body.Match, "text": body.Text, "not": body.Not, "selected": body.Selected}
	ids := []string{}
	for _, m := range body.Selected {
		if ids = append(ids, m.ID); len(ids) == 50 {
			break // enough for the audit log
		}
	}
	if body.Account > 0 && !s.queueAccountFilter(w, body.Account, server, payload) {
		return
	}
	result, err := s.Agent.Call(endpoint, "mail.queue", payload)
	target := body.ID
	if body.Action == "bulk" || body.Action == "selected" {
		target = body.Op
	}
	details := map[string]any{"queue": body.Queue, "sender": body.Sender, "recipient": body.Recipient,
		"olderHours": body.OlderHours, "bounces": body.Bounces, "account": body.Account, "olderMinutes": body.OlderMinutes, "direction": body.Direction,
		"field": body.Field, "match": body.Match, "text": body.Text, "not": body.Not, "ids": ids, "count": result["count"]}
	if err != nil { // logged too: part of the messages may be gone
		details["error"] = err.Error()
	}
	s.mailFilterAudit(r, "mail.queue."+body.Action, target, details)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// queueAccountFilter limits a queue request to one account's mail: senders at its mail
// domains, its mailboxes, or its own name at this server (sendmail's default sender).
func (s *Server) queueAccountFilter(w http.ResponseWriter, accountID int64, server chosenServer, payload map[string]any) bool {
	var username string
	if err := s.Store.DB.QueryRow(`SELECT username FROM accounts WHERE id=? AND status<>'terminated'`, accountID).Scan(&username); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return false
	}
	domains, err := s.accountMailDomainList(accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return false
	}
	senders := []string{}
	host := server.hostname
	if server.local {
		host, _ = os.Hostname()
	}
	if strings.Contains(host, ".") {
		senders = append(senders, username+"@"+strings.ToLower(host))
	}
	payload["account"], payload["senderDomains"], payload["senders"] = true, domains, senders
	return true
}

// mailTracking searches the mail log (admin), with ?node=all of every server for accounts.
func (s *Server) mailTracking(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	all := r.URL.Query().Get("node") == "all"
	var server chosenServer
	if !all {
		var ok bool
		if server, ok = s.chosenServer(w, r); !ok {
			return
		}
	}
	filter := strings.TrimSpace(r.URL.Query().Get("q"))
	rows, err := s.Store.DB.Query(`SELECT a.domain,a.username FROM accounts a WHERE a.status<>'terminated' UNION SELECT m.domain,a.username FROM mail_domains m JOIN accounts a ON a.id=m.account_id WHERE a.status<>'terminated'`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	owners := map[string]string{} // whose mail it is, for the Account column
	for rows.Next() {
		var domain, username string
		if err := rows.Scan(&domain, &username); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		owners[strings.ToLower(domain)] = username
	}
	if err := rows.Err(); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	payload := map[string]any{"filter": filter, "owners": owners, "limit": trackingRows}
	if all {
		s.mailTrackingAll(w, payload)
		return
	}
	result, err := s.Agent.Call(server.endpoint, "mail.tracking", payload)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

const trackingRows = 500

// mailTrackingAll merges the newest rows of every server and names the server in each.
func (s *Server) mailTrackingAll(w http.ResponseWriter, payload map[string]any) {
	servers, problems, ok := s.everyServer(w, "mail.tracking", payload)
	if !ok {
		return
	}
	entries := []map[string]any{}
	for _, server := range servers {
		entries = append(entries, ofServer(server, "entries")...)
	}
	newestFirst(entries)
	entries = entries[:min(len(entries), trackingRows)]
	writeJSON(w, 200, map[string]any{"entries": entries, "count": len(entries), "problems": problems})
}

// accountMailTracking shows the deliveries whose sender or recipient domain is exactly one
// of the account's domains: its primary domain and its mail domains (which must be the
// account's own, see createMailDomain), and the mail its own programs sent, such as a cron
// job's output, whose sender is empty. q narrows the result inside that scope only.
func (s *Server) accountMailTracking(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "mail_accounts")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT domain FROM accounts WHERE id=? UNION SELECT domain FROM mail_domains WHERE account_id=?`, accountID, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	domains := []string{}
	for rows.Next() {
		var d string
		if rows.Scan(&d) == nil && d != "" {
			domains = append(domains, strings.ToLower(d))
		}
	}
	rows.Close()
	var endpoint, username string
	err = s.Store.DB.QueryRow(`SELECT username FROM accounts WHERE id=?`, accountID).Scan(&username)
	if err == nil {
		err = s.Store.AccountEndpoint(accountID, &endpoint) // the mail log of the account's own server
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	filter := strings.TrimSpace(r.URL.Query().Get("q"))
	result, err := s.Agent.Call(endpoint, "mail.tracking", map[string]any{"filter": filter, "domains": domains, "username": username, "limit": 300})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// webmailURL is Roundcube's address. The server's catch-all HTTPS host serves /webmail/
// with the hostname's certificate (00-otono-stack.conf), so the link is
// https://<hostname>/webmail/: a password never crosses the network in clear text. Port
// 2090 (also TLS, with the same certificate) is the fallback when the hostname is not a
// domain name: no certificate can match it, so the browser warns, but the password is still
// encrypted. OTONO_WEBMAIL_URL overrides both. server names another server, whose own webmail
// opens the mailboxes on it; "" is the panel's.
func webmailURL(r *http.Request, server string) string {
	if server != "" {
		return webmailAt(server)
	}
	if v := os.Getenv("OTONO_WEBMAIL_URL"); v != "" {
		return v
	}
	if host, err := os.Hostname(); err == nil && publicName(host) {
		return webmailAt(host)
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return webmailAt(host)
}

func publicName(host string) bool {
	return strings.Count(host, ".") >= 1 && net.ParseIP(host) == nil && validHostname(host)
}

func webmailAt(host string) string {
	if publicName(host) {
		return "https://" + strings.ToLower(host) + "/webmail/"
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]" // a bare IPv6 address, from SplitHostPort or the header
	}
	return "https://" + host + ":2090/webmail/"
}

// validHostname: letters, digits, dots and hyphens only (it goes into a link).
func validHostname(host string) bool {
	if len(host) > 253 {
		return false
	}
	for _, c := range host {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

// localEndpoint is the agent endpoint of the node the panel itself runs on.
func (s *Server) localEndpoint() (string, error) {
	var endpoint string
	err := s.Store.ControlEndpoint(&endpoint)
	return endpoint, err
}

func (s *Server) mailQueueHelp() string { return "postfix queue and maillog" }
