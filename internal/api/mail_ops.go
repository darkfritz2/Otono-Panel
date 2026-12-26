package api

// Mail operations: the Postfix queue and mail log search (admin), an account's own mail
// log view, and small helpers other mail files use.

import (
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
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
	ask, page, ok := trackingQuestion(w, r)
	if !ok {
		return
	}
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
	ask["owners"] = owners
	if all {
		s.mailTrackingAll(w, ask, page)
		return
	}
	s.mailTrackingOne(w, server.endpoint, ask, page)
}

const (
	trackingRows  = 100 // on a page
	trackingPages = 100
)

// trackingQuestion reads what the page asks for. A server returns its newest rows up to the end of the
// page: only so can the rows of several servers be put in order.
func trackingQuestion(w http.ResponseWriter, r *http.Request) (ask map[string]any, page int, ok bool) {
	q := r.URL.Query()
	page = 1
	if v := q.Get("page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > trackingPages {
			writeError(w, 400, "invalid_page", "The page must be 1 to "+strconv.Itoa(trackingPages)+". Choose a shorter time for older mail.")
			return nil, 0, false
		}
		page = n
	}
	ask = map[string]any{"filter": strings.TrimSpace(q.Get("q")), "status": q.Get("status"), "limit": page * trackingRows}
	for _, key := range []string{"from", "to"} {
		if v := q.Get(key); v != "" {
			at, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeError(w, 400, "invalid_date", "from and to are dates like 2026-12-24T00:00:00Z")
				return nil, 0, false
			}
			ask[key] = at.Format(time.RFC3339)
		}
	}
	return ask, page, true
}

// trackingPage is the part of rows, newest first, that stands on a page.
func trackingPage[T any](rows []T, page int) []T {
	from := min((page-1)*trackingRows, len(rows))
	return rows[from:min(from+trackingRows, len(rows))]
}

func trackingPagesOf(count int) int {
	return min(max(1, (count+trackingRows-1)/trackingRows), trackingPages)
}

func (s *Server) mailTrackingOne(w http.ResponseWriter, endpoint string, ask map[string]any, page int) {
	result, err := s.Agent.Call(endpoint, "mail.tracking", ask)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	rows, _ := result["entries"].([]any)
	count, _ := result["count"].(float64)
	result["entries"], result["page"], result["pages"] = trackingPage(rows, page), page, trackingPagesOf(int(count))
	writeJSON(w, 200, result)
}

// mailTrackingAll merges the newest rows of every server and names the server in each.
func (s *Server) mailTrackingAll(w http.ResponseWriter, ask map[string]any, page int) {
	servers, problems, ok := s.everyServer(w, "mail.tracking", ask)
	if !ok {
		return
	}
	entries, counts, count, total, cut, oldest := []map[string]any{}, map[string]int{}, 0, 0, false, ""
	for _, server := range servers {
		entries = append(entries, ofServer(server, "entries")...)
		n, _ := server.result["count"].(float64)
		t, _ := server.result["total"].(float64)
		count, total = count+int(n), total+int(t)
		by, _ := server.result["counts"].(map[string]any)
		for status, v := range by {
			n, _ := v.(float64)
			counts[status] += int(n)
		}
		less, _ := server.result["cut"].(bool)
		cut = cut || less
		// The latest start: from there on every server's log is complete.
		if from, _ := server.result["oldest"].(string); laterTime(from, oldest) {
			oldest = from
		}
	}
	newestFirst(entries)
	writeJSON(w, 200, map[string]any{"entries": trackingPage(entries, page), "count": count, "counts": counts, "total": total, "cut": cut,
		"oldest": oldest, "page": page, "pages": trackingPagesOf(count), "problems": problems})
}

// laterTime compares two RFC 3339 times of servers that may write other time zones.
func laterTime(a, b string) bool {
	x, err := time.Parse(time.RFC3339, a)
	y, _ := time.Parse(time.RFC3339, b)
	return err == nil && x.After(y)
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
	rows, err := s.Store.DB.Query(`SELECT domain,created_at FROM accounts WHERE id=? UNION ALL SELECT domain,created_at FROM mail_domains WHERE account_id=?`, accountID, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	domains, since := []string{}, map[string]string{}
	for rows.Next() {
		var d string
		var at time.Time
		if rows.Scan(&d, &at) == nil && d != "" {
			// The later of the two: the main domain can change to one that was another customer's.
			if d = strings.ToLower(d); since[d] == "" {
				domains = append(domains, d)
				since[d] = at.Format(time.RFC3339)
			} else if text := at.Format(time.RFC3339); laterTime(text, since[d]) {
				since[d] = text
			}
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
	ask, page, ok := trackingQuestion(w, r)
	if !ok {
		return
	}
	ask["domains"], ask["since"], ask["username"] = domains, since, username
	s.mailTrackingOne(w, endpoint, ask, page)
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
