package api

// The settings of an account that come back with a restore: worker restore.go hands over what the
// backup's panel.json has (worker AccountSettings), and each goes through the same handler as when
// the customer saves it, in the customer's name. So the feature list, the web stack and every check
// hold, whatever an archive says. What an administrator sets for an account (feature list, shell
// mode, resources) is not among them: an account can edit its archive.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"otonopanel/v3/internal/store"
)

// restoreSettingsMax bounds each list: an archive must not queue work without end. restoreFiltersMax
// bounds the filters of one mailbox: each queues the mailbox's whole script.
const (
	restoreSettingsMax = 1000
	restoreFiltersMax  = 100
	restoreRefusedMax  = 100 // refused settings that are named, in the notes and in the audit log
)

// refusals counts refused settings by reason. Each reason is named five times (a feature that is off
// refuses hundreds alike), and restoreRefusedMax are named in all: the reasons quote the archive, so
// an edited one can make every one of them different.
type refusals struct {
	reasons       map[string]int
	named, hidden int
}

// name counts a refusal and reports whether it is named.
func (r *refusals) name(reason string) bool {
	n := r.reasons[reason]
	if n < 5 && r.named == restoreRefusedMax {
		r.hidden++
		return false
	}
	r.reasons[reason] = n + 1
	if n >= 5 {
		return false
	}
	r.named++
	return true
}

// asUser is a request from the panel itself in the name of user.
func asUser(user store.User) *http.Request {
	r := (&http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/api/restore"}, Header: http.Header{}, Body: http.NoBody, RemoteAddr: "127.0.0.1:0"})
	return r.WithContext(context.WithValue(context.Background(), userKey, user))
}

// replay runs a handler with a request of its own in the name of user, and returns its error message.
func replay(user store.User, handler http.HandlerFunc, method string, query url.Values, id int64, body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	r := asUser(user)
	r.Method, r.URL.RawQuery, r.Body = method, query.Encode(), io.NopCloser(bytes.NewReader(raw))
	if id != 0 {
		r.SetPathValue("id", strconv.FormatInt(id, 10))
	}
	w := &answer{header: http.Header{}, status: 200}
	handler(w, r)
	return w.refusal()
}

// refusal is the error message of what a handler answered, nil when it agreed.
func (w *answer) refusal() error {
	if w.status < 300 {
		return nil
	}
	var reply struct{ Error struct{ Message string } }
	if json.Unmarshal(w.body.Bytes(), &reply) != nil || reply.Error.Message == "" {
		return fmt.Errorf("HTTP %d", w.status)
	}
	return errors.New(reply.Error.Message)
}

// RestoreZone makes a DNS zone that the account had when this panel made the backup. The caller checks
// that it is this panel's own backup: the list in an uploaded one proves nothing.
func (s *Server) RestoreZone(accountID int64, domain string) error {
	w := &answer{header: http.Header{}, status: 200}
	domain = strings.ToLower(strings.TrimSpace(domain))
	// Without a site the domain can have a new owner since the backup.
	if !s.accountOwnsDomain(accountID, domain, true) {
		if other, err := s.domainOfOthers(accountID, domain); err != nil {
			return err
		} else if other {
			return errors.New("another account has the domain, or one above or below it")
		}
	}
	s.makeDNSZone(w, store.User{Username: "system"}, 0, accountID, domain, true)
	return w.refusal()
}

// RestoreSettings puts a backup's settings on the account and returns what did not come back.
func (s *Server) RestoreSettings(accountID int64, settings map[string]any) []string {
	if len(settings) == 0 {
		return nil
	}
	notes := []string{}
	var user store.User
	if err := s.Store.DB.QueryRow("SELECT u.id,u.username,u.role,u.status FROM users u JOIN accounts a ON a.user_id=u.id WHERE a.id=? AND u.role='account'", accountID).Scan(&user.ID, &user.Username, &user.Role, &user.Status); err != nil {
		return []string{"the account's settings (its user could not be read)"}
	}
	// The handlers work on the user's first account: with a second one the settings could land there.
	if first, _, _, err := s.currentAccount(asUser(user)); err != nil || first != accountID {
		return []string{"the account's settings (its user has another account too)"}
	}
	refused := refusals{reasons: map[string]int{}}
	try := func(what string, handler http.HandlerFunc, method string, query url.Values, id int64, body any) {
		if err := replay(user, handler, method, query, id, body); err != nil {
			if refused.name(err.Error()) {
				notes = append(notes, what+" ("+err.Error()+")")
				// One entry each, so a search of the log for the setting finds it. The texts are cut, because an uploaded archive words them.
				cut := func(text string) string {
					if r := []rune(text); len(r) > 300 {
						return string(r[:300])
					}
					return text
				}
				_ = s.Store.Audit(0, "system", "account.restore.setting_refused", "account", strconv.FormatInt(accountID, 10), map[string]any{"setting": cut(what), "reason": cut(err.Error())})
			}
		}
	}
	list := func(from map[string]any, key, what string) []map[string]any {
		raw, _ := from[key].([]any)
		if len(raw) > restoreSettingsMax {
			notes = append(notes, fmt.Sprintf("%s after the first %d", what, restoreSettingsMax))
			raw = raw[:restoreSettingsMax]
		}
		out := []map[string]any{}
		for _, item := range raw {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	// The row of a name in the backup, only when it is this account's.
	find := func(query string, name any) int64 {
		var id int64
		_ = s.Store.DB.QueryRow(query, accountID, fmt.Sprint(name)).Scan(&id)
		return id
	}
	// Each target is set once, however often an archive repeats it: every time queues work.
	done := map[string]int{}
	times := func(what string, target any) int {
		key := what + " " + strings.ToLower(fmt.Sprint(target))
		done[key]++
		return done[key]
	}

	for _, site := range list(settings, "sites", "the settings of the sites") {
		domain := site["domain"]
		id := find("SELECT id FROM sites WHERE account_id=? AND domain=? AND status<>'terminated'", domain)
		if id == 0 || times("site", id) > 1 {
			continue // named already: the site itself did not come back
		}
		of := fmt.Sprintf(" of %v", domain)
		if php, ok := site["php"].(map[string]any); ok {
			try("PHP options and extensions"+of, s.phpSiteSettings, http.MethodPut, url.Values{"siteId": {strconv.FormatInt(id, 10)}}, 0, php)
		}
		if types, ok := site["types"].(map[string]any); ok {
			try("MIME types and handlers"+of, s.siteMimeTypes, http.MethodPut, nil, id, types)
		}
		if compression, ok := site["compression"].(map[string]any); ok {
			try("compression"+of, s.siteCompression, http.MethodPut, nil, id, compression)
		}
		if site["lscache"] == true {
			try("LiteSpeed Cache"+of, s.accountLSCache, http.MethodPatch, nil, 0, map[string]any{"sites": []int64{id}, "enabled": true})
		}
	}
	if cache, ok := settings["cache"].(map[string]any); ok {
		try("the page cache", s.accountCache, http.MethodPatch, nil, 0, cache)
	}
	if waf, ok := settings["waf"].(map[string]any); ok {
		try("the web application firewall", s.accountWAF, http.MethodPatch, nil, 0, waf)
	}
	for _, block := range list(settings, "ipBlocks", "blocked addresses") {
		if times("block", block["cidr"]) == 1 {
			try(fmt.Sprintf("the block of %v", block["cidr"]), s.accountIPBlocks, http.MethodPost, nil, 0, block)
		}
	}
	for _, folder := range list(settings, "leech", "leech protection") {
		if times("leech", folder["path"]) == 1 {
			try(fmt.Sprintf("leech protection of %v", folder["path"]), s.accountLeech, http.MethodPut, nil, 0, folder)
		}
	}
	for _, git := range list(settings, "git", "Git deployments") {
		git["siteId"] = find("SELECT id FROM sites WHERE account_id=? AND domain=?", git["site"])
		if git["login"] == true {
			notes = append(notes, fmt.Sprintf("the login in the address of the Git deployment in %v (backups leave it out: add the deployment again with it)", git["path"]))
		}
		git["deploy"] = false // the files are the backup's: the customer deploys when they want newer ones
		try(fmt.Sprintf("the Git deployment in %v", git["path"]), s.accountGit, http.MethodPost, nil, 0, git)
	}

	mail, _ := settings["mail"].(map[string]any)
	const mailbox = "SELECT b.id FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=? AND b.email=?"
	const mailDomain = "SELECT id FROM mail_domains WHERE account_id=? AND domain=?"
	gone := func(name any) {
		if times("gone", name) == 1 {
			notes = append(notes, fmt.Sprintf("mail settings of %v (it did not come back)", name))
		}
	}
	for _, filter := range list(mail, "filters", "mail filters") {
		id := find(mailbox, filter["mailbox"])
		if id == 0 {
			gone(filter["mailbox"])
			continue
		}
		if n := times("filter", id); n == restoreFiltersMax+1 {
			notes = append(notes, fmt.Sprintf("mail filters of %v after the first %d", filter["mailbox"], restoreFiltersMax))
		} else if n <= restoreFiltersMax {
			filter["mailboxId"] = id
			try(fmt.Sprintf("mail filter %q of %v", filter["name"], filter["mailbox"]), s.createFilter, http.MethodPost, nil, 0, filter)
		}
	}
	for _, reply := range list(mail, "autoresponders", "autoresponders") {
		id := find(mailbox, reply["mailbox"])
		if id == 0 {
			gone(reply["mailbox"])
		} else if times("reply", id) == 1 {
			reply["mailboxId"] = id
			try(fmt.Sprintf("the autoresponder of %v", reply["mailbox"]), s.saveAutoresponder, http.MethodPost, nil, 0, reply)
		}
	}
	for _, domain := range list(mail, "domains", "mail routing") {
		id := find(mailDomain, domain["domain"])
		if id == 0 {
			gone(domain["domain"])
		}
		if id == 0 || times("domain", id) > 1 {
			continue
		}
		if mode, _ := domain["routing"].(string); mode != "" {
			try(fmt.Sprintf("mail routing of %v", domain["domain"]), s.mailRouting, http.MethodPut, nil, id, map[string]any{"mode": mode})
		}
		if domain["boxTrapper"] == true {
			try(fmt.Sprintf("BoxTrapper of %v", domain["domain"]), s.saveMailSecurity, http.MethodPatch, nil, 0, map[string]any{"domainId": id, "boxTrapper": true})
		}
	}
	for reason, n := range refused.reasons {
		if n > 5 {
			notes = append(notes, fmt.Sprintf("%d more settings (%s)", n-5, reason))
		}
	}
	if refused.hidden > 0 {
		notes = append(notes, fmt.Sprintf("%d more settings, for other reasons", refused.hidden))
		_ = s.Store.Audit(0, "system", "account.restore.setting_refused", "account", strconv.FormatInt(accountID, 10), map[string]any{"more": refused.hidden})
	}
	return notes
}
