package worker

// The settings of an account that a backup's panel.json keeps (key "settings") and a restore puts back
// (api restore_settings.go). Only what differs from the defaults is saved.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"

	"otonopanel/v3/internal/store"
)

// AccountSettings reads the settings with query, which keeps the first error for the caller.
func AccountSettings(accountID int64, query func(string, ...any) *sql.Rows, fail func(error)) map[string]any {
	each := func(q string, scan func(*sql.Rows) error) {
		rows := query(q, accountID)
		if rows == nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			if err := scan(rows); err != nil {
				fail(err)
				return
			}
		}
		fail(rows.Err())
	}
	out := map[string]any{}
	add := func(to map[string]any, key string, item map[string]any) {
		items, _ := to[key].([]any)
		to[key] = append(items, item)
	}
	listed := func(raw string) []any {
		var items []any
		_ = json.Unmarshal([]byte(raw), &items)
		return items
	}

	each(`SELECT s.domain,COALESCE(p.settings,''),COALESCE(p.extensions,''),COALESCE(s.mime_types,''),COALESCE(s.handlers,''),s.compression,COALESCE(s.compression_types,''),s.lscache
		FROM sites s LEFT JOIN site_php_settings p ON p.site_id=s.id WHERE s.account_id=? AND s.status<>'terminated' ORDER BY s.id`, func(rows *sql.Rows) error {
		var domain, php, extensions, mimeTypes, handlers, compression, compressed string
		var lscache bool
		if err := rows.Scan(&domain, &php, &extensions, &mimeTypes, &handlers, &compression, &compressed, &lscache); err != nil {
			return err
		}
		site := map[string]any{"domain": domain}
		options := map[string]string{}
		_ = json.Unmarshal([]byte(php), &options)
		if on, off := store.PHPExtChoices(extensions); len(options)+len(on)+len(off) > 0 {
			site["php"] = map[string]any{"settings": options, "on": on, "off": off}
		}
		if m, h := listed(mimeTypes), listed(handlers); len(m)+len(h) > 0 {
			site["types"] = map[string]any{"mimeTypes": m, "handlers": h}
		}
		if compression == "on" {
			site["compression"] = map[string]any{"mode": "on", "types": listed(compressed)}
		}
		if lscache {
			site["lscache"] = true
		}
		if len(site) > 1 {
			add(out, "sites", site)
		}
		return nil
	})
	each("SELECT nginx_cache,nginx_cache_ttl,waf_enabled,waf_mode FROM accounts WHERE id=?", func(rows *sql.Rows) error {
		var cache bool
		var waf sql.NullBool
		var ttl int
		var mode string
		if err := rows.Scan(&cache, &ttl, &waf, &mode); err != nil {
			return err
		}
		if cache {
			out["cache"] = map[string]any{"enabled": true, "ttl": ttl}
		}
		if waf.Valid { // the account's own choice, also off
			out["waf"] = map[string]any{"enabled": waf.Bool, "mode": mode}
		}
		return nil
	})
	each("SELECT cidr,note FROM ip_blocks WHERE account_id=? ORDER BY id", func(rows *sql.Rows) error {
		var cidr, note string
		err := rows.Scan(&cidr, &note)
		add(out, "ipBlocks", map[string]any{"cidr": cidr, "note": note})
		return err
	})
	each("SELECT path,max_logins,notify_email FROM leech_protection WHERE account_id=? ORDER BY id", func(rows *sql.Rows) error {
		var folder, email string
		var logins int
		err := rows.Scan(&folder, &logins, &email)
		add(out, "leech", map[string]any{"path": folder, "maxLogins": logins, "notifyEmail": email})
		return err
	})
	each("SELECT g.repo_url,g.branch,g.path,COALESCE(s.domain,'') FROM git_deployments g LEFT JOIN sites s ON s.id=g.site_id AND s.account_id=g.account_id WHERE g.account_id=? ORDER BY g.id", func(rows *sql.Rows) error {
		var repo, branch, folder, site string
		err := rows.Scan(&repo, &branch, &folder, &site)
		item := map[string]any{"repoUrl": repo, "branch": branch, "path": folder, "site": site}
		// A login in the address stays out of the archive, which leaves this server.
		if u, perr := url.Parse(repo); perr == nil && u.User != nil && (u.Scheme == "https" || u.Scheme == "http") {
			u.User = nil
			item["repoUrl"], item["login"] = u.String(), true
		}
		add(out, "git", item)
		return err
	})

	mail := map[string]any{}
	each(`SELECT b.email,f.name,f.field,f.operator,f.value,f.action,f.action_value FROM mail_filters f JOIN mailboxes b ON b.id=f.mailbox_id
		JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=? ORDER BY f.id`, func(rows *sql.Rows) error {
		var box, name, field, operator, value, action, target string
		err := rows.Scan(&box, &name, &field, &operator, &value, &action, &target)
		add(mail, "filters", map[string]any{"mailbox": box, "name": name, "field": field, "operator": operator, "value": value, "action": action, "actionValue": target})
		return err
	})
	each(`SELECT b.email,r.subject,r.body FROM mail_autoresponders r JOIN mailboxes b ON b.id=r.mailbox_id
		JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=? ORDER BY r.id`, func(rows *sql.Rows) error {
		var box, subject, body string
		err := rows.Scan(&box, &subject, &body)
		add(mail, "autoresponders", map[string]any{"mailbox": box, "subject": subject, "body": body})
		return err
	})
	each("SELECT m.domain,m.routing,COALESCE(x.boxtrapper,0) FROM mail_domains m LEFT JOIN mail_security x ON x.domain_id=m.id WHERE m.account_id=? AND (m.routing<>'local' OR x.boxtrapper=1) ORDER BY m.id", func(rows *sql.Rows) error {
		var domain, routing string
		var boxTrapper bool
		if err := rows.Scan(&domain, &routing, &boxTrapper); err != nil {
			return err
		}
		item := map[string]any{"domain": domain}
		if routing != "local" {
			item["routing"] = routing
		}
		if boxTrapper {
			item["boxTrapper"] = true
		}
		add(mail, "domains", item)
		return nil
	})
	if len(mail) > 0 {
		out["mail"] = mail
	}
	return out
}

// adoptCertificates writes the panel's rows for the certificates a restore put in place, or AutoSSL
// would order each of them again. What a row says is read from the certificate itself; kinds, from
// the backup, only tells whether the panel had ordered it. authorities, from the backup too, is the
// authority an administrator chose for a domain, by its address ("" is Let's Encrypt): AutoSSL
// renews with the authority of the domain's last row. info asks the server about a domain's
// certificate ("ssl.info").
func (w *Worker) adoptCertificates(accountID int64, info func(domain any) (map[string]any, error), kinds, authorities map[string]any) []string {
	notes := []string{}
	for _, domain := range w.accountDomains(accountID) {
		var rows int
		if err := w.Store.DB.QueryRow("SELECT COUNT(*) FROM certificates WHERE domain=? AND status='active'", domain).Scan(&rows); err != nil {
			return append(notes, "the list of certificates ("+err.Error()+")")
		}
		if rows > 0 {
			continue
		}
		info, err := info(domain)
		if err != nil {
			notes = append(notes, fmt.Sprintf("the certificate entry of %v (%v)", domain, err))
			continue
		}
		ordered := kinds[fmt.Sprint(domain)] == "acme"
		var authority any // NULL: the one of AutoSSL
		directory, chosen := authorities[fmt.Sprint(domain)].(string)
		if chosen && kinds[fmt.Sprint(domain)] == nil {
			ordered = true // chosen, but the order had failed or still waited at the backup: no active row then
		}
		if chosen && ordered {
			if directory == "" {
				authority = 0
			} else {
				var id int64
				if err := w.Store.DB.QueryRow("SELECT id FROM acme_authorities WHERE directory=? ORDER BY id LIMIT 1", directory).Scan(&id); err != nil {
					notes = append(notes, fmt.Sprintf("the certificate authority of %v (not set up on this panel: AutoSSL uses its own)", domain))
				} else {
					authority = id
				}
			}
		}
		if info["usable"] != true { // none, a self-signed one or an expired one: AutoSSL orders
			if authority != nil {
				// A row that is not active keeps nothing from AutoSSL and hands it the authority.
				if _, err := w.Store.DB.Exec(`INSERT INTO certificates(account_id,domain,kind,status,authority_id,error,finished_at) VALUES (?,?,'acme','failed',?,'Restored without a usable certificate.',UTC_TIMESTAMP(3))`, accountID, domain, authority); err != nil {
					notes = append(notes, fmt.Sprintf("the certificate authority of %v (%v)", domain, err))
				}
			}
			continue
		}
		// It stays: it can be the customer's own authority, and nobody but the customer knows. An
		// authority that an administrator set up on this panel needs no word.
		if info["trusted"] == false && authority == nil {
			notes = append(notes, fmt.Sprintf("a certificate of %v that browsers trust (the one in the backup is in use, but this server does not know its authority %q: order a new one under SSL if it is not meant to be)", domain, info["issuer"]))
		}
		kind := "imported"
		if ordered {
			kind = "acme"
		}
		if _, err := w.Store.DB.Exec(`INSERT INTO certificates(account_id,domain,kind,status,authority_id,issuer,not_after,certificate_path,finished_at) VALUES (?,?,?,'active',?,?,?,?,UTC_TIMESTAMP(3))`,
			accountID, domain, kind, authority, info["issuer"], certificateTime(info["notAfter"]), info["certificatePath"]); err != nil {
			notes = append(notes, fmt.Sprintf("the certificate entry of %v (%v)", domain, err))
		}
	}
	return notes
}
