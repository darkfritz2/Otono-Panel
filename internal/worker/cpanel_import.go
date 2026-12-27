// Importing the parts of a cPanel archive: mail, FTP, DNS, PHP versions, cron.

package worker

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"otonopanel/v3/internal/phprt"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// importCPanelParts turns the rest of a restored cPanel archive (agent migration_cpanel.go)
// into panel rows and the usual jobs: the other domains as sites, the certificates, the
// mailboxes with their own password hashes, the forwarders, the catch-all, the extra
// database users and the contact email. It returns what was not imported, named.
// redirectTargetRE is a redirect target a restore accepts: an http(s) address without spaces,
// quotes, control characters or what the agent refuses in a config line (; { } $ and a
// backtick, as safeRedirectURL of the API). The column holds 500 characters.
var redirectTargetRE = regexp.MustCompile(`^https?://[^\s"'<>\\;{}$\x60\x00-\x1f]+$`)

// nodeStack is a server's web stack, "" while the panel does not know it.
func (w *Worker) nodeStack(nodeID int64) string {
	var stack string
	if w.Store.DB.QueryRow("SELECT web_stack FROM nodes WHERE id=? AND is_local=0", nodeID).Scan(&stack) != nil {
		stack, _ = w.Store.Setting("web.stack", "").(string)
	}
	return stack
}

// engineOn is the engine a site gets on a stack: the one it had where there is a choice (NGINX with
// Apache behind it), else the stack's own.
func engineOn(stack, had, own string) string {
	if stack == "nginx_apache" && (had == "apache" || had == "nginx") {
		return had
	}
	return own
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// allowPHPFolders adds folders to a site's open_basedir (site_php_settings, api/php_site.go). A site that has
// a choice of its own there keeps it.
func (w *Worker) allowPHPFolders(accountID, siteID int64, domain string, folders []string) error {
	features, err := w.Store.EffectiveFeatures(accountID)
	if err != nil {
		return err
	}
	if !features["php_selectors"] { // the setting is stored, but not applied (phpSelectorPayload)
		return errors.New("the account has no PHP selector: turn the feature on and allow the folder in the site's PHP settings")
	}
	var raw string
	if err := w.Store.DB.QueryRow("SELECT settings FROM site_php_settings WHERE site_id=?", siteID).Scan(&raw); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	settings := map[string]any{}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &settings); err != nil {
			return err
		}
	}
	if had, _ := settings["open_basedir"].(string); had != "" {
		allowed := strings.Split(had, ":")
		if slices.ContainsFunc(folders, func(f string) bool { return !slices.Contains(allowed, f) }) {
			return errors.New("the site has an open_basedir of its own: add the folder there")
		}
		return nil
	}
	settings["open_basedir"] = strings.Join(folders, ":")
	text, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	if _, err = w.Store.DB.Exec("INSERT INTO site_php_settings(site_id,settings,extensions) VALUES (?,?,?) ON DUPLICATE KEY UPDATE settings=VALUES(settings)", siteID, text, store.PHPExtChoicesJSON(nil, nil)); err != nil {
		return err
	}
	_ = w.Store.Audit(0, "system", "php.site_settings", "site", strconv.FormatInt(siteID, 10), map[string]any{"domain": domain, "open_basedir": folders})
	return nil
}

func (w *Worker) importCPanelParts(endpoint string, accountID int64, mainDomain string, result map[string]any) []string {
	notImported := []string{}
	for _, item := range anyList(result["skipped"]) {
		notImported = append(notImported, fmt.Sprint(item))
	}
	str := func(m map[string]any, key string) string { s, _ := m[key].(string); return s }
	for _, user := range anyList(result["extraDatabaseUsers"]) {
		_, _ = w.Store.DB.Exec("INSERT IGNORE INTO account_database_users(account_id,username) VALUES (?,?)", accountID, fmt.Sprint(user))
	}
	var mainSiteID, nodeID int64
	var engine string
	_ = w.Store.DB.QueryRow("SELECT id,node_id,engine FROM sites WHERE account_id=? AND domain=?", accountID, mainDomain).Scan(&mainSiteID, &nodeID, &engine)
	stack := w.nodeStack(nodeID)
	if want := engineOn(stack, str(result, "mainEngine"), engine); want != engine && mainSiteID != 0 {
		if _, err := w.Store.DB.Exec("UPDATE sites SET engine=? WHERE id=?", want, mainSiteID); err == nil {
			_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('site.apply','queued',?)`, fmt.Sprintf(`{"siteId":%d}`, mainSiteID))
		}
	}
	var maxDomains, count int
	_ = w.Store.DB.QueryRow("SELECT p.max_domains FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?", accountID).Scan(&maxDomains)
	domains := []string{mainDomain}
	// Each site gets the PHP version it had, or the nearest installed one (installedPHPFor);
	// a site that runs another version than it had is named.
	oldPHP := map[string][]string{}
	phpFor := func(domain, want string) string {
		got := w.installedPHPFor(nodeID, want, engine)
		if want != "" && got != want {
			oldPHP[want] = append(oldPHP[want], domain+" (runs "+got+")")
		}
		return got
	}
	if want := str(result, "mainPhpVersion"); want != "" && mainSiteID != 0 {
		if v := phpFor(mainDomain, want); v != "" {
			var current string
			_ = w.Store.DB.QueryRow("SELECT php_version FROM sites WHERE id=?", mainSiteID).Scan(&current)
			if v != current {
				_, _ = w.Store.DB.Exec("UPDATE sites SET php_version=? WHERE id=?", v, mainSiteID)
				_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('site.apply','queued',?)`, fmt.Sprintf(`{"siteId":%d}`, mainSiteID))
			}
		}
	}
	// Folders outside a document root that a site's PHP needs (agent cpPHPFolders), stored before its site.apply.
	phpFolders, _ := result["phpFolders"].(map[string]any)
	foldersDone := map[string]bool{}
	allowFolders := func(siteID int64, domain string) bool {
		foldersDone[domain] = true
		folders := []string{}
		for _, folder := range anyList(phpFolders[domain]) {
			folders = append(folders, fmt.Sprint(folder))
		}
		if len(folders) == 0 {
			return false
		}
		err := w.allowPHPFolders(accountID, siteID, domain, folders)
		if err != nil {
			notImported = append(notImported, "access of "+domain+"'s PHP to "+strings.Join(folders, ", ")+" ("+err.Error()+")")
		}
		return err == nil
	}
	if mainSiteID != 0 && allowFolders(mainSiteID, mainDomain) {
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('site.apply','queued',?)`, fmt.Sprintf(`{"siteId":%d}`, mainSiteID))
	}
	// Aliases last: each needs its parent site, which may be one of the others.
	list := anyList(result["sites"])
	slices.SortStableFunc(list, func(a, b any) int {
		x, _ := a.(map[string]any)
		y, _ := b.(map[string]any)
		return cmp.Compare(btoi(str(x, "type") == "alias"), btoi(str(y, "type") == "alias"))
	})
	for _, raw := range list {
		site, _ := raw.(map[string]any)
		domain, kind, root := str(site, "domain"), str(site, "type"), str(site, "documentRoot")
		// The archive is the account's to edit: its target gets the API's check (domains.go)
		// and the agent checks again before it writes the vhost.
		redirect := str(site, "redirectTo")
		if redirect != "" && (kind != "redirect" || len(redirect) > 500 || !redirectTargetRE.MatchString(redirect)) {
			notImported = append(notImported, "redirect target of "+domain+" (not a valid http(s) address: set it again)")
			redirect = ""
		}
		php := "8.3"
		if kind != "alias" {
			if v := phpFor(domain, str(site, "phpVersion")); v != "" {
				php = v
			}
		}
		_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM sites WHERE account_id=?", accountID).Scan(&count)
		if maxDomains > 0 && count >= maxDomains {
			notImported = append(notImported, "domain "+domain+" (package domain limit reached: raise it and add the domain)")
			continue
		}
		var parentID any
		if kind == "alias" {
			// The site it pointed at, when that is one of this account's; else the main site.
			id := mainSiteID
			if parent := str(site, "parent"); parent != "" {
				_ = w.Store.DB.QueryRow("SELECT id FROM sites WHERE account_id=? AND domain=? AND site_type NOT IN ('alias','redirect')", accountID, parent).Scan(&id)
			}
			parentID = id
		}
		// As the API does for a new domain: no name under another customer's domain.
		if other, err := w.Store.DomainBelongsToOther(accountID, domain); err != nil || other {
			notImported = append(notImported, "domain "+domain+" (belongs to another account)")
			continue
		}
		// A site that was suspended by itself stays so; site.apply writes nothing for it.
		status := "pending"
		if suspended, _ := site["siteSuspended"].(bool); suspended {
			status = "suspended"
		}
		res, err := w.Store.DB.Exec(`INSERT INTO sites(account_id,node_id,domain,type,document_root,php_version,engine,status,site_type,parent_id,redirect_to) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			accountID, nodeID, domain, kind, root, php, engineOn(stack, str(site, "engine"), engine), status, kind, parentID, redirect)
		if err != nil {
			notImported = append(notImported, "domain "+domain+" (exists already)")
			continue
		}
		id, _ := res.LastInsertId()
		domains = append(domains, domain)
		allowFolders(id, domain)
		if status == "suspended" {
			continue
		}
		// An older backup does not say whether the site or its whole account was suspended.
		if suspended, _ := site["suspended"].(bool); suspended {
			notImported = append(notImported, "suspension of "+domain+" (the site was suspended and is active again: suspend it again if needed)")
		}
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('site.apply','queued',?)`, fmt.Sprintf(`{"siteId":%d}`, id))
	}
	// Sites the account had before a restore over it.
	for domain := range phpFolders {
		var id int64
		if !foldersDone[domain] && w.Store.DB.QueryRow("SELECT id FROM sites WHERE account_id=? AND domain=?", accountID, domain).Scan(&id) == nil && allowFolders(id, domain) {
			_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('site.apply','queued',?)`, fmt.Sprintf(`{"siteId":%d}`, id))
		}
	}
	// Only domains this import gave the account (the main one and the sites inserted above):
	// a certificate or catch-all in the archive for another account's domain is dropped.
	owned := map[string]bool{}
	for _, domain := range domains {
		owned[domain] = true
	}
	for _, raw := range anyList(result["certificates"]) {
		cert, _ := raw.(map[string]any)
		domain := str(cert, "domain")
		if !owned[domain] {
			notImported = append(notImported, "certificate "+domain+" (not a domain of this account)")
			continue
		}
		// ssl.install after the site.apply jobs above: it adds TLS to the domain's vhost.
		res, err := w.Store.DB.Exec(`INSERT INTO certificates(account_id,domain,kind,status) VALUES (?,?,'imported','pending')`, accountID, domain)
		if err != nil {
			continue
		}
		id, _ := res.LastInsertId()
		if _, err := w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('ssl.install','queued',JSON_OBJECT('certificateId',?,'certificate',?,'privateKey',?))`, id, str(cert, "certificate"), security.SealJobSecret(str(cert, "privateKey"))); err != nil {
			// A pending row without its job would keep the domain from ever getting a certificate.
			_, _ = w.Store.DB.Exec("DELETE FROM certificates WHERE id=?", id)
			notImported = append(notImported, "certificate "+domain)
		}
	}
	// Mail domains for every domain now (ensureMailDomains would wait for the sites to be
	// active), so the mailboxes and forwarders below have their domain.
	for _, domain := range domains {
		_, _ = w.Store.DB.Exec("INSERT IGNORE INTO mail_domains(account_id,domain,status) VALUES (?,?,'pending')", accountID, domain)
	}
	w.ensureMailDomains(accountID)
	domainID := func(domain string) int64 {
		var id int64
		_ = w.Store.DB.QueryRow("SELECT id FROM mail_domains WHERE account_id=? AND domain=?", accountID, domain).Scan(&id)
		return id
	}
	var packageMB int64
	_ = w.Store.DB.QueryRow("SELECT p.disk_mb FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?", accountID).Scan(&packageMB)
	for _, raw := range anyList(result["mailboxes"]) {
		box, _ := raw.(map[string]any)
		email := str(box, "email")
		local, domain, _ := strings.Cut(email, "@")
		id := domainID(domain)
		if id == 0 {
			notImported = append(notImported, "mailbox "+email+" (no mail domain)")
			continue
		}
		quota, _ := box["quotaMb"].(float64)
		// cPanel's unlimited (or a quota above the package) becomes the package's disk space.
		if packageMB > 0 && (quota <= 0 || int64(quota) > packageMB) {
			quota = float64(packageMB)
		}
		res, err := w.Store.DB.Exec("INSERT INTO mailboxes(domain_id,email,local_part,quota_mb,status) VALUES (?,?,?,?,'pending')", id, email, local, int64(quota))
		if err != nil {
			notImported = append(notImported, "mailbox "+email+" (exists already)")
			continue
		}
		boxID, _ := res.LastInsertId()
		hash := str(box, "passwordHash")
		if hash == "" {
			// No usable hash: a random password the owner replaces (named by the agent).
			_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.mailbox','queued',JSON_OBJECT('mailboxId',?,'password',?))`, boxID, security.SealJobSecret("Imp!"+security.RandomToken(16)))
			continue
		}
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.mailbox','queued',JSON_OBJECT('mailboxId',?,'passwordHash',?))`, boxID, security.SealJobSecret(hash))
	}
	for _, raw := range anyList(result["forwarders"]) {
		fwd, _ := raw.(map[string]any)
		source, destination := str(fwd, "source"), str(fwd, "destination")
		_, domain, _ := strings.Cut(source, "@")
		id := domainID(domain)
		if id == 0 {
			notImported = append(notImported, "forwarder "+source+" (no mail domain)")
			continue
		}
		res, err := w.Store.DB.Exec(`INSERT INTO mail_forwarders(domain_id,source,destination,status) VALUES (?,?,?,'pending')`, id, source, destination)
		if err != nil {
			notImported = append(notImported, "forwarder "+source+" (exists already)")
			continue
		}
		fwdID, _ := res.LastInsertId()
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.forwarder','queued',JSON_OBJECT('forwarderId',?,'source',?,'destination',?))`, fwdID, source, destination)
	}
	if catchall, ok := result["catchall"].(map[string]any); ok {
		for domain, raw := range catchall {
			if !owned[domain] || domainID(domain) == 0 {
				notImported = append(notImported, "catch-all of "+domain+" (not a domain of this account)")
				continue
			}
			if _, err := w.Agent.Call(endpoint, "mail.catchall", map[string]any{"domain": domain, "destination": fmt.Sprint(raw)}); err != nil {
				notImported = append(notImported, "catch-all of "+domain+" ("+err.Error()+")")
			}
		}
	}
	// Extra FTP logins with their cPanel hash, folders moved from the old home to this one.
	if logins := anyList(result["ftpLogins"]); len(logins) > 0 {
		var maxFTP, haveFTP int
		_ = w.Store.DB.QueryRow("SELECT p.max_ftp FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?", accountID).Scan(&maxFTP)
		_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM ftp_accounts WHERE account_id=?", accountID).Scan(&haveFTP)
		if maxFTP > 0 && haveFTP+len(logins) > maxFTP {
			room := max(maxFTP-haveFTP, 0)
			for _, raw := range logins[room:] {
				l, _ := raw.(map[string]any)
				notImported = append(notImported, "FTP login "+str(l, "username")+" (package FTP limit reached: raise it and add the login)")
			}
			logins = logins[:room]
		}
		notImported = append(notImported, w.restoreFTPLogins(endpoint, accountID, str(result, "username"), mainDomain, str(result, "oldHome"), str(result, "home"), logins)...)
	}
	// Autoresponders of imported mailboxes: the Sieve job is queued after the mailbox job.
	for _, raw := range anyList(result["autoresponders"]) {
		ar, _ := raw.(map[string]any)
		email := str(ar, "email")
		var boxID int64
		if err := w.Store.DB.QueryRow(`SELECT b.id FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=? AND b.email=?`, accountID, email).Scan(&boxID); err != nil {
			notImported = append(notImported, "autoresponder "+email+" (no mailbox: set it up on a mailbox)")
			continue
		}
		if _, err := w.Store.DB.Exec(`INSERT INTO mail_autoresponders(mailbox_id,subject,body,status) VALUES (?,?,?,'pending')
			ON DUPLICATE KEY UPDATE subject=VALUES(subject), body=VALUES(body), status='pending'`, boxID, str(ar, "subject"), str(ar, "body")); err != nil {
			notImported = append(notImported, "autoresponder "+email+" ("+err.Error()+")")
			continue
		}
		if err := w.Store.QueueSieve(boxID); err != nil {
			notImported = append(notImported, "autoresponder "+email+" ("+err.Error()+")")
		}
	}
	// The migration form's owner email may be left empty (api/migrations.go): the account
	// then gets cPanel's contact address.
	if contact := str(result, "contactEmail"); contact != "" {
		_, _ = w.Store.DB.Exec(`UPDATE users u JOIN accounts a ON a.user_id=u.id SET u.email=? WHERE a.id=? AND u.email LIKE '%@migration.invalid'
			AND NOT EXISTS (SELECT 1 FROM (SELECT id FROM users WHERE email=? AND email_scope=0) taken)`, contact, accountID, contact)
	}
	// DNS: the zone files' records (agent cpanel_zone.go) join the account's zones.
	if zones, ok := result["dnsRecords"].(map[string]any); ok {
		for zoneDomain, raw := range zones {
			notImported = append(notImported, w.mergeCPanelZone(accountID, zoneDomain, str(result, "serverIP"), anyList(raw))...)
		}
	}
	for v, list := range oldPHP {
		notImported = append(notImported, "PHP "+v+" for "+strings.Join(list, ", ")+" (not installed here: install "+v+" and switch the sites, or check the code runs on the version they have)")
	}
	return notImported
}

// cpanelServiceLabels are names cPanel adds to every zone for its own services; they
// point at the old server's cPanel and mean nothing here.
var cpanelServiceLabels = map[string]bool{"cpanel": true, "whm": true, "webdisk": true, "cpcalendars": true, "cpcontacts": true, "_cpanel-dcv-test-record": true}

// mergeCPanelZone adds a cPanel zone's records to the account's zone of that domain and
// returns what it left out. The backup's records are the customer's and win: where the
// panel's zone has the same name and type (its defaults: @ A, www, mail, @ MX, a subdomain's
// A), the backup's records replace the panel's; a CNAME replaces everything at its name.
// Only the old server's address (serverIP, from cp/<user>; the backup's apex A when unknown)
// becomes the panel's address, in A records and SPF ip4: terms; any other address, host or
// MX is imported as it is. Kept as the panel has them: SOA, the apex NS and the A records of
// the hosts they name (the zone is served here). Left out: cPanel's service names and
// CalDAV/CardDAV/autodiscover records, the old server's DKIM keys (default selector; mail
// here is signed with this server's key) and _acme-challenge tokens.
func (w *Worker) mergeCPanelZone(accountID int64, zoneDomain, serverIP string, records []any) []string {
	zoneDomain = strings.ToLower(strings.TrimSuffix(zoneDomain, "."))
	var zoneID int64
	if w.Store.DB.QueryRow("SELECT id FROM dns_zones WHERE domain=? AND account_id=?", zoneDomain, accountID).Scan(&zoneID) != nil {
		if len(records) > 0 {
			return []string{"DNS records of " + zoneDomain + " (no DNS zone of this account for it)"}
		}
		return nil
	}
	var newIP, oldIP string
	_ = w.Store.DB.QueryRow("SELECT content FROM dns_records WHERE zone_id=? AND name='@' AND type='A' LIMIT 1", zoneID).Scan(&newIP)
	if ip := net.ParseIP(serverIP); ip != nil && ip.To4() != nil {
		oldIP = ip.String()
	}
	type rec struct {
		name, typ, content string
		ttl, priority      int
	}
	list := []rec{}
	for _, raw := range records {
		m, _ := raw.(map[string]any)
		name, _ := m["name"].(string)
		typ, _ := m["type"].(string)
		content, _ := m["content"].(string)
		ttl, _ := m["ttl"].(float64)
		priority, _ := m["priority"].(float64)
		r := rec{strings.ToLower(name), strings.ToUpper(typ), content, int(ttl), int(priority)}
		if serverIP == "" && r.name == "@" && r.typ == "A" && oldIP == "" {
			oldIP = r.content // shortcut: no cp/<user> in the backup, the apex is taken as the old server
		}
		list = append(list, r)
	}
	// The panel's zone as it is before the import.
	panel := map[string][]string{} // name|type -> dnsKey values
	names := map[string]bool{}
	cname := map[string]bool{}
	txt := map[string]bool{}      // name|content of the zone's TXT records
	policy := map[string]string{} // name|SPF or name|DMARC: the zone has one (one per name)
	nsHost := map[string]bool{}   // names of the apex NS hosts in this zone: they stay the panel's
	if rows, err := w.Store.DB.Query("SELECT name,type,content,priority FROM dns_records WHERE zone_id=?", zoneID); err == nil {
		for rows.Next() {
			var name, typ, content string
			var priority int
			if rows.Scan(&name, &typ, &content, &priority) == nil {
				name, typ = strings.ToLower(name), strings.ToUpper(typ)
				panel[name+"|"+typ] = append(panel[name+"|"+typ], dnsKey(typ, content, priority))
				names[name] = true
				switch typ {
				case "CNAME":
					cname[name] = true
				case "TXT":
					txt[name+"|"+content] = true
					if p := txtPolicy(content); p != "" {
						policy[name+"|"+p] = content
					}
				case "NS":
					if name == "@" {
						host := strings.ToLower(strings.TrimSuffix(content, "."))
						if host == zoneDomain {
							nsHost["@"] = true
						} else if rel, ok := strings.CutSuffix(host, "."+zoneDomain); ok {
							nsHost[rel] = true
						}
					}
				}
			}
		}
		rows.Close()
	}
	var cpanelNames, dkim, kept, invalid int
	var replacedPolicy, replaced []string
	// The backup's records by name and type, in the zone file's order; TXT apart (by content).
	var order []string
	var unmoved int
	groups := map[string][]rec{}
	backupTypes := map[string][]string{} // name -> the backup's non-TXT types there
	var txtList []rec
	for _, r := range list {
		first := strings.SplitN(r.name, ".", 2)[0]
		switch {
		case r.typ == "SOA" || (r.typ == "NS" && r.name == "@"):
			continue
		case cpanelServiceLabels[first] || strings.HasPrefix(r.name, "_acme-challenge"):
			cpanelNames++
			continue
		case strings.HasPrefix(r.name, "_caldav") || strings.HasPrefix(r.name, "_carddav") || strings.HasPrefix(r.name, "_autodiscover._tcp"):
			cpanelNames++
			continue
		case r.name == "default._domainkey" || strings.HasPrefix(r.name, "default._domainkey."):
			dkim++
			continue
		}
		if oldIP != "" && newIP != "" {
			if r.typ == "A" && r.content == oldIP {
				r.content = newIP
			}
			if r.typ == "TXT" && strings.HasPrefix(r.content, "v=spf1") {
				r.content = spfMoveIP(r.content, oldIP, newIP)
			}
		} else if oldIP != "" && r.typ == "A" && r.content == oldIP {
			unmoved++
		}
		if r.ttl < 60 || r.ttl > 604800 {
			r.ttl = store.DefaultDNSTTL
		}
		if !restoreDNSNameRE.MatchString(r.name) || !restoreDNSTypes[r.typ] || r.content == "" || strings.ContainsAny(r.content, "\r\n") || r.priority < 0 || r.priority > 65535 || (r.typ == "CNAME" && r.name == "@") || !store.DNSContentOK(r.typ, r.content) {
			invalid++
			continue
		}
		if r.typ == "TXT" {
			txtList = append(txtList, r)
			continue
		}
		key := r.name + "|" + r.typ
		if _, ok := groups[key]; !ok {
			order = append(order, key)
			backupTypes[r.name] = append(backupTypes[r.name], r.typ)
		}
		dup := false
		for _, g := range groups[key] {
			dup = dup || dnsKey(r.typ, g.content, g.priority) == dnsKey(r.typ, r.content, r.priority)
		}
		if !dup {
			groups[key] = append(groups[key], r)
		}
	}
	changed := false
	insert := func(r rec) bool {
		if _, err := w.Store.DB.Exec("INSERT INTO dns_records(zone_id,name,type,content,ttl,priority) VALUES (?,?,?,?,?,?)", zoneID, r.name, r.typ, r.content, r.ttl, r.priority); err != nil {
			invalid++
			return false
		}
		changed = true
		return true
	}
	for _, key := range order {
		group := groups[key]
		name, typ := group[0].name, group[0].typ
		mine := make([]string, 0, len(group))
		for _, r := range group {
			mine = append(mine, dnsKey(typ, r.content, r.priority))
		}
		if sameSet(mine, panel[key]) {
			continue // the panel's zone has these already
		}
		if nsHost[name] && (typ == "A" || typ == "AAAA" || typ == "CNAME") {
			kept += len(group)
			continue
		}
		// A CNAME holds its name alone: the backup's CNAME next to its own other records is
		// not a valid zone, whichever comes first in the file.
		if (typ == "CNAME" && (len(group) > 1 || len(backupTypes[name]) > 1)) || (typ != "CNAME" && slices.Contains(backupTypes[name], "CNAME")) {
			invalid += len(group)
			continue
		}
		// The panel's records of the name go and the backup's come in one transaction: a
		// failed insert leaves the panel's defaults in place.
		tx, err := w.Store.DB.Begin()
		if err != nil {
			invalid += len(group)
			continue
		}
		var why string
		switch {
		case typ == "CNAME" && names[name]:
			_, err = tx.Exec("DELETE FROM dns_records WHERE zone_id=? AND name=?", zoneID, name)
			why = name + " CNAME"
		case typ != "CNAME" && (cname[name] || len(panel[key]) > 0):
			_, err = tx.Exec("DELETE FROM dns_records WHERE zone_id=? AND name=? AND (type=? OR type='CNAME')", zoneID, name, typ)
			why = name + " " + typ
		}
		for _, r := range group {
			if err == nil {
				_, err = tx.Exec("INSERT INTO dns_records(zone_id,name,type,content,ttl,priority) VALUES (?,?,?,?,?,?)", zoneID, r.name, r.typ, r.content, r.ttl, r.priority)
			}
		}
		if err == nil {
			err = tx.Commit()
		}
		if err != nil {
			_ = tx.Rollback()
			invalid += len(group)
			continue
		}
		changed = true
		if why != "" {
			replaced = append(replaced, why)
		}
		if typ == "CNAME" {
			for k := range panel {
				if strings.HasPrefix(k, name+"|") {
					delete(panel, k)
				}
			}
			for k := range txt {
				if strings.HasPrefix(k, name+"|") {
					delete(txt, k)
				}
			}
			delete(policy, name+"|SPF")
			delete(policy, name+"|DMARC")
		} else {
			delete(panel, name+"|CNAME")
		}
		panel[key] = mine
		cname[name] = typ == "CNAME"
		names[name] = true
	}
	// TXT records are compared by content: a name holds many (site verifications). SPF and
	// DMARC are one per name: the customer's own replaces the panel's default.
	for _, r := range txtList {
		if cname[r.name] {
			kept++ // a name with a CNAME holds no other record
			continue
		}
		if txt[r.name+"|"+r.content] {
			continue
		}
		if p := txtPolicy(r.content); p != "" {
			if old, ok := policy[r.name+"|"+p]; ok {
				if _, err := w.Store.DB.Exec("UPDATE dns_records SET content=? WHERE zone_id=? AND name=? AND type='TXT' AND content=?", r.content, zoneID, r.name, old); err == nil {
					replacedPolicy = append(replacedPolicy, p+" of "+r.name)
					policy[r.name+"|"+p], txt[r.name+"|"+r.content] = r.content, true
					changed = true
				}
				continue
			}
		}
		if insert(r) {
			txt[r.name+"|"+r.content] = true
			if p := txtPolicy(r.content); p != "" {
				policy[r.name+"|"+p] = r.content
			}
		}
	}
	if changed {
		_, _ = w.Store.DB.Exec("UPDATE dns_zones SET serial=serial+1 WHERE id=?", zoneID)
		_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','queued',?)`, fmt.Sprintf(`{"zoneId":%d}`, zoneID))
	}
	var notes []string
	if cpanelNames > 0 {
		notes = append(notes, fmt.Sprintf("DNS %s: %d records of cPanel's own services (cpanel, whm, webdisk, calendars, contacts, autodiscover SRV, validation tokens)", zoneDomain, cpanelNames))
	}
	if dkim > 0 {
		notes = append(notes, fmt.Sprintf("DNS %s: %d DKIM keys of the old server (default._domainkey; mail is signed with this server's key)", zoneDomain, dkim))
	}
	if kept > 0 {
		notes = append(notes, fmt.Sprintf("DNS %s: %d records at the zone's nameserver hosts or next to a CNAME (the panel's kept)", zoneDomain, kept))
	}
	if invalid > 0 {
		notes = append(notes, fmt.Sprintf("DNS %s: %d records not accepted (invalid content, or a CNAME next to other records)", zoneDomain, invalid))
	}
	if unmoved > 0 {
		notes = append(notes, fmt.Sprintf("DNS %s: %d records still point at the old server %s (the zone has no A record at @ to move them to)", zoneDomain, unmoved, oldIP))
	}
	if len(replaced) > 0 {
		notes = append(notes, "DNS "+zoneDomain+": the backup's records replaced the panel's defaults for "+strings.Join(replaced, ", "))
	}
	if len(replacedPolicy) > 0 {
		notes = append(notes, "DNS "+zoneDomain+": the backup's own "+strings.Join(replacedPolicy, ", ")+" replaced the panel's default (check the senders it names)")
	}
	return notes
}

// spfMoveIP replaces the old server's address in an SPF record's ip4: terms (any qualifier,
// with or without /32) and leaves every other term as it is: ip4:1.2.3.45 or a /24 range
// that only starts with the old address is another sender.
func spfMoveIP(spf, oldIP, newIP string) string {
	fields := strings.Fields(spf)
	for i, f := range fields {
		term := strings.TrimLeft(f, "+-~?")
		if strings.EqualFold(term, "ip4:"+oldIP) || strings.EqualFold(term, "ip4:"+oldIP+"/32") {
			fields[i] = f[:len(f)-len(term)] + "ip4:" + newIP
		}
	}
	return strings.Join(fields, " ")
}

// dnsKey is a record's value for comparing two zones: content without the final dot, case
// folded for host names, and the priority for MX and SRV.
func dnsKey(typ, content string, priority int) string {
	if typ != "TXT" {
		content = strings.ToLower(strings.TrimSuffix(content, "."))
	}
	if typ == "MX" || typ == "SRV" {
		return content + "|" + strconv.Itoa(priority)
	}
	return content
}

// sameSet reports whether a and b hold the same values, order ignored.
func sameSet(a, b []string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	in := map[string]int{}
	for _, v := range b {
		in[v]++
	}
	for _, v := range a {
		if in[v] == 0 {
			return false
		}
		in[v]--
	}
	return true
}

// txtPolicy names a TXT record a name may hold only once (SPF, DMARC), "" for others.
func txtPolicy(content string) string {
	low := strings.ToLower(strings.TrimSpace(content))
	switch {
	case strings.HasPrefix(low, "v=spf1"):
		return "SPF"
	case strings.HasPrefix(low, "v=dmarc1"):
		return "DMARC"
	}
	return ""
}

// installedPHPFor returns the PHP version a restored or imported site gets: the one it had
// when its server has it for the engine's handler (php_versions, or nodes.php_runtimes of a
// server besides the panel's own), else the lowest installed
// version above it (7.4 on a server with 8.1 and 8.3 runs 8.1), else the highest installed
// one. An empty want returns "": the caller keeps its default.
func (w *Worker) installedPHPFor(nodeID int64, want, engine string) string {
	if want == "" {
		return ""
	}
	installed := []string{}
	var runtimes string
	_ = w.Store.DB.QueryRow("SELECT php_runtimes FROM nodes WHERE id=? AND is_local=0", nodeID).Scan(&runtimes)
	if runtimes != "" {
		for _, runtime := range strings.Split(runtimes, ",") {
			if v, handler, _ := strings.Cut(runtime, "/"); handler == phprt.HandlerFor(engine, v) {
				installed = append(installed, v)
			}
		}
	} else if rows, err := w.Store.DB.Query("SELECT version,handler FROM php_versions"); err == nil {
		for rows.Next() {
			var v, handler string
			if rows.Scan(&v, &handler) == nil && handler == phprt.HandlerFor(engine, v) {
				installed = append(installed, v)
			}
		}
		rows.Close()
	}
	return nearestPHP(want, installed)
}

// nearestPHP: want if installed, else the lowest installed above it, else the highest
// installed, else the system version.
func nearestPHP(want string, installed []string) string {
	parse := func(v string) (int, int) {
		major, minor, _ := strings.Cut(v, ".")
		a, _ := strconv.Atoi(major)
		b, _ := strconv.Atoi(minor)
		return a, b
	}
	less := func(x, y string) bool {
		xa, xb := parse(x)
		ya, yb := parse(y)
		return xa < ya || (xa == ya && xb < yb)
	}
	above, highest := "", ""
	for _, v := range installed {
		if v == want {
			return v
		}
		if less(want, v) && (above == "" || less(v, above)) {
			above = v
		}
		if highest == "" || less(highest, v) {
			highest = v
		}
	}
	switch {
	case above != "":
		return above
	case highest != "":
		return highest
	}
	return phprt.SystemVersion
}

// anyList returns v as a list, or nil.
func anyList(v any) []any {
	list, _ := v.([]any)
	return list
}

// localAddress reports whether ip is one of this server's addresses.
func localAddress(ip string) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true // cannot tell: say nothing about where the domain points
	}
	for _, addr := range addrs {
		if n, ok := addr.(*net.IPNet); ok && n.IP.String() == ip {
			return true
		}
	}
	return false
}
