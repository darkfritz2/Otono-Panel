// Putting an account back from a snapshot: files, then the panel's own records.

package worker

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// restoreTerminatedAccount puts a terminated account's backup into the account built again
// for it (api restoreAccount): first the panel records the backup kept (other sites, so the
// agent restores their mail, certificates and zones too), then files, databases (created
// here; a name in use now is left out), grants, mail, certificates and cron, then the
// mailboxes, forwarders and DNS records. What could not come back is named in the audit
// log (account.restored) and the server log.
func (w *Worker) restoreTerminatedAccount(jobID, accountID int64, username, home, path, endpoint string, backupID int64, finish func(string, string)) {
	notes, err := w.restoreSnapshot(accountID, username, home, path, endpoint, false)
	if err != nil {
		finish("failed", err.Error())
		return
	}
	notes = shortNotes(notes)
	_ = w.Store.Audit(0, "system", "account.restored", "backup", strconv.FormatInt(backupID, 10), map[string]any{"account": username, "notRestored": notes})
	log.Printf("backup.restore job %d: account %s built again from backup %d; not restored: %s", jobID, username, backupID, strings.Join(notes, "; "))
	finish("completed", "")
}

// restoredLater: the agent leaves out the zone of a domain without a site ("dns <domain>.zone"), but
// restoreSnapshot makes it from the backup's records afterwards, with a note of its own on failure.
func restoredLater(note string, panel map[string]any) bool {
	file, ok := strings.CutPrefix(note, "dns ")
	zones, _ := panel["dnsRecords"].(map[string]any)
	_, listed := zones[strings.TrimSuffix(file, ".zone")]
	return ok && listed
}

// shortNotes makes the notes fit the audit log: names in them come from the archive, and one too long
// or too many would lose the whole entry.
func shortNotes(notes []string) []string {
	const most, longest = 200, 300
	out := []string{}
	for i, note := range notes {
		if i == most {
			return append(out, fmt.Sprintf("%d more", len(notes)-most))
		}
		note = strings.Map(func(r rune) rune {
			if r < ' ' || r == 0x7f {
				return ' '
			}
			return r
		}, note)
		if r := []rune(note); len(r) > longest {
			note = string(r[:longest]) + "…"
		}
		out = append(out, note)
	}
	return out
}

var appDatabaseRE = regexp.MustCompile(`^(?:wp|wpstg|app)_([a-z][a-z0-9_]{0,31})_[0-9a-f]{6}$`)

// appDatabase reports whether db is a name the agent gives the database of an app of this account
// (createAppDatabase), and no account is called so that the name could be one of its own.
func (w *Worker) appDatabase(accountID int64, username, db string) (bool, error) {
	if m := appDatabaseRE.FindStringSubmatch(db); m == nil || m[1] != username {
		return false, nil
	}
	var others int
	err := w.Store.DB.QueryRow("SELECT COUNT(*) FROM accounts WHERE id<>? AND LEFT(?,CHAR_LENGTH(username)+1)=CONCAT(username,'_')", accountID, db).Scan(&others)
	return others == 0, err
}

// restoreSnapshot does the work of restoreTerminatedAccount and of a restore from an
// uploaded archive (restoreArchive). existing: the account had its panel records before
// (a restore over it, or a rebuilt server): they win, and what this server lacks of them
// is made again (reapplyAccount).
func (w *Worker) restoreSnapshot(accountID int64, username, home, folder, endpoint string, existing bool) ([]string, error) {
	var status, domain string
	_ = w.Store.DB.QueryRow("SELECT status,domain FROM accounts WHERE id=?", accountID).Scan(&status, &domain)
	if status != "active" && status != "transferring" { // transfer.go
		return nil, errors.New("account is not active (" + status + "): nothing was restored")
	}
	owned, err := w.accountDatabases(accountID)
	if err != nil {
		return nil, err
	}
	emails, err := w.column("SELECT b.email FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=?", accountID)
	if err != nil {
		return nil, err
	}
	logins, err := w.column("SELECT username FROM ftp_accounts WHERE account_id=?", accountID)
	if err != nil {
		return nil, err
	}
	info, err := w.Agent.Call(endpoint, "backup.panel", map[string]any{"username": username, "path": folder, "mailboxes": emails, "ftp": logins})
	if err != nil {
		return nil, errors.New("read backup: " + err.Error())
	}
	panel, _ := info["panel"].(map[string]any)
	notes := []string{}
	imported := strings.HasPrefix(path.Base(folder), "import-") // an uploaded archive: names in it are not trusted
	if existing {
		// Before the files: they bring authorized_keys back, and a user made again on a rebuilt
		// server has the normal shell until this runs. Harmless when nothing is missing.
		if err := w.applyResources(accountID, false); err != nil {
			notes = append(notes, "limits ("+err.Error()+")")
		}
		var mode string
		if err := w.Store.DB.QueryRow("SELECT shell_mode FROM accounts WHERE id=?", accountID).Scan(&mode); err != nil {
			return nil, err
		}
		if mode == "jailed" || mode == "disabled" {
			if _, err := w.Agent.Call(endpoint, "account.shell", map[string]any{"username": username, "homeDir": home, "mode": mode}); err != nil {
				return nil, errors.New("set the account's shell, nothing was restored: " + err.Error())
			}
		}
	}
	dbs, apps := []any{}, 0
	for _, raw := range anyList(info["databases"]) {
		db := fmt.Sprint(raw)
		var used int
		if err := w.Store.DB.QueryRow("SELECT (SELECT COUNT(*) FROM account_databases WHERE name=? AND account_id<>?)+(SELECT COUNT(*) FROM app_services WHERE db_name=? AND account_id<>?)", db, accountID, db, accountID).Scan(&used); err != nil {
			return nil, err
		}
		if used > 0 {
			notes = append(notes, "database "+db+" (another account has it)")
			continue
		}
		if app, err := w.appDatabase(accountID, username, db); err != nil {
			return nil, err
		} else if app {
			dbs = append(dbs, db)
			if !existing {
				apps++
			}
			continue
		}
		named := db == username || strings.HasPrefix(db, username+"_")
		if !named && len(username) > 8 && strings.HasPrefix(db, username[:8]+"_") {
			// cPanel's form of a longer name, unless an account has just those 8 characters.
			var other int
			if err := w.Store.DB.QueryRow("SELECT COUNT(*) FROM accounts WHERE username=?", username[:8]).Scan(&other); err != nil {
				return nil, err
			}
			named = other == 0
		}
		if imported && !named && !slices.Contains(owned, raw) {
			notes = append(notes, "database "+db+" (not a name of this account)")
			continue
		}
		dbs = append(dbs, db)
	}
	if apps > 0 {
		notes = append(notes, "the entries on the WordPress page (the sites themselves are back: press Find sites there)")
	}
	// A domain another account has now (as a site, mail domain or zone) is left out: the
	// agent restores mail, zones and certificates of every domain this account owns.
	sites := []any{}
	for _, raw := range anyList(panel["sites"]) {
		site, _ := raw.(map[string]any)
		d, _ := site["domain"].(string)
		var own, taken int
		_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM sites WHERE domain=? AND account_id=?", d, accountID).Scan(&own)
		if own > 0 {
			continue // the panel has it already
		}
		if existing {
			notes = append(notes, "domain "+d+" (removed from the account since: add it again)")
			continue
		}
		if root, _ := site["documentRoot"].(string); imported && (!restoreDomainRE.MatchString(d) || root != path.Clean(root) || !strings.HasPrefix(root, home+"/")) {
			notes = append(notes, fmt.Sprintf("domain %q (its name or folder is not valid here)", d))
			continue
		}
		_ = w.Store.DB.QueryRow("SELECT (SELECT COUNT(*) FROM sites WHERE domain=?)+(SELECT COUNT(*) FROM mail_domains WHERE domain=? AND account_id<>?)+(SELECT COUNT(*) FROM dns_zones WHERE domain=? AND account_id<>?)", d, d, accountID, d, accountID).Scan(&taken)
		if other, err := w.Store.DomainBelongsToOther(accountID, d); err != nil {
			return nil, err
		} else if imported && other {
			taken++ // x.victim.com
		}
		if d == "" || taken > 0 {
			notes = append(notes, "domain "+d+" (another account has it)")
			continue
		}
		sites = append(sites, site)
	}
	if !existing {
		parts := map[string]any{"sites": sites, "mainPhpVersion": panel["mainPhpVersion"]}
		if imported {
			for _, raw := range sites { // only an administrator chooses an engine
				site, _ := raw.(map[string]any)
				delete(site, "engine")
			}
		} else {
			parts["mainEngine"] = panel["mainEngine"]
		}
		notes = append(notes, w.importCPanelParts(endpoint, accountID, domain, parts)...)
		notes = append(notes, w.restoreMailDomains(accountID, anyList(panel["mailDomains"]), imported)...)
	}
	result, err := w.Agent.Call(endpoint, "backup.restore", map[string]any{"username": username, "homeDir": home, "path": folder, "databases": dbs, "ownedDatabases": owned, "domains": w.accountDomains(accountID), "recreate": true, "quota": w.quotaLimits(accountID)})
	if err != nil {
		return nil, err
	}
	users, _ := result["databaseUsers"].(map[string]any)
	for _, raw := range anyList(result["databases"]) {
		db := fmt.Sprint(raw)
		dbUser := username
		if u, ok := users[db].(string); ok && u != "" {
			dbUser = u
		}
		_, _ = w.Store.DB.Exec(`INSERT IGNORE INTO account_databases(account_id,engine,name,username,status,charset,remote_hosts) VALUES (?,'mariadb',?,?,'active','utf8mb4','[]')`, accountID, db, dbUser)
	}
	// Other users the grants made (an app's second user) are the account's too.
	for _, raw := range anyList(result["databaseUsersCreated"]) {
		user := fmt.Sprint(raw)
		var main int
		_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM account_databases WHERE account_id=? AND username=?", accountID, user).Scan(&main)
		if main == 0 {
			_, _ = w.Store.DB.Exec("INSERT IGNORE INTO account_database_users(account_id,username) VALUES (?,?)", accountID, user)
		}
	}
	for _, item := range anyList(result["skipped"]) {
		note := fmt.Sprint(item)
		if existing && strings.HasPrefix(note, "database user ") && strings.HasSuffix(note, " (exists already)") {
			continue // its own user, with the password it has now
		}
		if !existing && restoredLater(note, panel) {
			continue
		}
		notes = append(notes, note)
	}
	if warning, _ := result["warning"].(string); warning != "" {
		notes = append(notes, warning)
	}
	if existing {
		return append(notes, w.reapplyAccount(accountID, endpoint, username, home, panel, anyList(info["missingMailboxes"]), anyList(info["missingFtp"]))...), nil
	}
	// A backup made before panel.json has no mailbox list: the maildirs the restore put back
	// name them, with a new password (the owner sets one).
	boxes := anyList(panel["mailboxes"])
	if len(panel) == 0 {
		boxes = anyList(result["mailboxes"])
	}
	for _, raw := range boxes {
		box, _ := raw.(map[string]any)
		if hash, _ := box["passwordHash"].(string); box != nil && hash == "" {
			notes = append(notes, "mailbox "+fmt.Sprint(box["email"])+" (new password: set one)")
		}
	}
	notes = append(notes, w.importCPanelParts(endpoint, accountID, domain, map[string]any{"mailboxes": boxes, "forwarders": panel["forwarders"]})...)
	notes = append(notes, w.restoreCatchalls(accountID, endpoint, panel["catchall"])...)
	if zones, ok := panel["dnsRecords"].(map[string]any); ok {
		tried := 0
		for zone, raw := range zones {
			if tried++; tried > 1000 {
				notes = append(notes, "DNS zones after the first 1000")
				break
			}
			var zoneID int64
			const own = "SELECT id FROM dns_zones WHERE account_id=? AND domain=?"
			if w.Store.DB.QueryRow(own, accountID, zone).Scan(&zoneID) != nil {
				// The zone of another site of the account: made as on the Zone editor's page, for a site only.
				err := errors.New("the panel cannot make it")
				if imported {
					// Its owner may have edited an uploaded archive, and could not make this zone.
					err = errors.New("not made from an uploaded or fetched archive: add the zone under DNS and check who owns the domain")
				} else if w.RestoreZone != nil {
					err = w.RestoreZone(accountID, zone)
				}
				if err == nil && w.Store.DB.QueryRow(own, accountID, zone).Scan(&zoneID) != nil {
					err = errors.New("another account has it")
				}
				if err != nil {
					notes = append(notes, "DNS zone "+zone+" ("+err.Error()+")")
					continue
				}
			}
			// The records pass the API's checks (dns.go addDNSRecord) and replace the defaults
			// all together, or the zone keeps its defaults.
			if err := w.replaceZoneRecords(zoneID, anyList(raw)); err != nil {
				notes = append(notes, "DNS records of "+zone+" ("+err.Error()+": the zone has the default records)")
				continue
			}
			_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('dns.apply','queued',?)`, fmt.Sprintf(`{"zoneId":%d}`, zoneID))
		}
	} else {
		notes = append(notes, "DNS records (this backup has no panel records: the zone has the default records)")
	}
	if _, ok := panel["ftp"]; ok {
		oldHome, _ := panel["home"].(string)
		notes = append(notes, w.restoreFTPLogins(endpoint, accountID, username, domain, oldHome, home, anyList(panel["ftp"]))...)
	} else {
		notes = append(notes, "FTP accounts (this backup has no FTP list: add them again)")
	}
	notes = append(notes, w.restoreContainers(accountID, panel["containers"])...)
	kinds, _ := panel["certificates"].(map[string]any)
	// Only an administrator chooses an authority (it may cost their credit): not from an archive
	// someone uploaded.
	var authorities map[string]any
	if !imported {
		authorities, _ = panel["certificateAuthorities"].(map[string]any)
	}
	notes = append(notes, w.adoptCertificates(accountID, func(domain any) (map[string]any, error) {
		return w.Agent.Call(endpoint, "ssl.info", map[string]any{"domain": domain})
	}, kinds, authorities)...)
	if settings, _ := panel["settings"].(map[string]any); len(settings) > 0 {
		if w.RestoreSettings == nil {
			notes = append(notes, "the account's settings")
		} else {
			notes = append(notes, w.RestoreSettings(accountID, settings)...)
		}
	}
	// The certificates came back after the sites were made: write the sites again with them.
	if _, err := w.Store.DB.Exec("INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',JSON_OBJECT('siteId',id) FROM sites WHERE account_id=? AND status='active'", accountID); err != nil {
		notes = append(notes, "sites ("+err.Error()+")")
	}
	return notes, nil
}

// quotaLimits are the account's disk limits. An administrator's restore sends them: the agent lifts
// them for its duration (quota_lift.go).
func (w *Worker) quotaLimits(accountID int64) map[string]any {
	var disk, bandwidth, inodes int64
	_ = w.Store.DB.QueryRow("SELECT "+store.AccountLimitsSQL+",p.max_inodes FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?", accountID).Scan(&disk, &bandwidth, &inodes)
	return map[string]any{"diskMb": disk, "inodes": inodes}
}

// restoreArchive restores an uploaded archive this panel made (agent backup_adopt.go).
func (w *Worker) restoreArchive(accountID int64, username, home, archive, endpoint string, existing bool) ([]string, error) {
	adopted, err := w.Agent.Call(endpoint, "backup.adopt", map[string]any{"username": username, "archivePath": archive})
	if err != nil {
		return nil, err
	}
	folder, _ := adopted["path"].(string)
	// A copy for this restore only. One that a crash leaves goes with the next restore.
	defer func() { _, _ = w.Agent.Call(endpoint, "backup.prune", map[string]any{"paths": []any{folder}}) }()
	notes := []string{}
	for _, item := range anyList(adopted["skipped"]) {
		notes = append(notes, fmt.Sprint(item))
	}
	more, err := w.restoreSnapshot(accountID, username, home, folder, endpoint, existing)
	return append(notes, more...), err
}

// reapplyAccount writes the account's panel records to the server again after a restore
// into an existing account: its zones and sites (the restore put the backup's certificates
// in place), mail domains and forwarders, and the mailboxes and FTP logins the server
// lacks, with the passwords the backup has. Everything here may run twice.
// shortcut: mailing lists, Web Disk logins, apps and protected folders'
// logins outside the home are not written again; add them here when a rebuild needs them
// (docs/BACKUPS.md names them).
func (w *Worker) reapplyAccount(accountID int64, endpoint, username, home string, panel map[string]any, missingMail, missingFTP []any) []string {
	notes := []string{}
	queue := func(jobType, query string, args ...any) {
		if _, err := w.Store.DB.Exec("INSERT INTO jobs(type,status,payload) SELECT '"+jobType+"','queued',"+query, args...); err != nil {
			notes = append(notes, jobType+" ("+err.Error()+")")
		}
	}
	hashes := func(list, key string) map[string]string {
		out := map[string]string{}
		for _, raw := range anyList(panel[list]) {
			m, _ := raw.(map[string]any)
			name, _ := m[key].(string)
			hash, _ := m["passwordHash"].(string)
			out[name] = hash
		}
		return out
	}
	queue("mail.domain", "JSON_OBJECT('mailDomainId',id) FROM mail_domains WHERE account_id=?", accountID)
	mailHash := hashes("mailboxes", "email")
	for _, raw := range missingMail {
		email := fmt.Sprint(raw)
		field, value := "passwordHash", mailHash[email]
		if value == "" {
			field, value = "password", "Imp!"+security.RandomToken(16)
			notes = append(notes, "mailbox "+email+" (new password: set one)")
		}
		queue("mail.mailbox", "JSON_OBJECT('mailboxId',id,'"+field+"',?) FROM mailboxes WHERE email=?", security.SealJobSecret(value), email)
		var id int64
		if w.Store.DB.QueryRow("SELECT id FROM mailboxes WHERE email=?", email).Scan(&id) == nil {
			_ = w.Store.QueueSieve(id) // its filters and autoresponder
		}
	}
	queue("mail.forwarder", "JSON_OBJECT('forwarderId',f.id) FROM mail_forwarders f JOIN mail_domains m ON m.id=f.domain_id WHERE m.account_id=?", accountID)
	notes = append(notes, w.restoreCatchalls(accountID, endpoint, panel["catchall"])...)
	ftpHash := hashes("ftp", "username")
	for _, raw := range missingFTP {
		name := fmt.Sprint(raw)
		var dir string
		if err := w.Store.DB.QueryRow("SELECT home_dir FROM ftp_accounts WHERE account_id=? AND username=?", accountID, name).Scan(&dir); err != nil {
			notes = append(notes, "FTP "+name+" ("+err.Error()+")")
			continue
		}
		hash := ftpHash[name]
		if _, err := w.Agent.Call(endpoint, "ftp.create", map[string]any{"username": name, "homeDir": dir, "systemUser": username, "accountHome": home, "password": security.RandomToken(18), "passwordHash": hash}); err != nil {
			notes = append(notes, "FTP "+name+" ("+err.Error()+")")
		} else if hash == "" {
			notes = append(notes, "FTP "+name+" (new password: set one)")
		}
	}
	notes = append(notes, w.restoreContainers(accountID, panel["containers"])...)
	queue("dns.apply", "JSON_OBJECT('zoneId',id) FROM dns_zones WHERE account_id=?", accountID)
	queue("site.apply", "JSON_OBJECT('siteId',id) FROM sites WHERE account_id=? AND status='active'", accountID)
	return notes
}

// column reads one text column.
func (w *Worker) column(query string, args ...any) ([]any, error) {
	rows, err := w.Store.DB.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []any{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// restoreDomainRE is a site name an uploaded archive may bring (the agent checks again).
var restoreDomainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// restoreFTPLogins makes a backup's FTP logins again, with their old passwords when the
// backup has the hash. A login is the account's own name or login@<its domain> (as the API
// makes them, api/ftp.go), with a folder inside the new home: the old home is moved to the
// new one (a restore may land on another home disk).
func (w *Worker) restoreFTPLogins(endpoint string, accountID int64, username, domain, oldHome, home string, logins []any) []string {
	notes := []string{}
	for _, raw := range logins {
		login, _ := raw.(map[string]any)
		name, _ := login["username"].(string)
		dir, _ := login["homeDir"].(string)
		hash, _ := login["passwordHash"].(string)
		local, at, _ := strings.Cut(name, "@")
		if name != username && (at != domain || local == "") {
			notes = append(notes, "FTP "+name+" (not a login of this account)")
			continue
		}
		dir = path.Clean(dir)
		switch {
		case oldHome != "" && (dir == oldHome || strings.HasPrefix(dir, oldHome+"/")):
			dir = home + strings.TrimPrefix(dir, oldHome)
		case dir == home || strings.HasPrefix(dir, home+"/"):
		default:
			notes = append(notes, "FTP "+name+" (its folder is outside the home)")
			continue
		}
		res, err := w.Store.DB.Exec(`INSERT INTO ftp_accounts(account_id,username,home_dir,status) VALUES (?,?,?,'pending')`, accountID, name, dir)
		if err != nil {
			notes = append(notes, "FTP "+name+" (the login exists already)")
			continue
		}
		id, _ := res.LastInsertId()
		// The random password only makes the entry; the hash then replaces it.
		if _, err := w.Agent.Call(endpoint, "ftp.create", map[string]any{"username": name, "homeDir": dir, "systemUser": username, "accountHome": home, "password": security.RandomToken(18), "passwordHash": hash}); err != nil {
			_, _ = w.Store.DB.Exec("DELETE FROM ftp_accounts WHERE id=?", id)
			notes = append(notes, "FTP "+name+" ("+err.Error()+")")
			continue
		}
		_, _ = w.Store.DB.Exec("UPDATE ftp_accounts SET status='active' WHERE id=?", id)
		if hash == "" {
			notes = append(notes, "FTP "+name+" (new password: set one)")
		}
	}
	return notes
}

var (
	// As the API's dnsNameRE and type list (api/dns.go).
	restoreDNSNameRE = regexp.MustCompile(`^(\*|@|[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?)$`)
	restoreDNSTypes  = map[string]bool{"A": true, "AAAA": true, "CNAME": true, "MX": true, "NS": true, "TXT": true, "SRV": true, "CAA": true}
)

// replaceZoneRecords puts a backup's records in place of a zone's, in one transaction,
// after the checks the API makes on a new record.
func (w *Worker) replaceZoneRecords(zoneID int64, records []any) error {
	type rec struct {
		name, typ, content string
		ttl, priority      int
	}
	list := make([]rec, 0, len(records))
	for _, raw := range records {
		m, ok := raw.(map[string]any)
		if !ok {
			return errors.New("a record is not readable")
		}
		name, _ := m["name"].(string)
		typ, _ := m["type"].(string)
		content, _ := m["content"].(string)
		ttl, _ := m["ttl"].(float64)
		priority, _ := m["priority"].(float64)
		name, typ = strings.ToLower(strings.TrimSpace(name)), strings.ToUpper(strings.TrimSpace(typ))
		if !restoreDNSNameRE.MatchString(name) || !restoreDNSTypes[typ] || content == "" || strings.ContainsAny(content, "\r\n") || ttl < 1 || ttl > 604800 || priority < 0 || priority > 65535 || !store.DNSContentOK(typ, content) {
			return fmt.Errorf("record %q %s is not valid", name, typ)
		}
		list = append(list, rec{name, typ, content, int(ttl), int(priority)})
	}
	tx, err := w.Store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM dns_records WHERE zone_id=?", zoneID); err != nil {
		return err
	}
	for _, r := range list {
		if _, err := tx.Exec(`INSERT INTO dns_records(zone_id,name,type,content,ttl,priority) VALUES (?,?,?,?,?,?)`, zoneID, r.name, r.typ, r.content, r.ttl, r.priority); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("UPDATE dns_zones SET serial=serial+1 WHERE id=?", zoneID); err != nil {
		return err
	}
	return tx.Commit()
}

// backupPanelRecords collects the panel records a backup keeps in panel.json (agent
// backup_panel.go), so a terminated account can be built again: its other sites, DNS
// records, mailboxes, forwarders, FTP logins and PHP versions. The agent adds the
// mailboxes' and FTP logins' password hashes.
// The keys are the ones importCPanelParts reads.
func (w *Worker) backupPanelRecords(accountID int64, endpoint string) (map[string]any, error) {
	// A list that could not be read is an error: an empty one in panel.json would look like an
	// account without sites or mailboxes when it is restored.
	var failed error
	query := func(q string, args ...any) *sql.Rows {
		rows, err := w.Store.DB.Query(q, args...)
		if err != nil {
			if failed == nil {
				failed = fmt.Errorf("the panel's records of the account could not be read: %w", err)
			}
			return nil
		}
		return rows
	}
	sites := []any{}
	if rows := query(`SELECT s.domain,s.type,s.document_root,s.php_version,COALESCE(s.redirect_to,''),COALESCE((SELECT p.domain FROM sites p WHERE p.id=s.parent_id),''),s.status='suspended' AND a.suspended_at IS NULL AND a.status<>'suspended',s.engine
		FROM sites s JOIN accounts a ON a.id=s.account_id WHERE s.account_id=? AND s.type<>'main' ORDER BY s.id`, accountID); rows != nil {
		for rows.Next() {
			var domain, typ, root, php, redirect, parent, engine string
			var suspended bool // the site alone, not with its account
			if rows.Scan(&domain, &typ, &root, &php, &redirect, &parent, &suspended, &engine) == nil {
				sites = append(sites, map[string]any{"domain": domain, "type": typ, "documentRoot": root, "phpVersion": php, "redirectTo": redirect, "parent": parent, "siteSuspended": suspended, "engine": engine})
			}
		}
		failed = errors.Join(failed, rows.Err())
		rows.Close()
	}
	zones := map[string]any{}
	if rows := query("SELECT z.domain,r.name,r.type,r.content,r.ttl,r.priority FROM dns_records r JOIN dns_zones z ON z.id=r.zone_id WHERE z.account_id=? AND r.status='active' ORDER BY r.id", accountID); rows != nil {
		for rows.Next() {
			var zone, name, typ, content string
			var ttl, priority int
			if rows.Scan(&zone, &name, &typ, &content, &ttl, &priority) == nil {
				list, _ := zones[zone].([]any)
				zones[zone] = append(list, map[string]any{"name": name, "type": typ, "content": content, "ttl": ttl, "priority": priority})
			}
		}
		failed = errors.Join(failed, rows.Err())
		rows.Close()
	}
	boxes := []any{}
	if rows := query("SELECT b.email,b.quota_mb FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=? ORDER BY b.id", accountID); rows != nil {
		for rows.Next() {
			var email string
			var quota int64
			if rows.Scan(&email, &quota) == nil {
				boxes = append(boxes, map[string]any{"email": email, "quotaMb": quota})
			}
		}
		failed = errors.Join(failed, rows.Err())
		rows.Close()
	}
	forwarders := []any{}
	if rows := query("SELECT f.source,f.destination FROM mail_forwarders f JOIN mail_domains m ON m.id=f.domain_id WHERE m.account_id=? ORDER BY f.id", accountID); rows != nil {
		for rows.Next() {
			var source, destination string
			if rows.Scan(&source, &destination) == nil {
				forwarders = append(forwarders, map[string]any{"source": source, "destination": destination})
			}
		}
		failed = errors.Join(failed, rows.Err())
		rows.Close()
	}
	// Catch-all addresses are only in Postfix's map on the server.
	catchall := map[string]any{}
	domains, err := w.column("SELECT domain FROM mail_domains WHERE account_id=? ORDER BY id", accountID)
	if err != nil && failed == nil {
		failed = fmt.Errorf("the account's mail domains could not be read: %w", err)
	}
	for _, d := range domains {
		if dest, err := w.catchallOf(endpoint, d); err != nil {
			if failed == nil {
				failed = fmt.Errorf("the catch-all address of %v could not be read: %w", d, err)
			}
		} else if dest != "" {
			catchall[fmt.Sprint(d)] = dest
		}
	}
	var home, domain, mainPHP, mainEngine string
	if err := w.Store.DB.QueryRow("SELECT a.home_dir,a.domain,COALESCE((SELECT s.php_version FROM sites s WHERE s.account_id=a.id AND s.type='main' ORDER BY s.id LIMIT 1),''),COALESCE((SELECT s.engine FROM sites s WHERE s.account_id=a.id AND s.type='main' ORDER BY s.id LIMIT 1),'') FROM accounts a WHERE a.id=?", accountID).Scan(&home, &domain, &mainPHP, &mainEngine); err != nil && failed == nil {
		failed = fmt.Errorf("the account could not be read: %w", err)
	}
	ftp := []any{}
	if rows := query("SELECT username,home_dir FROM ftp_accounts WHERE account_id=? AND status='active' ORDER BY id", accountID); rows != nil {
		for rows.Next() {
			var username, dir string
			if rows.Scan(&username, &dir) == nil {
				ftp = append(ftp, map[string]any{"username": username, "homeDir": dir})
			}
		}
		failed = errors.Join(failed, rows.Err())
		rows.Close()
	}
	settings := AccountSettings(accountID, query, func(err error) { failed = errors.Join(failed, err) })
	certificates := map[string]any{} // who ordered them; the files themselves are in the backup's ssl folder
	if rows := query("SELECT domain,kind FROM certificates WHERE account_id=? AND status='active' ORDER BY id", accountID); rows != nil {
		for rows.Next() {
			var domain, kind string
			if rows.Scan(&domain, &kind) == nil {
				certificates[domain] = kind
			}
		}
		failed = errors.Join(failed, rows.Err())
		rows.Close()
	}
	// The authority an administrator chose for a domain, by its address: an id means nothing on
	// another panel. "" is Let's Encrypt; a domain on the AutoSSL default is left out.
	authorities := map[string]any{}
	// The domain's newest row, whatever became of it, as AutoSSL reads it (autossl.go): an older
	// row keeps the choice the administrator has since changed.
	if rows := query(`SELECT c.domain,COALESCE(a.directory,'') FROM certificates c LEFT JOIN acme_authorities a ON a.id=c.authority_id
		WHERE c.id IN (SELECT MAX(id) FROM certificates WHERE account_id=? AND kind='acme' GROUP BY domain)
		AND c.authority_id IS NOT NULL AND (c.authority_id=0 OR a.id IS NOT NULL)`, accountID); rows != nil {
		for rows.Next() {
			var domain, directory string
			if rows.Scan(&domain, &directory) == nil {
				authorities[domain] = directory
			}
		}
		failed = errors.Join(failed, rows.Err())
		rows.Close()
	}
	return map[string]any{"version": 3, "settings": settings, "certificates": certificates, "certificateAuthorities": authorities, "domain": domain, "home": home, "mainPhpVersion": mainPHP, "mainEngine": mainEngine, "mailDomains": domains, "sites": sites, "dnsRecords": zones, "mailboxes": boxes, "forwarders": forwarders, "catchall": catchall, "ftp": ftp, "containers": w.backupContainers(accountID)}, failed
}

// restoreMailDomains makes the account's mail domains that have no site (its sites have theirs by
// now). The files' restore and the mailboxes after it need them.
func (w *Worker) restoreMailDomains(accountID int64, saved []any, imported bool) []string {
	notes := []string{}
	for _, raw := range saved {
		d := strings.ToLower(strings.TrimSpace(fmt.Sprint(raw)))
		var own, taken int
		if err := w.Store.DB.QueryRow("SELECT COUNT(*) FROM mail_domains WHERE account_id=? AND domain=?", accountID, d).Scan(&own); err != nil {
			notes = append(notes, "mail domain "+d+" ("+err.Error()+")")
			continue
		}
		if own > 0 {
			continue
		}
		// Its owner may have edited an uploaded archive, and could not add this domain.
		if imported || !restoreDomainRE.MatchString(d) {
			notes = append(notes, fmt.Sprintf("mail domain %q (without a site: add it again)", d))
			continue
		}
		err := w.Store.DB.QueryRow("SELECT (SELECT COUNT(*) FROM sites WHERE domain=? AND account_id<>?)+(SELECT COUNT(*) FROM mail_domains WHERE domain=?)+(SELECT COUNT(*) FROM dns_zones WHERE domain=? AND account_id<>?)", d, accountID, d, d, accountID).Scan(&taken)
		if err == nil && taken == 0 {
			var other bool
			if other, err = w.Store.DomainBelongsToOther(accountID, d); other {
				taken++
			}
		}
		if err == nil && taken > 0 {
			err = errors.New("another account has it")
		}
		if err == nil {
			_, err = w.Store.DB.Exec("INSERT INTO mail_domains(account_id,domain,status) VALUES (?,?,'pending')", accountID, d)
		}
		if err != nil {
			notes = append(notes, "mail domain "+d+" ("+err.Error()+")")
		}
	}
	w.ensureMailDomains(accountID) // queues their jobs
	return notes
}

// catchallOf asks the server for a mail domain's catch-all destination, "" for none.
func (w *Worker) catchallOf(endpoint string, domain any) (string, error) {
	res, err := w.Agent.Call(endpoint, "mail.catchall", map[string]any{"domain": domain, "get": true})
	if err != nil {
		return "", err
	}
	dest, _ := res["destination"].(string)
	return dest, nil
}

// restoreCatchalls puts a backup's catch-all addresses back on the account's own mail domains.
// One the server has now stays. The account can edit its archive, so the checks of the API
// (mailCatchall) are made here too.
func (w *Worker) restoreCatchalls(accountID int64, endpoint string, saved any) []string {
	catchall, _ := saved.(map[string]any)
	if len(catchall) == 0 {
		return nil
	}
	if features, err := w.Store.EffectiveFeatures(accountID); err != nil || !features["default_address"] {
		return []string{"catch-all addresses (the account's feature list does not allow them)"}
	}
	domains, err := w.column("SELECT domain FROM mail_domains WHERE account_id=?", accountID)
	if err != nil {
		return []string{"catch-all addresses (" + err.Error() + ")"}
	}
	notes := []string{}
	for _, d := range domains {
		dest, _ := catchall[fmt.Sprint(d)].(string)
		dest = strings.ToLower(strings.TrimSpace(dest))
		if dest == "" {
			continue
		}
		now, err := w.catchallOf(endpoint, d)
		if err == nil && now != "" {
			continue
		}
		if err == nil && strings.HasSuffix(dest, "@"+fmt.Sprint(d)) {
			// Every unknown address would bounce to senders that are often forged.
			var n int
			_ = w.Store.DB.QueryRow("SELECT (SELECT COUNT(*) FROM mailboxes WHERE email=?) + (SELECT COUNT(*) FROM mail_forwarders WHERE source=?)", dest, dest).Scan(&n)
			if n == 0 {
				err = errors.New(dest + " does not exist")
			}
		}
		if err == nil {
			_, err = w.Agent.Call(endpoint, "mail.catchall", map[string]any{"domain": d, "destination": dest})
		}
		if err != nil {
			notes = append(notes, fmt.Sprintf("catch-all of %v (%v)", d, err))
		}
	}
	return notes
}

// accountDomains lists the account's site, mail and DNS zone domains.
func (w *Worker) accountDomains(accountID int64) []any {
	domains := []any{}
	rows, err := w.Store.DB.Query("SELECT domain FROM sites WHERE account_id=? UNION SELECT domain FROM mail_domains WHERE account_id=? UNION SELECT domain FROM dns_zones WHERE account_id=?", accountID, accountID, accountID)
	if err != nil {
		return domains
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil {
			domains = append(domains, name)
		}
	}
	return domains
}
