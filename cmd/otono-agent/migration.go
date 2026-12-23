package main

// Import of cPanel account archives (migration.inspect, migration.restore): cpmove-<user>
// or a full home-folder backup (backup-<date>_<user>), tar or tar.gz. The archive comes
// from another server: treat its content as untrusted. Path checks: migration_archives.go.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"otonopanel/v3/internal/webpages"
)

// archiveListing names everything in an archive. tar reads the whole file for it.
func archiveListing(clock *copyClock, archive string) ([]byte, error) {
	var out bytes.Buffer
	cmd := exec.Command("tar", "-tf", archive)
	cmd.Stdout = &out
	err := runCopy(clock, copyQuiet, cmd)
	return out.Bytes(), err
}

// migrationInspect lists a cpmove archive: the cPanel user name and the components it holds.
func migrationInspect(payload map[string]any) (map[string]any, error) {
	archive, err := migrationArchivePath(str(payload, "archivePath"))
	if err != nil {
		return nil, err
	}
	if account, domain, ok := otonoBackupAccount(archive); ok {
		return map[string]any{"username": account, "domain": domain, "format": "otono", "userExists": linuxUserExists(account), "components": map[string]bool{"homedir": true, "mysql": true}}, nil
	}
	// The account the archive goes into ("username" when the caller names it): a rebuilt
	// server has its panel record but no Linux user yet.
	targetExists := func(account string) bool {
		if named := str(payload, "username"); named != "" {
			account = named
		}
		return usernameRE.MatchString(account) && linuxUserExists(account)
	}
	if account, domain, ok := flatSnapshotArchive(archive); ok {
		return map[string]any{"username": account, "domain": domain, "format": "otono", "snapshot": true, "userExists": targetExists(account), "components": map[string]bool{"homedir": true, "mysql": true}}, nil
	}
	// GNU tar detects gzip by itself, so .tar and .tar.gz both work.
	listing, err := archiveListing(clockOf(payload), archive)
	if err != nil {
		return nil, fmt.Errorf("archive is unreadable: %v", err)
	}
	root := ""
	for _, line := range strings.Split(string(listing), "\n") {
		first := strings.Split(strings.TrimPrefix(strings.TrimSpace(line), "./"), "/")[0]
		if user, ok := archiveRootUser(first); ok {
			root = user
			break
		}
	}
	if root == "" {
		entries := map[string]bool{}
		first := ""
		for _, line := range strings.Split(string(listing), "\n") {
			line = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(line), "./"), "/")
			if line == "" {
				continue
			}
			entries[line] = true
			if first == "" {
				first = strings.Split(line, "/")[0]
			}
		}
		if user, ok := scheduledRootUser(first, func(rel string) bool { return entries[rel] }); ok {
			root = user
		}
	}
	if root == "" {
		return nil, errors.New("not a recognized account archive (cpmove-<user>, backup-<date>_<user> or a scheduled backup <user>/)")
	}
	components := map[string]bool{}
	for _, line := range strings.Split(string(listing), "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "/") {
			continue
		}
		parts := strings.Split(line, "/")
		if len(parts) > 1 {
			components[parts[1]] = true
		}
	}
	// The main domain prefills the new account's domain; the folder name is the one listed.
	// cp/<user> comes before the databases and the home; userdata/main comes after them, so in a
	// large archive it can lie beyond what archiveMember scans.
	domain := ""
	for _, line := range strings.Split(string(listing), "\n") {
		line = strings.TrimPrefix(strings.TrimSpace(line), "./")
		if strings.HasSuffix(line, "/cp/"+root) && strings.Count(line, "/") == 2 {
			if text, ok := archiveMember(archive, line, 1<<20, 1<<30); ok {
				domain = cpMainDomain(text)
			}
			if domain != "" {
				break
			}
		}
		if strings.HasSuffix(line, "/userdata/main") && strings.Count(line, "/") == 2 {
			if text, ok := archiveMember(archive, line, 1<<20, 1<<30); ok {
				domain = strings.ToLower(cpYAMLValue(text, "main_domain"))
			}
			break
		}
	}
	if !domainRE.MatchString(domain) {
		domain = ""
	}
	exists := targetExists(root)
	// The panel's own portable archive: same folder name, its manifest inside. Its databases
	// carry the account's name, so it has the rules of format "otono".
	if components["manifest.json"] {
		if own, ok := otonoSnapshotArchive(archive, root); ok {
			return map[string]any{"username": root, "domain": own, "format": "otono", "snapshot": true, "userExists": exists, "components": components}, nil
		}
	}
	return map[string]any{"username": root, "domain": domain, "format": "cpanel", "userExists": exists, "components": components}, nil
}

// migrationRestore unpacks a cpmove archive and restores its home, databases, mail, DNS
// zones, the domain's certificate and the crontab into an existing account.
func migrationRestore(payload map[string]any) (map[string]any, error) {
	archive := str(payload, "archivePath")
	username := str(payload, "username")
	home, homeErr := cleanManagedHome(str(payload, "homeDir"))
	domain := strings.ToLower(str(payload, "domain"))
	if !usernameRE.MatchString(username) || homeErr != nil {
		return nil, errors.New("invalid account")
	}
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	// The account is copied from its cPanel server: the archive holds only its settings.
	var direct *directSource
	var sizes directSizes
	if remote, ok := payload["remote"].(map[string]any); ok {
		if !strings.HasSuffix(archive, settingsArchiveSuffix) {
			return nil, errors.New("not the settings of a direct copy")
		}
		var err error
		if direct, err = newDirectSource(remote); err != nil {
			return nil, err
		}
	} else if strings.HasSuffix(archive, settingsArchiveSuffix) {
		return nil, errors.New("this archive holds settings only; transfer the account again")
	}
	// Before anything is written: without the user, root would leave its own files in /home.
	if !linuxUserExists(username) {
		return nil, errors.New("the account's Linux user does not exist on this server")
	}
	archive, err := migrationArchivePath(archive)
	if err != nil {
		return nil, err
	}
	if direct != nil {
		defer os.Remove(archive) // of no use to another restore
		if sizes, err = direct.measure(); err != nil {
			return nil, err
		}
		if err := sizes.fits(); err != nil {
			return nil, err
		}
	}
	if err := archiveFits(archive, "/var/lib/otono-agent", filepath.Dir(home)); err != nil {
		return nil, err
	}
	staging, err := os.MkdirTemp("/var/lib/otono-agent", "migration-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(staging)
	listing, err := archiveListing(clockOf(payload), archive)
	if err != nil {
		return nil, fmt.Errorf("archive is unreadable: %v", err)
	}
	for _, entry := range strings.Split(string(listing), "\n") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		// A path part "..", not two dots inside a name (photo..jpg).
		if strings.HasPrefix(entry, "/") || slices.Contains(strings.Split(entry, "/"), "..") {
			return nil, errors.New("unsafe archive entry")
		}
	}
	// The panel's own backup has no account folder at its top (homedir/, mysql/,
	// manifest.json): it is unpacked into one, so the checks and copies below are the same.
	// Its database names carry the account's name, so it restores only into that account.
	extractTo := staging
	otonoAccount := ""
	if account, _, ok := otonoBackupAccount(archive); ok {
		otonoAccount = account
		if account != username {
			return nil, fmt.Errorf("this backup is of the account %s; it restores only into an account of that name", account)
		}
		extractTo = filepath.Join(staging, "cpmove-"+account)
		if err := os.Mkdir(extractTo, 0700); err != nil {
			return nil, err
		}
	}
	if out, err := copyOutput(clockOf(payload), copyQuiet, "tar", "--no-same-owner", "-xf", archive, "-C", extractTo); err != nil {
		return nil, fmt.Errorf("extract: %s", strings.TrimSpace(string(out)))
	}
	// The panel's own backup holds a home and databases only: anything else in it (DNS
	// zones, mail, certificates in cPanel's layout) is not restored from it.
	if otonoAccount != "" {
		if entries, err := os.ReadDir(extractTo); err == nil {
			for _, entry := range entries {
				if entry.Name() != "homedir" && entry.Name() != "mysql" {
					_ = os.RemoveAll(filepath.Join(extractTo, entry.Name()))
				}
			}
		}
	}
	// The archive comes from another server and is untrusted. Root later copies, chowns and
	// chmods its files by path, so a link (cron/<user> -> /etc/shadow) would be followed.
	// Links are allowed only inside homedir/, which rsync copies as links; others are dropped.
	droppedLinks, err := cpmoveEntriesSafe(staging)
	if err != nil {
		return nil, err
	}
	source, err := archiveAccountFolder(staging)
	if err != nil {
		return nil, err
	}
	importDump := func(db, path string) error { return importSQLFile(clockOf(payload), db, path) }
	if direct != nil {
		if err := direct.fetchParts(source, sizes.home); err != nil {
			return nil, err
		}
		dropped, err := cpmoveEntriesSafe(staging) // the fetched files are as untrusted as the archive
		if err != nil {
			return nil, err
		}
		droppedLinks = append(droppedLinks, dropped...)
		importDump = func(db, _ string) error { return direct.importDatabase(payload, db) }
	}
	var copyHome func() error
	if direct != nil {
		copyHome = func() error { return direct.copyHome(payload, sizes, username, home) }
	}
	if err := restoreArchiveHome(payload, username, home, source, copyHome); err != nil {
		return nil, err
	}
	labelProblem := relabelHomeMail(username, home)
	dumps, err := importArchiveDatabases(source, otonoAccount, stringList(payload["ownedDatabases"]), importDump)
	if err != nil {
		return nil, err
	}
	// From here nothing ends the restore: the panel learns of the databases just made, and of
	// the rest of the account, only from the result. What fails is named in it.
	databases, replacedDatabases, skippedDatabases := dumps.created, dumps.replaced, dumps.skipped
	databaseUsers := map[string]string{}
	// The archive's own database users, with their password hashes (migration_cpanel.go);
	// a database none of them may use gets a new user with a random password.
	primaryUsers, extraDatabaseUsers, skipped := cpDatabaseUsers(source, username, databases)
	skipped = append(skipped, droppedLinks...)
	for _, db := range slices.Clone(databases) {
		if user, ok := primaryUsers[db]; ok {
			databaseUsers[db] = user
			continue
		}
		dbUser := "cp_" + username + "_" + db
		if len(dbUser) > 32 {
			dbUser = dbUser[:32]
		}
		password := randomAgentPassword()
		s, err := serverOf(db)
		if err == nil {
			err = claimDatabase(s, db, dbUser)
		}
		if err == nil {
			account := "'" + dbUser + "'@'" + s.userHost() + "'"
			_, err = s.script("", fmt.Sprintf("CREATE USER IF NOT EXISTS %[1]s IDENTIFIED BY '%[2]s'; ALTER USER %[1]s IDENTIFIED BY '%[2]s'; GRANT ALL PRIVILEGES ON %[3]s TO %[1]s; FLUSH PRIVILEGES;", account, password, grantDB(db)))
		}
		if err != nil {
			// Without a user nothing can open it: it goes, like a dump that does not import.
			dropNewDatabase(db, dbUser)
			databases = slices.DeleteFunc(databases, func(name string) bool { return name == db })
			skippedDatabases = append(skippedDatabases, db+" (its user: "+lastLines(err.Error(), 1)+")")
			continue
		}
		databaseUsers[db] = dbUser
	}
	databaseNote := databasePlaceNote(slices.Concat(databases, replacedDatabases), otonoAccount == "")
	// Mail of a domain the account has (a restore over it) is merged into that domain's.
	skipped = append(skipped, importArchiveMail(clockOf(payload), source, append(stringList(payload["domains"]), domain))...)
	zoneRecords, more := readArchiveZones(source)
	skipped = append(skipped, more...)
	if err := importArchiveCertificate(source, domain); err != nil {
		skipped = append(skipped, "certificate of "+domain+" ("+lastLines(err.Error(), 1)+")")
	}
	if err := importArchiveCrontab(source, username); err != nil {
		skipped = append(skipped, "cron jobs ("+lastLines(err.Error(), 1)+")")
	}
	// The rest of the account (migration_cpanel.go); the worker makes the panel rows.
	sites, more := cpSites(source, username, home, domain)
	mainPHP := ""
	if text, ok := cpReadSmall(filepath.Join(source, "userdata", domain)); ok {
		mainPHP = cpPHPVersion(text)
	}
	skipped = append(skipped, more...)
	domains := []string{domain}
	for _, site := range sites {
		domains = append(domains, site["domain"].(string))
		// cPanel's document roots are 0750 for group nobody, like public_html above.
		if root := site["documentRoot"].(string); root != home+"/public_html" {
			if info, err := os.Lstat(root); err == nil && info.IsDir() {
				_, _ = userRun(username, home, time.Minute, "", nil, "chmod", "o+rx", "--", root)
			}
		}
	}
	certificates, more := cpCertificates(source, domains)
	skipped = append(skipped, more...)
	mailboxes, more := cpMailboxes(source, domains)
	skipped = append(skipped, more...)
	forwarders, catchall, more := cpForwarders(source, domains, home)
	skipped = append(skipped, more...)
	if labelProblem != "" {
		skipped = append(skipped, labelProblem)
	}
	phpMoved, phpProblems := cpMovePHPDirectives(username, home)
	skipped = append(skipped, phpProblems...)
	var ftpLogins, autoresponders []map[string]any
	oldFTPHome := ""
	if otonoAccount == "" { // cPanel's logins, autoresponders and password: not in the panel's own backups
		ftpLogins, oldFTPHome, more = cpFTPLogins(source, username, domain, domains)
		skipped = append(skipped, more...)
		autoresponders, more = cpAutoresponders(source, domains)
		skipped = append(skipped, more...)
		skipped = append(skipped, cpNotImported()...)
	}
	return map[string]any{"username": username, "home": home, "domain": domain, "restored": true, "databases": databases, "databaseUsers": databaseUsers, "extraDatabaseUsers": extraDatabaseUsers, "skippedDatabases": skippedDatabases, "replacedDatabases": replacedDatabases, "databaseNote": databaseNote,
		"sites": sites, "mainPhpVersion": mainPHP, "phpDirectivesMoved": phpMoved, "certificates": certificates, "mailboxes": mailboxes, "forwarders": forwarders, "ftpLogins": ftpLogins, "oldHome": oldFTPHome, "autoresponders": autoresponders, "catchall": catchall, "contactEmail": cpContactEmail(source, username), "dnsRecords": zoneRecords, "serverIP": cpServerIP(source, username), "skipped": skipped}, nil
}

// archiveAccountFolder finds the one folder of an unpacked archive that holds the account.
func archiveAccountFolder(staging string) (string, error) {
	entries, err := os.ReadDir(staging)
	if err != nil {
		return "", err
	}
	source := ""
	for _, entry := range entries {
		if _, ok := archiveRootUser(entry.Name()); ok && entry.IsDir() {
			source = filepath.Join(staging, entry.Name())
			break
		}
	}
	if source == "" {
		for _, entry := range entries {
			has := func(rel string) bool { _, err := os.Lstat(filepath.Join(staging, rel)); return err == nil }
			if _, ok := scheduledRootUser(entry.Name(), has); ok && entry.IsDir() {
				source = filepath.Join(staging, entry.Name())
				break
			}
		}
	}
	if source == "" {
		return "", errors.New("account folder (cpmove-<user>, backup-<date>_<user> or a scheduled backup <user>/) missing")
	}
	return source, nil
}

// restoreArchiveHome copies the archive's home into the account's and gives it to the user;
// copyHome, when set, brings the home from elsewhere instead.
func restoreArchiveHome(payload map[string]any, username, home, source string, copyHome func() error) error {
	if err := os.MkdirAll(home, 0755); err != nil {
		return err
	}
	homeInfo, err := os.Lstat(home)
	if err != nil {
		return err
	}
	if copyHome != nil {
		if err := copyHome(); err != nil {
			return fmt.Errorf("home: %w", err)
		}
	} else if info, err := os.Stat(filepath.Join(source, "homedir")); err == nil && info.IsDir() {
		// The folder is the user's before the unpacking (root may have made it just now).
		if out, err := exec.Command("chown", "-h", username+":"+username, home).CombinedOutput(); err != nil {
			return fmt.Errorf("chown home: %s", strings.TrimSpace(string(out)))
		}
		// Unpacked as the user, never written as root: on a restore over a live account the
		// user could swap a folder for a link and have root write outside the home.
		pack := exec.Command("tar", "-C", filepath.Join(source, "homedir"), "-cf", "-", ".")
		files, err := pack.StdoutPipe()
		if err != nil {
			return err
		}
		var packErr, unpackErr bytes.Buffer
		pack.Stderr = &packErr
		clock := clockOf(payload)
		packed, err := startCopy(clock, copyQuiet, pack)
		if err != nil {
			return err
		}
		counter := newStepWriter(payload, clock, "copying the files", 0, 0, 0)
		err = userCopy(clock, copyQuiet, username, home, io.TeeReader(files, counter), io.Discard, &unpackErr, "tar", "-xpf", "-", "--no-overwrite-dir", "-C", home)
		_, _ = io.Copy(io.Discard, files) // let tar end when the unpacking stopped early
		if werr := packed(); err == nil && werr != nil {
			return fmt.Errorf("home: %s", lastLines(packErr.String()+"\n"+werr.Error(), 3))
		}
		if err != nil {
			// Also when the home holds a file the user may not replace: named here, not skipped.
			return fmt.Errorf("home: %s", lastLines(unpackErr.String(), 2))
		}
		jobStep(payload, "copying the files: done")
		// The home keeps its mode: tar gave it the archive's (0700 when the archive has no
		// entry for the folder), and the web server could not enter it (403).
		if err := os.Chmod(home, homeInfo.Mode().Perm()); err != nil {
			return err
		}
	}
	// Only the folder itself: what is in it was written as the user, and a recursive chown as
	// root would follow a link the user plants.
	if out, err := exec.Command("chown", "-h", username+":"+username, home).CombinedOutput(); err != nil {
		return fmt.Errorf("chown home: %s", strings.TrimSpace(string(out)))
	}
	// cPanel gives public_html to group nobody at 0750; here the web server reaches it as
	// "other", like a new account's 0755. And cPanel's ~/mail/<domain>/<box> is our mailbox
	// layout (mail_home.go): label it so a mailbox created with the same name delivers. Both
	// run as the user, who now owns the tree.
	if info, err := os.Lstat(filepath.Join(home, "public_html")); err == nil && info.IsDir() {
		_, _ = userRun(username, home, time.Minute, "", nil, "chmod", "o+rx", "--", filepath.Join(home, "public_html"))
	}
	// The new account's placeholder page (account.provision) would hide a site whose own
	// public_html has no index.html (a framework routed by .htaccess): it goes, as the user.
	if info, err := os.Lstat(filepath.Join(source, "homedir", "public_html")); err == nil && info.IsDir() {
		if _, err := os.Lstat(filepath.Join(source, "homedir", "public_html", "index.html")); os.IsNotExist(err) {
			removePlaceholder(username, home)
		}
	}
	return nil
}

// archiveDatabases says what happened to each database dump of an archive.
type archiveDatabases struct{ created, replaced, skipped []string }

// importArchiveDatabases imports the archive's dumps: new databases are created, the account's
// own are replaced, any other existing one is skipped. otonoAccount is set for our own backups.
func importArchiveDatabases(source, otonoAccount string, ownedDatabases []string, importDump func(db, path string) error) (archiveDatabases, error) {
	result := archiveDatabases{created: []string{}, replaced: []string{}, skipped: []string{}}
	// Databases the target account owns already (a restore over it): their dumps replace
	// them. Any other database that exists may be another account's and is skipped.
	owned := map[string]bool{}
	for _, db := range ownedDatabases {
		if databaseIdent(db) {
			owned[db] = true
		}
	}
	mysqlEntries, err := os.ReadDir(filepath.Join(source, "mysql"))
	if err != nil && !os.IsNotExist(err) {
		return result, err
	}
	for _, entry := range mysqlEntries {
		if !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		db := strings.TrimSuffix(entry.Name(), ".sql")
		if !databaseIdent(db) {
			result.skipped = append(result.skipped, db+" (name not supported here)")
			continue
		}
		// Never a system schema or a database that exists already (it may be another
		// account's): CREATE DATABASE IF NOT EXISTS would import into it.
		sqlPath := filepath.Join(source, "mysql", entry.Name())
		// The panel's databases are named <account> or <account>_<name>; a dump under
		// another name in its own backup is not this account's to create.
		if otonoAccount != "" && db != otonoAccount && !strings.HasPrefix(db, otonoAccount+"_") {
			result.skipped = append(result.skipped, db)
			continue
		}
		if owned[db] && !cpmoveSystemSchemas[db] {
			// The account's own database: its dump replaces it (created again if it was
			// dropped meanwhile). The home is restored already, so a failing dump is
			// reported and the rest goes on.
			var err error
			if !databaseExists(db) {
				err = createEmptyDatabase(db)
			}
			if err == nil {
				err = importDump(db, sqlPath)
			}
			if err != nil {
				result.skipped = append(result.skipped, db+" (import failed: "+lastLines(err.Error(), 1)+")")
				continue
			}
			result.replaced = append(result.replaced, db)
			continue
		}
		if cpmoveSystemSchemas[db] || databaseExists(db) {
			result.skipped = append(result.skipped, db)
			continue
		}
		if err := createEmptyDatabase(db); err != nil {
			// Named, not returned: the databases before it would belong to no account.
			result.skipped = append(result.skipped, db+" (create: "+lastLines(err.Error(), 1)+")")
			continue
		}
		if err := importDump(db, sqlPath); err != nil {
			// Made just above and half filled: it would block the next try as "exists already".
			// The rest of the account goes on, and the message names the database.
			dropNewDatabase(db, "")
			result.skipped = append(result.skipped, db+" (import failed: "+lastLines(err.Error(), 1)+")")
			continue
		}
		result.created = append(result.created, db)
	}
	return result, nil
}

// importArchiveMail copies the archive's mail into /var/vmail. It returns what was left out: the
// domains whose mail here may be another account's, and those whose copy failed.
func importArchiveMail(clock *copyClock, source string, ownDomains []string) (skipped []string) {
	entries, err := os.ReadDir(filepath.Join(source, "mail"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return []string{"mail (" + err.Error() + ")"}
	}
	for _, entry := range entries {
		if !entry.IsDir() || !domainRE.MatchString(entry.Name()) {
			continue
		}
		target := filepath.Join("/var/vmail", entry.Name())
		// Existing mail of another domain may belong to another account: leave it alone.
		if !slices.Contains(ownDomains, entry.Name()) && fileExists(target) {
			skipped = append(skipped, "mail of "+entry.Name()+": this server has mail of that domain already, and it is not a domain of this account")
			continue
		}
		if err := os.MkdirAll(target, 0770); err != nil {
			skipped = append(skipped, "mail of "+entry.Name()+" ("+err.Error()+")")
			continue
		}
		if out, err := copyOutput(clock, copyQuiet, "rsync", "-a", filepath.Join(source, "mail", entry.Name())+"/", target+"/"); err != nil {
			skipped = append(skipped, "mail of "+entry.Name()+", in part or whole ("+lastLines(string(out), 1)+")")
		}
		// Also after a copy that stopped half way: Dovecot must be able to read what is there.
		if out, err := exec.Command("chown", "-R", "vmail:vmail", target).CombinedOutput(); err != nil {
			skipped = append(skipped, "owner of the mail of "+entry.Name()+" ("+lastLines(string(out), 1)+")")
		}
		_ = exec.Command("chcon", "-R", "-t", "mail_spool_t", target).Run()
	}
	return skipped
}

// readArchiveZones returns the records of each zone in the archive and the zones it could not
// read. It writes no zone file: the worker merges the records into the account's zones, and
// dns.apply writes the file from the database.
func readArchiveZones(source string) (zoneRecords map[string]any, skipped []string) {
	zoneRecords = map[string]any{}
	entries, err := os.ReadDir(filepath.Join(source, "dnszones"))
	if err != nil {
		if !os.IsNotExist(err) {
			skipped = append(skipped, "DNS zones ("+err.Error()+")")
		}
		return zoneRecords, skipped
	}
	for _, entry := range entries {
		zoneDomain, isZone := strings.CutSuffix(entry.Name(), ".db")
		if !isZone || !domainRE.MatchString(zoneDomain) {
			continue
		}
		// The archive is the tenant's: no symlink is followed (it could name a root file).
		raw, err := readNoFollow(filepath.Join(source, "dnszones", entry.Name()))
		if err == nil && len(raw) > 4<<20 {
			err = errors.New("the zone file is too large")
		}
		var recs any
		if err == nil {
			recs, err = parseCPanelZone(zoneDomain, string(raw))
		}
		if err != nil {
			skipped = append(skipped, "DNS zone "+zoneDomain+": "+err.Error())
			continue
		}
		zoneRecords[zoneDomain] = recs
	}
	return zoneRecords, skipped
}

// importArchiveCertificate installs the main domain's certificate and key. The pair comes from
// an archive nobody checked: a broken, mismatched or half pair in /etc/otono/ssl would stop
// the web server for every site, so only a pair that loads is installed, and never over a
// better one the server has.
func importArchiveCertificate(source, domain string) error {
	crt, key := filepath.Join(source, "ssl", domain+".crt"), filepath.Join(source, "ssl", domain+".key")
	live := [2]string{filepath.Join("/etc/otono/ssl", domain+".crt"), filepath.Join("/etc/otono/ssl", domain+".key")}
	if !domainRE.MatchString(domain) || rewriteCertPair(crt, key) != nil || keepLiveCert(live, [2]string{crt, key}) {
		return nil
	}
	crtPEM, err := os.ReadFile(crt)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(key)
	if err != nil {
		return err
	}
	sslFilesMu.Lock()
	defer sslFilesMu.Unlock()
	_, err = replaceCertPair(domain, crtPEM, keyPEM)
	return err
}

// importArchiveCrontab installs the account's crontab.
func importArchiveCrontab(source, username string) error {
	if sourceCron := filepath.Join(source, "cron", username); fileExists(sourceCron) {
		if err := os.MkdirAll("/var/spool/cron", 0700); err != nil {
			return err
		}
		target := filepath.Join("/var/spool/cron", username)
		if out, err := exec.Command("cp", "-a", sourceCron, target).CombinedOutput(); err != nil {
			return fmt.Errorf("cron copy: %s", strings.TrimSpace(string(out)))
		}
		if out, err := exec.Command("chown", username+":"+username, target).CombinedOutput(); err != nil {
			return fmt.Errorf("cron ownership: %s", strings.TrimSpace(string(out)))
		}
		if err := os.Chmod(target, 0600); err != nil {
			return err
		}
		// cp -a kept the staging folder's label, and crond refuses a table with that one.
		if out, err := exec.Command("restorecon", target).CombinedOutput(); err != nil {
			return fmt.Errorf("cron label: %s", strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// relabelHomeMail gives ~/mail, unpacked by the user's own tar, the label Dovecot may read.
// It returns what went wrong, for the list of what was not restored.
func relabelHomeMail(username, home string) string {
	if info, err := os.Lstat(filepath.Join(home, "mail")); err != nil || !info.IsDir() {
		return ""
	}
	ensureMailHomeLabel()
	// Full path: userRun's PATH has no /usr/sbin.
	if out, err := userRun(username, home, 10*time.Minute, "", nil, "/usr/sbin/restorecon", "-R", filepath.Join(home, "mail")); err != nil {
		return "the mail folder label (restorecon: " + lastLines(out, 1) + "); run restorecon -R ~/mail as the user"
	}
	return ""
}

// removePlaceholder deletes the page account.provision puts in a new public_html, as the user.
func removePlaceholder(username, home string) {
	page := filepath.Join(home, "public_html", "index.html")
	if raw, err := userRead(username, page); err == nil && webpages.IsNewSite(raw) {
		_, _ = userRun(username, home, time.Minute, "", nil, "rm", "-f", "--", page)
	}
}

// randomAgentPassword returns 36 random hex characters.
func randomAgentPassword() string {
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		panic("crypto/rand: " + err.Error()) // never a fixed password
	}
	return hex.EncodeToString(buf)
}

// cpmoveEntriesSafe makes an extracted cpmove tree safe for root to copy by path. Links
// outside cpmove-*/homedir/ and special files inside it are removed and named in dropped; any
// other special file, or an account folder or homedir that is itself a link, refuses the archive.
func cpmoveEntriesSafe(staging string) (dropped []string, err error) {
	const maxNamed = 20
	count := 0
	err = filepath.WalkDir(staging, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		mode := entry.Type()
		if mode.IsRegular() || mode.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(staging, path)
		parts := strings.Split(filepath.ToSlash(rel), "/")
		// A FIFO or socket in a home (an app's) is dropped, not a reason to lose the backup.
		if mode&os.ModeSymlink == 0 && len(parts) > 2 && parts[1] == "homedir" {
			if count++; count <= maxNamed {
				dropped = append(dropped, fmt.Sprintf("%q is not a file: not imported", strings.Join(parts[1:], "/")))
			}
			return os.Remove(path)
		}
		if mode&os.ModeSymlink == 0 || len(parts) < 2 || len(parts) == 2 && parts[1] == "homedir" {
			return fmt.Errorf("unsafe archive entry: %s", rel)
		}
		if parts[1] == "homedir" {
			return nil
		}
		if count++; count <= maxNamed {
			dropped = append(dropped, fmt.Sprintf("%q is a link outside the home folder: not imported", strings.Join(parts[1:], "/")))
		}
		return os.Remove(path)
	})
	if count > maxNamed {
		dropped = append(dropped, fmt.Sprintf("%d more links outside the home folder: not imported", count-maxNamed))
	}
	return dropped, err
}

// cpmoveSystemSchemas are MariaDB's own schemas; an archive must never restore into them.
var cpmoveSystemSchemas = map[string]bool{"mysql": true, "information_schema": true, "performance_schema": true, "sys": true}

// databaseExists reports whether a database of that name exists. name has passed
// databaseIdent. A failed query counts as "exists", so nothing is overwritten.
func databaseExists(name string) bool {
	s, err := serverOf(name)
	if err != nil {
		return true
	}
	there, err := s.hasDatabase(name)
	return err != nil || there
}
