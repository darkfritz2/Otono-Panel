package main

// Account backups (backup.* ops). Each run makes a snapshot folder under
// /var/backups/otono/snapshots/<user>/<time> with the home, database dumps, mail,
// certificates, DNS zones and the crontab. A portable archive (cpmove layout) is made from it,
// and optionally an encrypted copy. The restore is here too.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// backupSnapshot makes one snapshot of an account. With incremental set, unchanged files
// are hard links into the previous snapshot (rsync --link-dest).
func backupSnapshot(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home := str(payload, "homeDir")
	if !usernameRE.MatchString(username) || (!strings.HasPrefix(home, "/home/") && !strings.HasPrefix(home, "/home2/")) {
		return nil, fmt.Errorf("invalid account")
	}
	incremental, _ := payload["incremental"].(bool)
	// engine restic: the home (with ~/mail), the mail still in /var/vmail, the dumps,
	// certificates, zones and cron go to the account's restic repository as one snapshot
	// (backup_restic.go); the folder keeps the marker, the manifest and mysql-data.
	restic := str(payload, "engine") == "restic"
	previous := str(payload, "previousPath")
	if !incremental {
		previous = ""
	}
	previous = usablePrevious(previous, username, restic)
	stamp := time.Now().UTC().Format("20060102T150405Z")
	root := filepath.Join("/var/backups/otono/snapshots", username)
	snapshot := filepath.Join(root, stamp)
	if err := os.MkdirAll(snapshot, 0700); err != nil {
		return nil, err
	}
	// A run that fails leaves no folder: the worker marks the row failed and retention
	// never removes it, and its homedir.restic would keep the restic data forever.
	finished := false
	defer func() {
		if !finished {
			_ = os.RemoveAll(snapshot)
		}
	}()
	// rsync reads the home as the user: its "remote shell" is runuser, so the sending side
	// runs as the account and root never walks a live home (a directory the tenant swaps
	// for a link mid-copy would otherwise copy root's files into the snapshot). The
	// receiving side, root, writes only into the new snapshot folder.
	if !usernameRE.MatchString(username) || panelUserHome(username, home) != nil {
		_ = os.RemoveAll(snapshot)
		return nil, errors.New("invalid account")
	}
	var unreadable string
	var ref *resticRef
	var resticBytes int64
	// parts is where the dumps, grants, certificates, zones and cron go: the snapshot
	// folder, or for restic the account's stage folder, which goes into the same restic
	// snapshot as the home and /var/vmail mail and is emptied afterwards.
	parts := snapshot
	// A suspended home is mode 0: not even its owner can read it. It is opened for the
	// owner only (no web server ACL: the site stays down) and closed again on every return.
	openHome := func() error {
		if !accountSuspended(username) {
			return nil
		}
		return os.Chmod(home, 0700)
	}
	defer closeSuspendedHome(username, home)
	if !restic {
		if err := openHome(); err != nil {
			return nil, err
		}
	}
	jobStep(payload, "measuring the account")
	size, err := measureBackup(payload, username, home, snapshot, previous, restic)
	if err != nil {
		return nil, err
	}
	target, releaseRoom, err := placeBackup(payload, size, username, snapshot, restic)
	if err != nil {
		return nil, err
	}
	defer releaseRoom()
	if target != nil {
		restic, previous = false, ""
		if err := openHome(); err != nil {
			return nil, err
		}
	}
	releaseRestic := func() {}
	if restic {
		if err := resticReady(); err != nil {
			return nil, err
		}
		// One restic run per account at a time: the stage folder is the account's.
		jobStep(payload, "waiting for other backups of this account to finish")
		unlock := resticLock(clockOf(payload), username)
		var once sync.Once
		stage := resticStage(username)
		// The stage (dumps, keys) is emptied before the lock goes: a second backup of the
		// account may make it again as soon as the lock is free.
		releaseRestic = func() { once.Do(func() { _ = os.RemoveAll(stage); unlock() }) }
		defer releaseRestic()
		parts = stage
		if err := os.MkdirAll(resticStageRoot, 0700); err != nil {
			return nil, err
		}
		if err := os.RemoveAll(parts); err != nil {
			return nil, err
		}
		if err := os.Mkdir(parts, 0700); err != nil {
			return nil, err
		}
	} else if target == nil {
		if unreadable, err = copyHomeAsUser(payload, username, home, snapshot, previous); err != nil {
			return nil, err
		}
	}
	if err := dumpDatabases(payload, parts); err != nil {
		return nil, err
	}
	dumpGrants(payload, parts)
	// Mailboxes in ~/mail are part of the home; these are the ones still in /var/vmail.
	mailDomains, _ := payload["mailDomains"].([]any)
	var resticMail []string // restic reads them where they are: no copy
	if restic {
		for _, raw := range mailDomains {
			domain, _ := raw.(string)
			if info, err := os.Stat(filepath.Join(resticMailRoot, domain)); domainRE.MatchString(domain) && err == nil && info.IsDir() {
				resticMail = append(resticMail, domain)
			}
		}
	} else if len(mailDomains) > 0 && target == nil {
		if err := copyVmail(clockOf(payload), mailDomains, snapshot, previous); err != nil {
			return nil, err
		}
	}
	sslDomains, _ := payload["sslDomains"].([]any)
	if len(sslDomains) > 0 {
		if err := copyCertificates(sslDomains, parts); err != nil {
			return nil, err
		}
	}
	dnsDomains, _ := payload["dnsDomains"].([]any)
	if len(dnsDomains) > 0 {
		if err := copyZoneFiles(dnsDomains, parts); err != nil {
			return nil, err
		}
	}
	if logDomains, _ := payload["logDomains"].([]any); len(logDomains) > 0 {
		if err := backupAccessLogs(parts, previous, logDomains); err != nil {
			return nil, err
		}
	}
	if usernameRE.MatchString(username) {
		if source := filepath.Join("/var/spool/cron", username); fileExists(source) {
			_ = os.MkdirAll(filepath.Join(parts, "cron"), 0700)
			if out, err := exec.Command("cp", "-a", source, filepath.Join(parts, "cron", username)).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("copy cron: %s", strings.TrimSpace(string(out)))
			}
		}
	}
	kind := "full"
	if previous != "" {
		kind = "incremental"
	}
	created := time.Now().UTC()
	counts := map[string]int{}
	for _, component := range []string{"homedir", "mysql", "mail", "ssl", "dns", "cron", "logs"} {
		counts[component] = countBackupFiles(filepath.Join(parts, component))
	}
	if restic {
		for _, domain := range resticMail {
			counts["mail"] += countBackupFiles(filepath.Join(resticMailRoot, domain))
		}
		// Root reads the home through a read-only nosymfollow mount (backup_restic.go), so
		// a suspended home (mode 0) needs no opening.
		_, uid, err := panelUser(username)
		if err != nil {
			return nil, err
		}
		paths := []string{parts}
		for _, domain := range resticMail {
			paths = append(paths, filepath.Join(resticMailRoot, domain))
		}
		jobStep(payload, "saving files, mail and settings")
		lastTenth := -1
		id, processed, warning, err := resticBackup(clockOf(payload), username, home, paths, payload["ownBackups"] == true, func(percent float64, done, total int64) {
			jobPercent(payload, int(percent*100))
			if tenth := int(percent * 10); tenth > lastTenth && tenth < 10 {
				lastTenth = tenth
				jobStep(payload, "files: %d%% (%s of %s)", int(percent*100), humanBytes(done), humanBytes(total))
			}
		})
		if err != nil {
			return nil, err
		}
		ref = &resticRef{Engine: "restic", Snapshot: id, Home: home, UID: uid, Stage: parts, Mail: resticMail}
		raw, _ := json.MarshalIndent(ref, "", "  ")
		if err := os.WriteFile(filepath.Join(snapshot, resticMarker), raw, 0600); err != nil {
			return nil, err
		}
		resticBytes, unreadable = processed, warning
		jobPercent(payload, 100)
		jobStep(payload, "files saved: %s read", humanBytes(processed))
		releaseRestic() // the archive below reads the repository and takes the lock again
	}
	manifest := map[string]any{
		"format": "otono-backup", "version": 1, "kind": kind,
		"account": username, "createdAt": created, "previous": previous,
		"generator": "otonopanel/v3", "components": []string{"homedir", "mysql", "mail", "ssl", "dns", "cron", "logs"},
		"counts": counts,
	}
	panel, _ := payload["panel"].(map[string]any)
	manifest["domain"] = domainOrEmpty(str(panel, "domain"))
	if ref != nil {
		manifest["engine"], manifest["resticSnapshot"] = "restic", ref.Snapshot
	}
	manifestBytes, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(filepath.Join(snapshot, "manifest.json"), manifestBytes, 0644); err != nil {
		return nil, err
	}
	meta, _ := json.MarshalIndent(map[string]any{
		"format": "otono-backup", "version": 1, "account": username, "kind": kind,
		"incremental": incremental, "previous": previous, "mailDomains": mailDomains,
		"sslDomains": sslDomains, "dnsDomains": dnsDomains, "created": created,
	}, "", "  ")
	_ = os.WriteFile(filepath.Join(snapshot, "metadata.json"), meta, 0644)
	if err := writeBackupPanel(snapshot, panel); err != nil {
		return nil, fmt.Errorf("write panel.json: %w", err)
	}
	list, _ := exec.Command("find", snapshot, "-type", "f", "-printf", "%P %s\n").Output()
	// The checksum covers file names and sizes only, not file content.
	sum := sha256.Sum256(list)
	_ = os.Chmod(snapshot, 0700)
	databaseMode := str(payload, "databaseMode")
	if databaseMode == "" || target != nil {
		databaseMode = "account"
	}
	// all and both copy the raw MariaDB data directory of the whole server, not only this account's databases.
	if databaseMode == "all" || databaseMode == "both" {
		_ = os.MkdirAll(filepath.Join(snapshot, "mysql-data"), 0750)
		if out, err := copyOutput(clockOf(payload), copyQuiet, "rsync", "-a", "--delete", "/var/lib/mysql/", filepath.Join(snapshot, "mysql-data")+"/"); err != nil {
			return nil, fmt.Errorf("mysql-data copy: %s", strings.TrimSpace(string(out)))
		}
	}
	// "all" used to drop the account's own dumps here. They are kept: mysql-data never goes
	// into the account's archive, so the dumps are the only databases the owner can download.
	_ = os.WriteFile(filepath.Join(snapshot, "homedir_paths"), []byte(home+"\n"), 0644)
	_ = os.WriteFile(filepath.Join(snapshot, "nobodyfiles"), []byte(""), 0644)
	notes := map[string]any{"databaseMode": databaseMode, "warning": "mysql-data is a raw database directory copy; restore manually only", "host": "localhost"}
	notesRaw, _ := json.MarshalIndent(notes, "", "  ")
	_ = os.WriteFile(filepath.Join(snapshot, "mysql_host_notes.json"), notesRaw, 0644)
	if target != nil {
		if err := os.WriteFile(filepath.Join(snapshot, offsiteMarker), []byte(target.Name+"\n"), 0644); err != nil {
			return nil, err
		}
		result, err := target.write(payload, snapshot, username, home, size.whole)
		if err != nil {
			return nil, fmt.Errorf("destination %s: %w", target.Name, err)
		}
		for _, name := range offsiteParts {
			_ = os.RemoveAll(filepath.Join(snapshot, name))
		}
		finished = true
		return result, nil
	}
	compressedArchive := true
	if value, ok := payload["compressed"].(bool); ok {
		compressedArchive = value
	}
	var archivePath, archiveFormat string
	var archiveSize float64
	if ref == nil {
		archivePath, archiveFormat, archiveSize, err = createPortableArchive(clockOf(payload), snapshot, username, home, databaseMode, compressedArchive)
	} else if portable, _ := payload["portable"].(bool); portable {
		// A full archive on every run would cost what restic saves: it is made only for
		// the off-site uploads (worker: an enabled destination); a download builds one
		// on demand (backupPartial).
		archivePath, archiveFormat, archiveSize, err = createPortableArchiveRestic(clockOf(payload), snapshot, username, ref, compressedArchive)
	}
	if err != nil {
		return nil, err
	}
	stored := folderSize(snapshot) + resticBytes // the home's size as restic read it
	if info, err := os.Stat(archivePath); err == nil && compressedArchive {
		rememberArchiveSize(username, size.whole, info.Size())
	}
	result := map[string]any{"path": snapshot, "archivePath": archivePath, "archiveFormat": archiveFormat, "archiveSizeMb": archiveSize, "sizeMb": float64(stored) / 1024 / 1024, "checksum": "sha256:" + hex.EncodeToString(sum[:]), "kind": kind, "incremental": previous != "", "databaseMode": databaseMode}
	if ref != nil {
		result["engine"], result["resticSnapshot"] = "restic", ref.Snapshot
	}
	if unreadable != "" && ref != nil {
		result["warning"] = unreadable
	} else if unreadable != "" {
		result["warning"] = "some files were not readable by the account and are not in the backup: " + unreadable
	}
	if encrypt, _ := payload["encrypt"].(bool); encrypt && ref != nil {
		// The restic repository stays on this server and has no password (backup_restic.go); only the
		// off-site archive, when there is one, is encrypted, as with rsync.
		if archivePath != "" {
			encrypted, encryptedSize, err := encryptFile(clockOf(payload), archivePath, username)
			if err != nil {
				return nil, err
			}
			result["encryptedPath"] = encrypted
			result["encryptedSizeMb"] = encryptedSize
		}
	} else if encrypt {
		encrypted, encryptedSize, err := encryptBackupSnapshot(snapshot, username, stamp)
		if err != nil {
			return nil, err
		}
		result["encryptedPath"] = encrypted
		result["encryptedSizeMb"] = encryptedSize
	}
	finished = true
	return result, nil
}

// usablePrevious returns the earlier snapshot when files can be linked against it, or "".
func usablePrevious(previous, username string, restic bool) string {
	if previous != "" && (filepath.Clean(previous) != previous || !strings.HasPrefix(previous, "/var/backups/otono/snapshots/"+username+"/")) {
		previous = ""
	}
	if previous != "" {
		// rsync links the home against the previous copy; restic needs only the folder
		// (its mail copy is linked the same way).
		check := filepath.Join(previous, "homedir")
		if restic {
			check = previous
		}
		if info, err := os.Stat(check); err != nil || !info.IsDir() {
			previous = ""
		}
	}
	return previous
}

// homeCopyArgs are rsync's arguments for the copy of the home.
func homeCopyArgs(payload map[string]any, username, home, snapshot, previous string) []string {
	args := []string{"-a", "--delete"}
	if payload["ownBackups"] != true {
		args = append(args, "--exclude=/"+homeBackupArchives)
	}
	if containerStoreOut() {
		args = append(args, "--exclude=/"+containerStore+"/")
	}
	args = append(args, "-e", "/bin/sh -c 'shift; exec /usr/sbin/runuser -u "+username+" -- \"$@\"' rsh")
	if previous != "" {
		args = append(args, "--link-dest="+filepath.Join(previous, "homedir"))
	}
	return append(args, "localhost:"+home+"/", filepath.Join(snapshot, "homedir")+"/")
}

// rsyncPartial: some files could not be read as the user (mode 000) or vanished meanwhile.
func rsyncPartial(err error) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && (exit.ExitCode() == 23 || exit.ExitCode() == 24)
}

// copyHomeAsUser copies the home into the snapshot; rsync reads it as the account (see
// backupSnapshot). unreadable names files the account itself cannot read.
func copyHomeAsUser(payload map[string]any, username, home, snapshot, previous string) (unreadable string, err error) {
	jobStep(payload, "copying the home folder")
	out, err := copyOutput(clockOf(payload), copyQuiet, "rsync", homeCopyArgs(payload, username, home, snapshot, previous)...)
	if err != nil {
		// A full disk ends in 23 as well: that copy misses files.
		if !rsyncPartial(err) || strings.Contains(string(out), "No space left on device") {
			_ = os.RemoveAll(snapshot)
			return "", fmt.Errorf("rsync home: %s", lastLines(strings.TrimSpace(string(out)), 3))
		}
		return lastLines(strings.TrimSpace(string(out)), 3), nil
	}
	return "", nil
}

// dumpDatabases writes one SQL file per database of the account into parts/mysql.
func dumpDatabases(payload map[string]any, parts string) error {
	if err := os.MkdirAll(filepath.Join(parts, "mysql"), 0750); err != nil {
		return err
	}
	databases, _ := payload["databases"].([]any)
	for _, raw := range databases {
		name, _ := raw.(string)
		if !databaseIdent(name) {
			continue
		}
		s, err := serverOf(name)
		if err != nil {
			return err
		}
		jobStep(payload, "saving database %s", name)
		file, err := os.Create(filepath.Join(parts, "mysql", name+".sql"))
		if err != nil {
			return err
		}
		cmd := s.command(context.Background(), "mariadb-dump", "--single-transaction", "--routines", "--events", name)
		cmd.Stdout = file
		err = runCopy(clockOf(payload), workQuiet, cmd)
		file.Close()
		if err != nil {
			return fmt.Errorf("mysqldump %s failed: %v", name, err)
		}
	}
	return nil
}

// dumpGrants writes the database users' rights into parts/mysql.sql.
func dumpGrants(payload map[string]any, parts string) {
	users, _ := payload["dbUsers"].([]any)
	grants := strings.Builder{}
	grants.WriteString("-- Otono Panel database grants\n")
	for _, raw := range users {
		user, _ := raw.(string)
		if !databaseIdent(user) {
			continue
		}
		servers, err := userServers(user)
		if err != nil {
			continue
		}
		for _, s := range servers {
			// --raw: otherwise the client doubles the backslash of an escaped "_" (see grantsScript).
			out, err := s.command(context.Background(), "mariadb", "-N", "-B", "--raw", "-e", fmt.Sprintf("SHOW GRANTS FOR '%s'@'%s'", user, s.userHost())).Output()
			if err != nil {
				continue
			}
			// Always localhost in a backup: the restore puts in the host of the server it goes to.
			text := strings.ReplaceAll(string(out), "@`"+s.userHost()+"`", "@`localhost`")
			// SHOW GRANTS prints statements without a terminator; the restore runs them as a script.
			for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
				if line = strings.TrimSpace(line); line != "" {
					grants.WriteString(strings.TrimSuffix(line, ";") + ";\n")
				}
			}
		}
	}
	grants.WriteString("FLUSH PRIVILEGES;\n")
	_ = os.WriteFile(filepath.Join(parts, "mysql.sql"), []byte(grants.String()), 0600) // password hashes
}

// copyVmail copies the mail of these domains from /var/vmail, linked against the previous snapshot.
func copyVmail(clock *copyClock, mailDomains []any, snapshot, previous string) error {
	_ = os.MkdirAll(filepath.Join(snapshot, "mail"), 0750)
	for _, raw := range mailDomains {
		domain, _ := raw.(string)
		if !domainRE.MatchString(domain) {
			continue
		}
		source := filepath.Join("/var/vmail", domain)
		if info, err := os.Stat(source); err != nil || !info.IsDir() {
			continue
		}
		target := filepath.Join(snapshot, "mail", domain)
		args := []string{"-a", "--delete"}
		if previous != "" {
			link := filepath.Join(previous, "mail", domain)
			if info, err := os.Stat(link); err == nil && info.IsDir() {
				args = append(args, "--link-dest="+link)
			}
		}
		args = append(args, source+"/", target+"/")
		if out, err := copyOutput(clock, copyQuiet, "rsync", args...); err != nil {
			return fmt.Errorf("rsync mail %s: %s", domain, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// copyCertificates copies the certificates and keys of these domains into parts/ssl.
func copyCertificates(domains []any, parts string) error {
	_ = os.MkdirAll(filepath.Join(parts, "ssl"), 0700)
	for _, raw := range domains {
		domain, _ := raw.(string)
		if !domainRE.MatchString(domain) {
			continue
		}
		for _, ext := range []string{".crt", ".key"} {
			source := filepath.Join("/etc/otono/ssl", domain+ext)
			if _, err := os.Stat(source); err == nil {
				if out, err := exec.Command("cp", "-a", source, filepath.Join(parts, "ssl", domain+ext)).CombinedOutput(); err != nil {
					return fmt.Errorf("copy ssl: %s", strings.TrimSpace(string(out)))
				}
			}
		}
	}
	return nil
}

// copyZoneFiles copies the zone files of these domains into parts/dns.
func copyZoneFiles(domains []any, parts string) error {
	_ = os.MkdirAll(filepath.Join(parts, "dns"), 0750)
	for _, raw := range domains {
		domain, _ := raw.(string)
		if !domainRE.MatchString(domain) {
			continue
		}
		source := filepath.Join("/var/named/otono", domain+".zone")
		if _, err := os.Stat(source); err == nil {
			if out, err := exec.Command("cp", "-a", source, filepath.Join(parts, "dns", domain+".zone")).CombinedOutput(); err != nil {
				return fmt.Errorf("copy dns: %s", strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
}

// folderSize adds up the bytes of the files below root.
func folderSize(root string) int64 {
	var size int64
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			size += info.Size()
		}
		return nil
	})
	return size
}

const archiveStaging = ".archive-"

// createPortableArchive packs the snapshot as cpmove-<user>.tar(.gz) under
// /var/backups/otono/archives. The staging tree is hard links, so nothing is copied twice.
func createPortableArchive(clock *copyClock, snapshot, username, home, databaseMode string, compressed bool) (string, string, float64, error) {
	// Beside the snapshots: hard links do not reach another file system.
	staging, err := os.MkdirTemp("/var/backups/otono", archiveStaging)
	if err != nil {
		return "", "", 0, err
	}
	defer os.RemoveAll(staging)
	cpmove := filepath.Join(staging, "cpmove-"+username)
	if err := os.MkdirAll(cpmove, 0750); err != nil {
		return "", "", 0, err
	}
	if out, err := exec.Command("cp", "-al", filepath.Join(snapshot, "homedir"), filepath.Join(cpmove, "homedir")).CombinedOutput(); err != nil {
		return "", "", 0, fmt.Errorf("archive homedir: %s", strings.TrimSpace(string(out)))
	}
	// Never mysql-data: it is the whole server's MariaDB directory, and the account owner
	// can download this archive. It stays in the snapshot folder for the administrator.
	for _, name := range []string{"mysql", "mail", "ssl", "dns", "cron", "logs"} {
		source := filepath.Join(snapshot, name)
		if info, err := os.Stat(source); err == nil && info.IsDir() {
			if out, err := exec.Command("cp", "-al", source, filepath.Join(cpmove, name)).CombinedOutput(); err != nil {
				return "", "", 0, fmt.Errorf("archive %s: %s", name, strings.TrimSpace(string(out)))
			}
		}
	}
	for _, name := range []string{"mysql.sql", "homedir_paths", "mysql_host_notes.json", "nobodyfiles", "metadata.json", "manifest.json", "panel.json"} {
		source := filepath.Join(snapshot, name)
		if _, err := os.Stat(source); err == nil {
			if out, err := exec.Command("cp", "-a", source, filepath.Join(cpmove, name)).CombinedOutput(); err != nil {
				return "", "", 0, fmt.Errorf("archive %s: %s", name, strings.TrimSpace(string(out)))
			}
		}
	}
	if err := os.WriteFile(filepath.Join(cpmove, "homedir_paths"), []byte(home+"\n"), 0644); err != nil {
		return "", "", 0, err
	}
	archiveRoot := filepath.Join("/var/backups/otono/archives", username)
	if err := os.MkdirAll(archiveRoot, 0750); err != nil {
		return "", "", 0, err
	}
	if out, err := exec.Command("chown", "root:otono", archiveRoot).CombinedOutput(); err != nil {
		return "", "", 0, fmt.Errorf("archive ownership: %s", strings.TrimSpace(string(out)))
	}
	if err := os.Chmod(archiveRoot, 0750); err != nil {
		return "", "", 0, err
	}
	stamp := filepath.Base(snapshot)
	archivePath := filepath.Join(archiveRoot, "cpmove-"+username+"-"+stamp+".tar")
	args := []string{"-C", staging, "-cf", archivePath, "cpmove-" + username}
	format := "tar"
	if compressed {
		archivePath += ".gz"
		args = []string{"-C", staging, "-czf", archivePath, "cpmove-" + username}
		format = "tar.gz"
	}
	if out, err := copyOutput(clock, copyQuiet, "tar", args...); err != nil {
		_ = os.Remove(archivePath)
		return "", "", 0, fmt.Errorf("archive: %s", strings.TrimSpace(string(out)))
	}
	if err := os.Chmod(archivePath, 0640); err != nil {
		return "", "", 0, err
	}
	if out, err := exec.Command("chown", "root:otono", archivePath).CombinedOutput(); err != nil {
		return "", "", 0, fmt.Errorf("archive ownership: %s", strings.TrimSpace(string(out)))
	}
	info, err := os.Stat(archivePath)
	if err != nil {
		return "", "", 0, err
	}
	size := float64(info.Size()) / 1024 / 1024
	return archivePath, format, size, nil
}

// backupPartial tars the chosen components of a snapshot for a download.
func backupPartial(payload map[string]any) (map[string]any, error) {
	snapshot := str(payload, "path")
	if !strings.HasPrefix(snapshot, "/var/backups/otono/snapshots/") || filepath.Clean(snapshot) != snapshot {
		return nil, errors.New("invalid snapshot path")
	}
	requested, _ := payload["components"].([]any)
	allowed := map[string]bool{"homedir": true, "mysql": true, "mysql-data": true, "mail": true, "ssl": true, "dns": true, "cron": true, "logs": true}
	ref, isRestic := readResticRef(snapshot)
	components := []string{}
	for _, raw := range requested {
		name := strings.TrimSpace(fmt.Sprint(raw))
		if !allowed[name] {
			return nil, errors.New("invalid component")
		}
		// A restic backup has these in the repository, not in the folder.
		inRestic := isRestic && (name == "homedir" || name == "mysql" || name == "ssl" || name == "dns" || name == "cron" || name == "logs" || (name == "mail" && len(ref.Mail) > 0))
		if _, err := os.Stat(filepath.Join(snapshot, name)); err == nil || inRestic {
			components = append(components, name)
		}
	}
	if len(components) == 0 {
		return nil, errors.New("no backup components selected")
	}
	root := "/var/backups/otono/partials"
	if err := os.MkdirAll(root, 0750); err != nil {
		return nil, err
	}
	if out, err := exec.Command("chown", "root:otono", root).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("partial ownership: %s", strings.TrimSpace(string(out)))
	}
	if err := os.Chmod(root, 0750); err != nil {
		return nil, err
	}
	file, err := os.CreateTemp(root, "partial-*.tar")
	if err != nil {
		return nil, err
	}
	name := file.Name()
	file.Close()
	if isRestic {
		username := filepath.Base(filepath.Dir(snapshot))
		if !usernameRE.MatchString(username) || !strings.HasPrefix(filepath.Clean(snapshot), "/var/backups/otono/snapshots/"+username+"/") {
			os.Remove(name)
			return nil, errors.New("invalid snapshot path")
		}
		if err := writeResticTarFile(clockOf(payload), name, snapshot, username, ref, "", components, nil, false); err != nil {
			return nil, fmt.Errorf("partial tar: %v", err)
		}
	} else {
		args := append([]string{"-C", snapshot, "-cf", name}, components...)
		if out, err := copyOutput(clockOf(payload), copyQuiet, "tar", args...); err != nil {
			os.Remove(name)
			return nil, fmt.Errorf("partial tar: %s", strings.TrimSpace(string(out)))
		}
	}
	if err := os.Chmod(name, 0640); err != nil {
		os.Remove(name)
		return nil, err
	}
	if out, err := exec.Command("chown", "root:otono", name).CombinedOutput(); err != nil {
		os.Remove(name)
		return nil, fmt.Errorf("partial ownership: %s", strings.TrimSpace(string(out)))
	}
	return map[string]any{"path": name, "components": components}, nil
}

var backupKeyPath = "/etc/otono/backup.key" // a var for tests

// backupKey returns the path of the server's backup encryption key and creates the key on first use.
// restic repository passwords derive from it (backup_restic.go).
func backupKey() (string, error) {
	if _, err := os.Stat(backupKeyPath); err == nil {
		return backupKeyPath, nil
	}
	if err := os.MkdirAll(filepath.Dir(backupKeyPath), 0750); err != nil {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return backupKeyPath, firstBackupKey([]byte(base64.StdEncoding.EncodeToString(raw) + "\n"))
}

// firstBackupKey puts the key in place unless there is one: two backups that start together must not
// each write a key. The file appears whole (a link to a synced one): a half-written key after a power
// cut would stay, and nothing made with it could be opened again.
func firstBackupKey(raw []byte) error {
	f, err := os.CreateTemp(filepath.Dir(backupKeyPath), ".backup-key-") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Link(f.Name(), backupKeyPath); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return err
	}
	if dir, err := os.Open(filepath.Dir(backupKeyPath)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// backupMACPath is where the MAC of an encrypted archive is kept, here and at a destination.
func backupMACPath(archive string) string { return archive + ".hmac" }

// backupMAC is the HMAC-SHA256 of a file under a key derived from the backup key file.
func backupMAC(archive, keyPath string) ([]byte, error) {
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	derived := sha256.Sum256(append([]byte("otono-backup-mac\n"), key...))
	f, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	mac := hmac.New(sha256.New, derived[:])
	if _, err := io.Copy(mac, f); err != nil {
		return nil, err
	}
	return mac.Sum(nil), nil
}

// writeBackupMAC stores the MAC beside an encrypted archive: AES-CBC alone does not show
// that someone who holds the off-site copy changed it.
func writeBackupMAC(archive, keyPath string) error {
	mac, err := backupMAC(archive, keyPath)
	if err != nil {
		return fmt.Errorf("backup MAC: %w", err)
	}
	return writeFileAtomic(backupMACPath(archive), []byte(hex.EncodeToString(mac)+"\n"), 0600)
}

// verifyBackupMAC checks an encrypted archive against the MAC beside it. An archive made
// before 2026-12-18 has none: that is a note, not an error.
func verifyBackupMAC(archive, keyPath string) (note string, err error) {
	raw, err := os.ReadFile(backupMACPath(archive))
	if os.IsNotExist(err) {
		if _, err := os.Stat(archive); err != nil {
			return "", err
		}
		return "no " + filepath.Base(backupMACPath(archive)) + " beside it (an archive from before 2026-12-18): it can be restored, but a change to it would not show", nil
	}
	if err != nil {
		return "", err
	}
	want, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return "", errors.New("the .hmac file is damaged")
	}
	got, err := backupMAC(archive, keyPath)
	if err != nil {
		return "", err
	}
	if !hmac.Equal(got, want) {
		return "", errors.New("the archive is not the one this server made (or the backup key is another one): do not restore it")
	}
	return "the archive is unchanged", nil
}

// encryptBackupSnapshot writes the snapshot as an AES-256-CBC encrypted tar.gz (openssl enc).
func encryptBackupSnapshot(snapshot, username, stamp string) (string, float64, error) {
	key, err := backupKey()
	if err != nil {
		return "", 0, err
	}
	root := filepath.Join("/var/backups/otono/encrypted", username)
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", 0, err
	}
	// The name and the top folder say whose backup it is, as in the plain archive: a restore from a
	// destination needs both. S: the targets of symbolic links stay as they are.
	target := filepath.Join(root, "cpmove-"+username+"-"+stamp+".tar.gz"+sealedSuffix)
	// Paths are constructed by the agent and contain no shell metacharacters.
	command := fmt.Sprintf("tar -czf - -C %s --transform 's,^%s,cpmove-%s,S' %s | openssl enc -aes-256-cbc -pbkdf2 -salt -pass file:%s -out %s",
		filepath.Dir(snapshot), filepath.Base(snapshot), username, filepath.Base(snapshot), key, target)
	// pipefail: without it a failed tar still leaves a "good" but truncated encrypted file.
	if out, err := exec.Command("bash", "-o", "pipefail", "-c", command).CombinedOutput(); err != nil {
		_ = os.Remove(target)
		return "", 0, fmt.Errorf("encrypt backup: %s", strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(target, 0600)
	if err := writeBackupMAC(target, key); err != nil {
		_ = os.Remove(target)
		return "", 0, err
	}
	info, err := os.Stat(target)
	if err != nil {
		return "", 0, err
	}
	return target, float64(info.Size()) / 1024 / 1024, nil
}

// countBackupFiles counts the files (not folders) below root.
func countBackupFiles(root string) int {
	count := 0
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			count++
		}
		return nil
	})
	return count
}

// backupSnapshotRestore puts a snapshot back: home, database grants, mail, certificates,
// DNS zones, crontab and databases, in that order. It stops at the first error.
func backupSnapshotRestore(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home, homeErr := cleanManagedHome(str(payload, "homeDir"))
	backupPath := filepath.Clean(str(payload, "path"))
	if !usernameRE.MatchString(username) || homeErr != nil || panelUserHome(username, home) != nil || !strings.HasPrefix(backupPath, "/var/backups/otono/snapshots/") || strings.Contains(backupPath, "..") {
		return nil, fmt.Errorf("invalid account or backup path")
	}
	if raw, err := os.ReadFile(filepath.Join(backupPath, "manifest.json")); err == nil {
		var manifest struct {
			Format  string `json:"format"`
			Version int    `json:"version"`
		}
		if err := json.Unmarshal(raw, &manifest); err != nil {
			return nil, fmt.Errorf("invalid backup manifest: %w", err)
		}
		if manifest.Format != "otono-backup" || manifest.Version != 1 {
			return nil, fmt.Errorf("unsupported backup format %q version %d", manifest.Format, manifest.Version)
		}
	}
	// The snapshot must be this account's: a path of another account's snapshot would
	// write its files and databases here.
	if !strings.HasPrefix(backupPath, "/var/backups/otono/snapshots/"+username+"/") {
		return nil, errors.New("backup path is not this account's")
	}
	if _, isRestic := readResticRef(backupPath); !isRestic {
		if _, err := os.Stat(filepath.Join(backupPath, "homedir")); err != nil {
			return nil, err
		}
	}
	defer pauseContainers(username)()
	// Files and databases are written as the user (backupAccountRestore): root writing into a
	// live home would follow a link the tenant swaps in mid-copy. Files made after the
	// snapshot stay (no --delete as root). A suspended home (mode 0) is opened for the copy.
	// Opened for the owner only (the site stays down), closed again however this ends.
	if accountSuspended(username) {
		if err := os.Chmod(home, 0700); err != nil {
			return nil, err
		}
		defer closeSuspendedHome(username, home)
	}
	// recreate: the account was terminated and built again (worker backup.restore). Its
	// databases do not exist: they are created first, and a name that exists now (another
	// account's) is left alone. The grants below then only make users that do not exist.
	recreate, _ := payload["recreate"].(bool)
	var skippedDatabases, skippedUsers, createdUsers []string
	createdDBs := map[string]bool{}
	if recreate {
		created, skippedDBs := createRestoreDatabases(homeBackupDatabases(payload), stringList(payload["ownedDatabases"]))
		skippedDatabases = skippedDBs
		list := make([]any, 0, len(created))
		for _, db := range created {
			list = append(list, db)
			createdDBs[db] = true
		}
		payload["databases"] = list
		// It would hide a site that has no index.html; a backup that has the page brings it.
		removePlaceholder(username, home)
	}
	jobStep(payload, "restoring files and databases")
	filesResult, err := backupAccountRestore(payload)
	if err != nil {
		return nil, err
	}
	labelProblem := relabelHomeMail(str(payload, "username"), str(payload, "homeDir"))
	owned := map[string]bool{}
	if list, ok := payload["domains"].([]any); ok {
		for _, raw := range list {
			if d := domainOrEmpty(fmt.Sprint(raw)); d != "" {
				owned[d] = true
			}
		}
	}
	// parts: where mysql.sql, mail, ssl, dns and cron are read from. A restic backup has
	// them in the repository: they are extracted to a root-only temporary folder first.
	parts := backupPath
	if ref, ok := readResticRef(backupPath); ok {
		tmp, err := os.MkdirTemp("/var/backups/otono", "restore-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(tmp)
		if err := extractResticParts(clockOf(payload), ref, backupPath, username, tmp, owned); err != nil {
			return nil, err
		}
		parts = tmp
	}
	jobStep(payload, "restoring database users, mail, certificates, DNS zones and cron")
	grantsPath := filepath.Join(parts, "mysql.sql")
	if _, err := os.Stat(grantsPath); err == nil {
		if err := validateSQLFile(grantsPath); err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(grantsPath)
		if err != nil {
			return nil, err
		}
		script := grantsScript(string(raw))
		if recreate {
			script, createdUsers, skippedUsers = filterRestoreGrants(script, createdDBs, dbUserAnywhere)
		}
		if script != "" {
			if err := runRestoreGrants(script); err != nil {
				return nil, fmt.Errorf("restore grants: %w", err)
			}
		}
	}
	// Parts of domains the account no longer owns are named in the result, not restored.
	var skipped []string
	if labelProblem != "" {
		skipped = append(skipped, labelProblem)
	}
	for db := range createdDBs { // imported before anybody had rights on them
		s, err := serverOf(db)
		if err == nil {
			err = adoptPrograms(s, db)
		}
		if err != nil {
			skipped = append(skipped, "views, triggers and routines of "+db+" ("+lastLines(err.Error(), 1)+")")
		}
	}
	for _, restorePart := range []func(string, map[string]bool) ([]string, error){
		func(parts string, owned map[string]bool) ([]string, error) {
			return restoreSnapshotMail(clockOf(payload), parts, owned)
		},
		restoreSnapshotCertificates,
		restoreSnapshotZones,
	} {
		left, err := restorePart(parts, owned)
		if err != nil {
			return nil, err
		}
		skipped = append(skipped, left...)
	}
	if err := restoreSnapshotCrontab(parts, username); err != nil {
		return nil, err
	}
	result := map[string]any{"username": username, "restored": true, "snapshot": true}
	if recreate {
		restored, _ := filesResult["databases"].([]string)
		if restored == nil {
			restored = []string{}
		}
		result["databases"] = restored
		result["databaseUsers"] = databaseUsersOf(restored)
		result["mailboxes"] = restoredMailboxes(username, home, owned)
		for _, db := range skippedDatabases {
			skipped = append(skipped, "database "+db+" (exists already)")
		}
		skipped = append(skipped, skippedUsers...)
		if note := databasePlaceNote(restored, false); note != "" {
			skipped = append(skipped, note)
		}
		result["databaseUsersCreated"] = createdUsers
	}
	if warning, _ := filesResult["warning"].(string); warning != "" {
		result["warning"] = warning
	}
	if len(skipped) > 0 {
		result["skipped"] = skipped
	}
	return result, nil
}

// extractResticParts unpacks mail, certificates, zones, cron and grants of a restic backup into dir.
func extractResticParts(clock *copyClock, ref *resticRef, backupPath, username, dir string, owned map[string]bool) error {
	// Only the mail of domains the account still owns: the rest is skipped below anyway,
	// and the extraction needs room for every mailbox it writes.
	kept := *ref
	kept.Mail = nil
	for _, domain := range ref.Mail {
		if owned[domain] {
			kept.Mail = append(kept.Mail, domain)
		}
	}
	src, wait := resticTarReader(clock, backupPath, username, &kept, []string{"mail", "ssl", "dns", "cron"}, []string{"mysql.sql"})
	cmd := exec.Command("tar", "-x", "-C", dir, "-f", "-")
	cmd.Stdin = src
	out, tarErr := copyCmdOutput(clock, workQuiet, cmd)
	_, _ = io.Copy(io.Discard, src) // a tar that stopped early must not leave the writer blocked
	if _, err := wait(); err != nil {
		return fmt.Errorf("read backup: %v", err)
	}
	if tarErr != nil {
		return fmt.Errorf("read backup: %s", lastLines(strings.TrimSpace(string(out)), 2))
	}
	return nil
}

// restoreSnapshotMail puts back the mail that was in /var/vmail. skipped names the domains the
// account no longer owns.
func restoreSnapshotMail(clock *copyClock, parts string, owned map[string]bool) (skipped []string, err error) {
	mailRoot := filepath.Join(parts, "mail")
	if entries, err := os.ReadDir(mailRoot); err == nil {
		if err := os.MkdirAll("/var/vmail", 0770); err != nil {
			return skipped, err
		}
		for _, entry := range entries {
			if !entry.IsDir() || !domainRE.MatchString(entry.Name()) {
				continue
			}
			if !owned[entry.Name()] {
				skipped = append(skipped, "mail "+entry.Name())
				continue
			}
			target := filepath.Join("/var/vmail", entry.Name())
			if out, err := copyOutput(clock, copyQuiet, "rsync", "-a", "--delete", filepath.Join(mailRoot, entry.Name())+"/", target+"/"); err != nil {
				return skipped, fmt.Errorf("restore mail %s: %s", entry.Name(), strings.TrimSpace(string(out)))
			}
			if out, err := exec.Command("chown", "-R", "vmail:vmail", target).CombinedOutput(); err != nil {
				return skipped, fmt.Errorf("restore mail ownership: %s", strings.TrimSpace(string(out)))
			}
			// A restic extraction has no entry for the domain folder itself (tar made it 0755).
			_ = os.Chmod(target, 0770)
			_ = exec.Command("chcon", "-R", "-t", "mail_spool_t", target).Run()
		}
	}
	return skipped, nil
}

// restoreSnapshotCertificates puts back the certificates, except where the one in use is newer.
func restoreSnapshotCertificates(parts string, owned map[string]bool) (skipped []string, err error) {
	sslRoot := filepath.Join(parts, "ssl")
	if entries, err := os.ReadDir(sslRoot); err == nil {
		// Decided before the first copy: after it the live pair no longer matches.
		keep := map[string]bool{}
		for _, entry := range entries {
			if base := strings.TrimSuffix(entry.Name(), ".crt"); base != entry.Name() && owned[base] {
				live, old := filepath.Join("/etc/otono/ssl", base), filepath.Join(sslRoot, base)
				keep[base] = keepLiveCert([2]string{live + ".crt", live + ".key"}, [2]string{old + ".crt", old + ".key"})
			}
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			base := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(entry.Name(), ".key"), ".crt"), ".pem")
			if !owned[base] {
				skipped = append(skipped, "ssl "+entry.Name())
				continue
			}
			if keep[base] {
				if strings.HasSuffix(entry.Name(), ".crt") {
					skipped = append(skipped, "certificate of "+base+" (the one in use is newer, or browsers trust it more)")
				}
				continue
			}
			if !strings.HasSuffix(entry.Name(), ".crt") {
				continue // the key goes with its certificate
			}
			// Both files or none: half a pair, or one that does not load, stops the web server.
			pair, err := tls.LoadX509KeyPair(filepath.Join(sslRoot, base+".crt"), filepath.Join(sslRoot, base+".key"))
			var crt, key []byte
			if err == nil {
				crt, key, err = cleanCertPair(pair)
			}
			if err != nil {
				skipped = append(skipped, "certificate of "+base+" ("+err.Error()+")")
				continue
			}
			sslFilesMu.Lock()
			_, err = replaceCertPair(base, crt, key)
			sslFilesMu.Unlock()
			if err != nil {
				return skipped, fmt.Errorf("restore ssl: %w", err)
			}
		}
		if err := reloadNginx(); err != nil {
			return skipped, fmt.Errorf("reload nginx: %w", err)
		}
	}
	return skipped, nil
}

// restoreSnapshotZones puts back the zone files and checks each one before named reloads.
func restoreSnapshotZones(parts string, owned map[string]bool) (skipped []string, err error) {
	dnsRoot := filepath.Join(parts, "dns")
	if entries, err := os.ReadDir(dnsRoot); err == nil {
		if err := os.MkdirAll("/var/named/otono", 0750); err != nil {
			return skipped, err
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".zone") {
				continue
			}
			if !owned[strings.TrimSuffix(entry.Name(), ".zone")] {
				skipped = append(skipped, "dns "+entry.Name())
				continue
			}
			domain := strings.TrimSuffix(entry.Name(), ".zone")
			source := filepath.Join(dnsRoot, entry.Name())
			target := filepath.Join("/var/named/otono", entry.Name())
			if out, err := exec.Command("cp", "-a", source, target).CombinedOutput(); err != nil {
				return skipped, fmt.Errorf("restore dns: %s", strings.TrimSpace(string(out)))
			}
			if out, err := exec.Command("chown", "root:named", target).CombinedOutput(); err != nil {
				return skipped, fmt.Errorf("restore dns ownership: %s", strings.TrimSpace(string(out)))
			}
			if err := os.Chmod(target, 0640); err != nil {
				return skipped, err
			}
			_ = exec.Command("chcon", "-t", "named_zone_t", target).Run()
			if out, err := exec.Command("named-checkzone", domain, target).CombinedOutput(); err != nil {
				return skipped, fmt.Errorf("named-checkzone: %s", strings.TrimSpace(string(out)))
			}
		}
		if err := reloadNamed(); err != nil {
			return skipped, err
		}
	}
	return skipped, nil
}

// restoreSnapshotCrontab puts back this account's crontab.
func restoreSnapshotCrontab(parts, username string) error {
	cronRoot := filepath.Join(parts, "cron")
	if entries, err := os.ReadDir(cronRoot); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || entry.Name() != username { // only this account's crontab
				continue
			}
			source := filepath.Join(cronRoot, entry.Name())
			target := filepath.Join("/var/spool/cron", entry.Name())
			if out, err := exec.Command("cp", "-a", source, target).CombinedOutput(); err != nil {
				return fmt.Errorf("restore cron: %s", strings.TrimSpace(string(out)))
			}
			if out, err := exec.Command("chown", entry.Name()+":"+entry.Name(), target).CombinedOutput(); err != nil {
				return fmt.Errorf("restore cron ownership: %s", strings.TrimSpace(string(out)))
			}
			if err := os.Chmod(target, 0600); err != nil {
				return err
			}
			// cp -a kept the staging folder's label, and crond refuses a table with that one.
			if out, err := exec.Command("restorecon", target).CombinedOutput(); err != nil {
				return fmt.Errorf("cron label: %s", strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
}

// backupAccessLogs copies the access logs of the given sites, the current one and the
// rotated copies (rawLogFiles: regular files only, never a link), into <parts>/logs. A
// file unchanged since the previous snapshot (same size and time) is hard-linked to it, as
// rsync's --link-dest does for the home, so the rotated copies cost nothing each run.
// Logs are kept for download and archives only: a restore never writes them back over the
// live ones.
func backupAccessLogs(parts, previous string, domains []any) error {
	target := filepath.Join(parts, "logs")
	for _, raw := range domains {
		domain, _ := raw.(string)
		files, err := rawLogFiles(strings.ToLower(domain))
		if err != nil || len(files) == 0 {
			continue
		}
		if err := os.MkdirAll(target, 0700); err != nil {
			return err
		}
		for name, info := range files {
			dest := filepath.Join(target, name)
			if previous != "" {
				if old, err := os.Lstat(filepath.Join(previous, "logs", name)); err == nil && old.Mode().IsRegular() && old.Size() == info.Size() && old.ModTime().Equal(info.ModTime()) {
					if os.Link(filepath.Join(previous, "logs", name), dest) == nil {
						continue
					}
				}
			}
			if out, err := exec.Command("cp", "-a", "-P", "--", filepath.Join("/var/log/httpd", name), dest).CombinedOutput(); err != nil {
				return fmt.Errorf("copy access log: %s", strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
}

// fileExists reports whether path exists (symlinks are followed).
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// backupArchive packs a whole snapshot as <snapshot>.tar.gz and returns its checksum.
func backupArchive(payload map[string]any) (map[string]any, error) {
	path := str(payload, "path")
	if !strings.HasPrefix(path, "/var/backups/otono/snapshots/") || filepath.Clean(path) != path || !fileExists(filepath.Join(path, "manifest.json")) {
		return nil, fmt.Errorf("snapshot manifest not found")
	}
	archive := path + ".tar.gz"
	if ref, ok := readResticRef(path); ok {
		username := filepath.Base(filepath.Dir(path))
		if !usernameRE.MatchString(username) || !strings.HasPrefix(filepath.Clean(path), "/var/backups/otono/snapshots/"+username+"/") {
			return nil, errors.New("invalid snapshot path")
		}
		components := []string{"homedir", "mysql", "mysql-data", "mail", "ssl", "dns", "cron", "logs"}
		if err := writeResticTarFile(clockOf(payload), archive, path, username, ref, "", components, append([]string{resticMarker}, resticSnapshotFiles...), true); err != nil {
			return nil, fmt.Errorf("archive: %v", err)
		}
	} else if out, err := copyOutput(clockOf(payload), copyQuiet, "tar", "-czf", archive, "-C", path, "."); err != nil {
		return nil, fmt.Errorf("archive: %s", strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(archive, 0600)
	// Streamed: an archive of a large home does not fit in the agent's memory.
	f, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, clockReader{f, clockOf(payload)})
	if err != nil {
		return nil, err
	}
	return map[string]any{"archive": archive, "sizeMb": float64(size) / 1024 / 1024, "checksum": "sha256:" + hex.EncodeToString(hash.Sum(nil))}, nil
}

func linuxUserExists(name string) bool {
	_, err := user.Lookup(name)
	return err == nil
}

// backupPrune deletes the given backup paths; paths outside /var/backups/otono are skipped.
func backupPrune(payload map[string]any) (map[string]any, error) {
	raw, _ := payload["paths"].([]any)
	terminate, _ := payload["terminate"].(bool)
	removed := []string{}
	resticUsers := map[string]bool{}
	for _, value := range raw {
		path := fmt.Sprint(value)
		if !strings.HasPrefix(path, "/var/backups/otono/") || path == "/var/backups/otono/" || filepath.Clean(path) != path {
			continue
		}
		if _, ok := readResticRef(path); ok {
			resticUsers[filepath.Base(filepath.Dir(path))] = true
		}
		if err := os.RemoveAll(path); err == nil {
			removed = append(removed, path)
			if strings.HasSuffix(path, ".enc") {
				_ = os.Remove(backupMACPath(path))
			}
		}
	}
	// The restic data of removed snapshots goes with them (backup_restic.go).
	if terminate {
		// The account's repository goes even when its last folder was removed earlier, but
		// never while a user of that name exists: a new account may use it already.
		if user := str(payload, "username"); usernameRE.MatchString(user) && !linuxUserExists(user) {
			resticUsers[user] = true
			// The account's snapshots folder, once its snapshots are gone. os.Remove takes
			// only an empty folder: a snapshot the database no longer lists stays.
			_ = os.Remove(filepath.Join("/var/backups/otono/snapshots", user))
			_ = os.Remove(filepath.Join("/var/backups/otono/archives", user)) // same: only when empty
		}
	}
	for username := range resticUsers {
		resticForget(clockOf(payload), username, terminate)
	}
	return map[string]any{"removed": removed}, nil
}
