// Postfix and Dovecot setup, mail domains, mailboxes, forwarders and filters.

package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"otonopanel/v3/internal/security"
)

// ensureVmail creates the vmail user (uid and gid 5000) and /var/vmail, the store of every mailbox.
func ensureVmail() error {
	if _, err := os.Stat("/var/vmail"); os.IsNotExist(err) {
		_ = exec.Command("groupadd", "-g", "5000", "vmail").Run()
		_ = exec.Command("useradd", "-r", "-u", "5000", "-g", "vmail", "-d", "/var/vmail", "-s", "/sbin/nologin", "vmail").Run()
	}
	if err := os.MkdirAll("/var/vmail", 0770); err != nil {
		return err
	}
	_ = os.Chown("/var/vmail", 5000, 5000)
	_ = os.Chmod("/var/vmail", 0770)
	_ = exec.Command("chcon", "-R", "-t", "mail_spool_t", "/var/vmail").Run()
	return nil
}

// dovecotUsersFile is Dovecot's passwd-file of mailboxes, with their password hashes.
const dovecotUsersFile = "/etc/dovecot/otono-users"

// dovecotGID returns the dovecot group id, or 0 when the group does not exist.
func dovecotGID() int {
	gid := 0
	if g, err := user.LookupGroup("dovecot"); err == nil {
		gid, _ = strconv.Atoi(g.Gid)
	}
	return gid
}

// protectDovecotUsers sets root:dovecot 0640 on the mailbox passwd-file. Older builds made
// it 0644, so any local user could copy every mailbox hash.
func protectDovecotUsers() {
	_ = os.Chown(dovecotUsersFile, 0, dovecotGID())
	_ = os.Chmod(dovecotUsersFile, 0640)
}

// writeMailFile replaces a mail map through a temporary file and a rename, so readers never see half a file.
func writeMailFile(path, content string) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".otono-mail-*.tmp")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	if _, err := temp.WriteString(content); err != nil {
		temp.Close()
		return err
	}
	mode := os.FileMode(0644)
	if path == dovecotUsersFile {
		// It holds the mailbox password hashes: readable by root and Dovecot only.
		mode = 0640
		if err := temp.Chown(0, dovecotGID()); err != nil {
			temp.Close()
			return err
		}
	}
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// mailMapMu serialises every read-modify-write of the Postfix maps (otono-mailboxes,
// otono-domains, the relay domains, the catch-all file): two edits at once would lose one.
// Taken after forwarderMu and mailUsersMu, before aliasMapMu.
var mailMapMu sync.Mutex

// readMailMap reads a mail map that is about to be written back. Only a missing file is
// empty: any other failed read is an error, or the write would drop every line in it.
func readMailMap(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	return string(raw), nil
}

// appendMailLine adds line to a mail map unless it is there already; the file is kept sorted.
func appendMailLine(path, line string) error {
	mailMapMu.Lock()
	defer mailMapMu.Unlock()
	text, err := readMailMap(path)
	if err != nil {
		return err
	}
	var lines []string
	found := false
	for _, existing := range strings.Split(text, "\n") {
		if strings.TrimSpace(existing) == "" {
			continue
		}
		if existing == line {
			found = true
		}
		lines = append(lines, existing)
	}
	if !found {
		lines = append(lines, line)
	}
	sort.Strings(lines)
	return writeMailFile(path, strings.Join(lines, "\n")+"\n")
}

// mailReload makes Postfix and Dovecot read their maps and config again.
func mailReload() error {
	if err := reloadPostfix(); err != nil {
		return err
	}
	if err := exec.Command("systemctl", "reload", "dovecot").Run(); err != nil {
		return fmt.Errorf("dovecot reload: %w", err)
	}
	return nil
}

// reloadPostfix makes Postfix re-read main.cf, master.cf and the texthash maps. A
// reload, unlike a restart, does not count toward systemd's start limit (5 in 10 s),
// which a burst of mail jobs used to hit.
func reloadPostfix() error {
	if exec.Command("systemctl", "is-active", "--quiet", "postfix").Run() == nil {
		if out, err := exec.Command("postfix", "reload").CombinedOutput(); err != nil {
			return fmt.Errorf("postfix reload: %s", strings.TrimSpace(string(out)))
		}
		return nil
	}
	return restartPostfix()
}

// restartPostfix restarts Postfix; reset-failed first, in case systemd's start limit was hit.
func restartPostfix() error {
	_ = exec.Command("systemctl", "reset-failed", "postfix").Run()
	if out, err := exec.Command("systemctl", "restart", "postfix").CombinedOutput(); err != nil {
		return fmt.Errorf("postfix restart: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// postconfSet writes the settings that main.cf does not have yet, in one go, and returns what all of them were.
// Postfix's tools wait a second or two to read a main.cf that has just changed, so one that is written again
// for nothing makes every mail job slow.
func postconfSet(settings ...[2]string) (map[string]string, error) {
	names := make([]string, len(settings))
	for i, setting := range settings {
		names[i] = setting[0]
	}
	out, _ := exec.Command("postconf", names...).Output() // a setting it does not print is written
	previous := map[string]string{}
	for line := range strings.Lines(string(out)) {
		if name, value, ok := strings.Cut(line, "="); ok {
			previous[strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
	}
	args := []string{"-e"}
	for _, setting := range settings {
		if value, ok := previous[setting[0]]; !ok || value != strings.TrimSpace(setting[1]) {
			args = append(args, setting[0]+"="+setting[1])
		}
	}
	if len(args) == 1 {
		return previous, nil
	}
	if out, err := exec.Command("postconf", args...).CombinedOutput(); err != nil {
		return previous, fmt.Errorf("postconf: %s", strings.TrimSpace(string(out)))
	}
	return previous, nil
}

// mailTLSFiles returns the certificate and key chosen for mail, or "" twice when none is usable.
func mailTLSFiles() (string, string) {
	raw, err := os.ReadFile("/etc/otono/mail/tls.conf")
	if err != nil {
		return "", ""
	}
	cert, key := "", ""
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "cert=") {
			cert = strings.TrimSpace(strings.TrimPrefix(line, "cert="))
		}
		if strings.HasPrefix(line, "key=") {
			key = strings.TrimSpace(strings.TrimPrefix(line, "key="))
		}
	}
	if !strings.HasPrefix(cert, "/etc/otono/ssl/") || !strings.HasPrefix(key, "/etc/otono/ssl/") {
		return "", ""
	}
	if _, err := os.Stat(cert); err != nil {
		return "", ""
	}
	if _, err := os.Stat(key); err != nil {
		return "", ""
	}
	return cert, key
}

// mailConfigure sets up virtual mail: the Postfix maps and settings, the Dovecot config,
// the content filter transport and, with TLS, the submission ports. It is safe to run again.
func mailConfigure() error {
	if err := ensureVmail(); err != nil {
		return err
	}
	// suspendPassdb before the Dovecot config names it: a missing passwd-file fails every login.
	for _, path := range []string{"/etc/postfix/otono-domains", "/etc/postfix/otono-mailboxes", "/etc/postfix/otono-aliases", catchallPath, "/etc/dovecot/otono-users", relayDomainsPath, diagMapPath, dmarcMapPath, suspendPassdb, suspendAliasMap} {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			_ = writeMailFile(path, "")
		}
	}
	tlsCert, tlsKey := mailTLSFiles()
	settings := [][2]string{
		{"virtual_mailbox_domains", "texthash:/etc/postfix/otono-domains"},
		// Backup-MX domains (Email Routing): accepted here and relayed to the domain's MX.
		{"relay_domains", "texthash:" + relayDomainsPath},
		// Postfix's default minus relay_domains: a backup MX for d.com must not relay *.d.com.
		{"parent_domain_matches_subdomains", "debug_peer_list,fast_flush_domains,mynetworks,permit_mx_backup_networks,qmqpd_authorized_clients,smtpd_access_maps"},
		{"virtual_mailbox_maps", "texthash:/etc/postfix/otono-mailboxes, texthash:" + diagMapPath + ", texthash:" + dmarcMapPath}, // diagnostic inbox and DMARC report addresses
		// First: suspended domains (mail_suspend.go).
		{"virtual_alias_maps", "texthash:" + suspendAliasMap + ", texthash:/etc/postfix/otono-aliases, texthash:" + catchallPath},
		{"virtual_uid_maps", "static:5000"},
		{"virtual_gid_maps", "static:5000"},
		{"virtual_mailbox_base", "/var/vmail"},
		{"home_mailbox", "Maildir/"},
		{"smtpd_sasl_type", "dovecot"},
		{"smtpd_sasl_path", "private/auth"},
		{"virtual_transport", "lmtp:unix:private/dovecot-lmtp"},
		{"smtpd_sasl_auth_enable", "yes"},
		{"smtpd_recipient_restrictions", smtpRestrictionsEnsured()}, // keeps greylisting, blocklists and the hostname rule
		{"default_rbl_reply", smtpRBLReply},                         // no list name: a Spamhaus DQS zone carries the account key
		{"smtpd_policy_service_default_action", "DUNNO"},            // greylisting: the agent down must not refuse all mail
	}
	if _, err := postconfSet(settings...); err != nil {
		return err
	}
	if err := pipeResync(); err != nil { // pipe forwarders (mail_pipe.go)
		return err
	}
	if tlsCert != "" && tlsKey != "" {
		_, _ = postconfSet([][2]string{{"smtpd_tls_cert_file", tlsCert}, {"smtpd_tls_key_file", tlsKey}, {"smtpd_tls_security_level", "may"}, {"smtp_tls_security_level", "may"}, {"smtpd_tls_protocols", ">=TLSv1.2"}, {"smtpd_tls_mandatory_protocols", ">=TLSv1.2"}}...)
	}
	dovecot := `# Otono Panel v3 virtual mail
protocols = imap pop3 lmtp
mail_chroot = /
service imap-login {
  chroot = /
}
service pop3-login {
  chroot = /
}
mail_location = maildir:/var/vmail/%d/%n
mail_privileged_group = mail
# IMAP and POP3: no password without TLS. Webmail connects from this server, which Dovecot counts as secure.
disable_plaintext_auth = yes
auth_mechanisms = plain login
mail_plugins = $mail_plugins quota
plugin {
  sieve = /var/vmail/%d/%n/sieve/dovecot.sieve
  quota = maildir:User quota
}
# $mail_plugins keeps quota for delivery: a bare list here dropped it, so full mailboxes kept taking mail.
protocol lmtp {
  mail_plugins = $mail_plugins sieve
}
# Suspended accounts (mail_suspend.go): their domains cannot sign in, webmail included.
passdb {
  driver = passwd-file
  args = username_format=%d /etc/dovecot/otono-suspended
  deny = yes
}
passdb {
  driver = passwd-file
  args = scheme=SHA512-CRYPT username_format=%u /etc/dovecot/otono-users
}
# Webmail sign-on secrets (mail_sso.go): from this server only, until they expire.
passdb {
  driver = passwd-file
  args = scheme=SHA512-CRYPT username_format=%u /etc/dovecot/otono-sso
}
userdb {
  driver = passwd-file
  args = username_format=%u /etc/dovecot/otono-users
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode = 0600
    user = postfix
    group = postfix
  }
}
`
	if tlsCert != "" && tlsKey != "" {
		dovecot += fmt.Sprintf("\nssl = required\nssl_cert = <%s\nssl_key = <%s\nssl_min_protocol = TLSv1.2\n", tlsCert, tlsKey)
	}
	// The sign-on passdb must exist, or wrong passwords become temporary failures.
	if !fileExists(mailSSOPassdb) {
		_ = writeOwnedBy(mailSSOPassdb, nil, 0640, "dovecot")
	}
	if err := writeFileSynced("/etc/dovecot/conf.d/99-otono.conf", []byte(dovecot), 0644); err != nil {
		return err
	}
	if err := ensureBoxtrapperTransport(); err != nil {
		return err
	}
	if tlsCert != "" && tlsKey != "" {
		if err := ensureSubmission(); err != nil {
			log.Printf("mail submission ports: %v", err)
		}
	}
	if err := ensureAutoconfig(panelPortEnv()); err != nil {
		log.Printf("mail autoconfig: %v", err)
	}
	protectDovecotUsers()
	_ = exec.Command("systemctl", "enable", "--now", "postfix").Run()
	_ = exec.Command("systemctl", "enable", "--now", "dovecot").Run()
	// Listening addresses change only with a full restart, not a reload. Written just before it: a step that
	// fails in between would leave the setting without its restart.
	previous, err := postconfSet([2]string{"inet_interfaces", "all"})
	if err != nil {
		return err
	}
	if previous["inet_interfaces"] != "all" {
		if err := restartPostfix(); err != nil {
			return err
		}
	}
	return mailReload()
}

// masterCfMu serialises edits of /etc/postfix/master.cf.
var masterCfMu sync.Mutex

// ensureBoxtrapperTransport rewrites the agent's part of master.cf: the pipe to the mail
// filter and the socket through which filtered mail comes back without being filtered again.
func ensureBoxtrapperTransport() error {
	masterCfMu.Lock()
	defer masterCfMu.Unlock()
	master, err := os.ReadFile("/etc/postfix/master.cf")
	if err != nil {
		return err
	}
	if _, err := writeFileIfChanged("/etc/postfix/master.cf", []byte(masterWithFilter(string(master), reinjectOverrides())), 0644); err != nil {
		return err
	}
	// ${recipient} expands to one argument per recipient, and the filter reads only one.
	if _, err := postconfSet([2]string{"content_filter", "otono-boxtrapper"}, [2]string{"otono-boxtrapper_destination_recipient_limit", "1"}); err != nil {
		return err
	}
	if err := noSuccessReports(); err != nil {
		return err
	}
	if _, err := ensureLocalSenderPolicy(); err != nil {
		return err
	}
	if out, err := exec.Command("postfix", "check").CombinedOutput(); err != nil {
		return fmt.Errorf("postfix check: %s", strings.TrimSpace(string(out)))
	}
	return reloadPostfix()
}

const dsnKeywords = "smtpd_discard_ehlo_keywords"

// noSuccessReports takes the DSN extension off port 25. With it a sender outside can ask for a report
// of the delivery, and that names what our filter did: a spammer would read "held-spam". Mailboxes
// that sign in keep it (submission, smtps).
func noSuccessReports() error {
	out, _ := exec.Command("postconf", "-P", "smtp/inet/"+dsnKeywords).Output()
	_, value, own := strings.Cut(strings.TrimSpace(string(out)), "=")
	if !own {
		value, _ = postconfValue(dsnKeywords) // the option replaces main.cf's value for this service
	}
	next := withoutDSN(value)
	if own && next == strings.TrimSpace(value) {
		return nil
	}
	if out, err := exec.Command("postconf", "-P", "smtp/inet/"+dsnKeywords+"="+next).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %s", dsnKeywords, strings.TrimSpace(string(out)))
	}
	return nil
}

// withoutDSN adds dsn to a list of SMTP extensions that are not offered.
func withoutDSN(value string) string {
	list := strings.FieldsFunc(strings.ToLower(value), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	for _, word := range []string{"silent-discard", "dsn"} {
		if !slices.Contains(list, word) {
			list = append(list, word)
		}
	}
	return strings.Join(list, ",")
}

// masterWithFilter puts the filter's services at the end of master.cf, once.
func masterWithFilter(master, overrides string) string {
	lines := dropServices(master, filterMarker, func(service string) bool {
		// 127.0.0.1:2525 is the listener of older versions.
		return service == "otono-boxtrapper" || service == "otono-reinject" || service == "127.0.0.1:2525"
	})
	addition := filterMarker + "\n" +
		"otono-boxtrapper unix - n n - - pipe flags=Rq user=otono argv=/usr/local/bin/otono-mailfilter ${sender} ${recipient} client=${client_address} helo=${client_helo} rdns=${client_hostname} sasl=${sasl_username} queue=${queue_id} port=${client_port}\n" +
		// private/ socket: root and Postfix only. Postfix treats it as localhost[127.0.0.1] (mynetworks, milters).
		"otono-reinject unix - - n - - smtpd\n" +
		"  -o syslog_name=" + reinjectName + "\n" +
		"  -o content_filter=\n" +
		"  -o receive_override_options=" + overrides + "\n" +
		"  -o smtpd_recipient_restrictions=permit_mynetworks,reject\n" +
		// Filtered or released mail must not meet the admin's checks for outside clients again.
		"  -o smtpd_relay_restrictions=permit_mynetworks,reject\n" +
		"  -o smtpd_client_restrictions=\n  -o smtpd_helo_restrictions=\n  -o smtpd_sender_restrictions=\n  -o smtpd_data_restrictions=\n"
	return strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n\n" + addition
}

// reinjectName marks the log lines of mail our filter hands back: delivery tracking needs to tell
// them from a program that sends over local SMTP itself.
const reinjectName = "postfix/otono-reinject"

const filterMarker = "# Otono Panel v3 content filter and loop-free reinjection"

// dropServices returns master.cf's lines without a block of ours: its marker, the blank lines
// before it, and the services whose name is ours. Anything else is the admin's and stays, also
// a comment or an option that names one of our services.
func dropServices(master, marker string, ours func(service string) bool) []string {
	out := []string{}
	skip := false
	for _, line := range strings.Split(master, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case t == marker:
			// All blank lines: the blocks of ours change places, and each would leave one behind.
			for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
				out = out[:len(out)-1]
			}
			continue
		case t == "" || t[0] == '#':
			// Postfix ignores these, also between a service and its options.
		case line[0] == ' ' || line[0] == '\t': // continues the service above
			if skip {
				continue
			}
		default:
			if skip = ours(strings.Fields(line)[0]); skip {
				continue
			}
		}
		out = append(out, line)
	}
	return out
}

// vmailDomainDir makes /var/vmail/<domain> a folder of the mail user. The agent's umask (0077)
// gives a folder that MkdirAll makes to root alone, and then no mail can be saved in it.
func vmailDomainDir(domain string) error {
	dir := filepath.Join("/var/vmail", domain)
	if err := os.MkdirAll(dir, 0770); err != nil {
		return err
	}
	if err := os.Chown(dir, 5000, 5000); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0770); err != nil {
		return err
	}
	_ = exec.Command("chcon", "-t", "mail_spool_t", dir).Run() // fails without SELinux
	return nil
}

// mailDomain makes a domain a mail domain: its folder in /var/vmail and its routing.
func mailDomain(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid mail domain")
	}
	if err := mailConfigure(); err != nil {
		return nil, err
	}
	// The panel sends the stored routing, so a rebuilt node gets it back.
	if routing := str(payload, "routing"); routing == "local" || routing == "remote" || routing == "backup" {
		if err := setMailRoutingFile(domain, routing); err != nil {
			return nil, err
		}
	}
	if err := vmailDomainDir(domain); err != nil {
		return nil, err
	}
	_ = exec.Command("chcon", "-R", "-t", "mail_spool_t", filepath.Join("/var/vmail", domain)).Run()
	// Honour the domain's routing: a remote or backup domain must not become local again.
	if err := applyMailRouting(domain, mailRoutingMode(domain)); err != nil {
		return nil, err
	}
	if err := mailReload(); err != nil {
		return nil, err
	}
	return map[string]any{"domain": domain, "active": true}, nil
}

// mailMailbox creates a mailbox or sets its password: the maildir, the Dovecot user line and the Postfix map.
func mailMailbox(payload map[string]any) (map[string]any, error) {
	email := strings.ToLower(str(payload, "email"))
	password := str(payload, "password")
	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 || len(parts[0]) > 64 || !mailboxLocalRE.MatchString(parts[0]) || !domainRE.MatchString(parts[1]) {
		return nil, errors.New("invalid mailbox address")
	}
	local, domain := parts[0], parts[1]
	// An imported mailbox (migration_cpanel.go) keeps its crypt(3) hash; the strict pattern
	// keeps ":" and newlines out of the otono-users line.
	imported := str(payload, "passwordHash")
	if imported != "" && !cpCryptRE.MatchString(imported) {
		return nil, errors.New("invalid mailbox password hash")
	}
	if imported == "" && (len(password) < 8 || len(password) > 256 || strings.ContainsAny(password, "\r\n")) {
		return nil, errors.New("invalid mailbox password")
	}
	if err := mailConfigure(); err != nil {
		return nil, err
	}
	hash := []byte("{CRYPT}" + imported + "\n")
	davHash := imported // Radicale gets the same hash (radicale.go)
	if imported == "" {
		crypted, err := security.SHA512Crypt(password) // not doveadm pw -p: argv is readable in /proc
		if err != nil {
			return nil, err
		}
		hash = []byte("{SHA512-CRYPT}" + crypted + "\n")
		davHash = crypted
	}
	owner, err := mailOwnerFrom(payload)
	if err != nil {
		return nil, err
	}
	// A mailbox still in /var/vmail stays there on a password change (mail.home.move moves
	// it); a new one, or one already moved, lives in the account home (mail_home.go).
	_, existingUID, existingDir, existingExtra, existing := mailUserFields(mailUserLine(email))
	if owner == nil && existing && mailInHome(existingDir) {
		// A password change from a caller that sends no owner: the line says who it is.
		owner = mailOwnerFromLine(existingUID, existingDir)
		if owner == nil {
			return nil, errors.New("mailbox owner not found")
		}
	}
	var line, maildir string
	if owner != nil && (!existing || mailInHome(existingDir)) {
		maildir = owner.maildir(domain, local)
		for _, dir := range []string{"cur", "new", "tmp"} {
			if err := mailHomeMkdir(owner, filepath.Join(maildir, dir)); err != nil {
				return nil, err
			}
		}
		line = mailHomeLine(email, strings.TrimSpace(string(hash)), owner, maildir, mailExtraWithoutLocation(existingExtra))
	} else {
		maildir = filepath.Join("/var/vmail", domain, local)
		if err := vmailDomainDir(domain); err != nil {
			return nil, err
		}
		for _, dir := range []string{"cur", "new", "tmp"} {
			if err := os.MkdirAll(filepath.Join(maildir, dir), 0770); err != nil {
				return nil, err
			}
		}
		_ = os.Chown(maildir, 5000, 5000)
		_ = exec.Command("chown", "-R", "vmail:vmail", maildir).Run()
		_ = exec.Command("chcon", "-R", "-t", "mail_spool_t", maildir).Run()
		line = email + ":" + strings.TrimSpace(string(hash)) + ":5000:5000::" + maildir + "::" + mailExtraWithoutLocation(existingExtra)
	}
	groupware := "calendar-contacts"
	// A hash Radicale cannot check ($1$, short salt) would work there as a plaintext
	// password: the login is removed instead, so an old calendar password does not outlive
	// the mailbox's, and comes back when the mailbox gets a new password.
	if !radicaleHashRE.MatchString(davHash) {
		davHash = ""
		groupware = "calendar-contacts-after-new-password"
	}
	// Both files change under mailUsersMu, so radicale.sync and a second change of the same
	// mailbox cannot leave Radicale with another password than Dovecot. A failed mirror
	// removes the calendar login rather than keep the old password working.
	mailUsersMu.Lock()
	// The line was read before the folders were made, which takes a while: a move to the home
	// or a quota change since then must not be written over.
	if _, _, nowDir, nowExtra, now := mailUserFields(mailUserLine(email)); now != existing || nowDir != existingDir || nowExtra != existingExtra {
		mailUsersMu.Unlock()
		return nil, errors.New("the mailbox changed meanwhile; try again")
	}
	err = mailReplaceLineLocked(email, line)
	if err == nil {
		if derr := radicaleSet(email, davHash); derr != nil {
			groupware = "mailbox-ok-groupware-sync-failed: " + derr.Error()
			_ = radicaleSet(email, "")
		}
	}
	mailUsersMu.Unlock()
	if err != nil {
		return nil, err
	}
	if quota := intValue(payload, "quotaMb", 0); quota > 0 {
		_ = mailUpdateQuotaLine(email, quota)
	}
	if !isMailArchive(email) { // an archive takes no mail from Postfix
		if err := appendMailLine("/etc/postfix/otono-mailboxes", email+" "+domain+"/"+local+"/"); err != nil {
			return nil, err
		}
	}
	refreshCatchall() // before the reload: texthash maps are read at daemon start
	if err := mailReload(); err != nil {
		return nil, err
	}
	return map[string]any{"email": email, "maildir": maildir, "active": true, "groupware": groupware}, nil
}

// validMailAddress accepts local@domain made of characters that are safe in the Postfix maps.
func validMailAddress(value string) bool {
	parts := strings.SplitN(strings.ToLower(value), "@", 2)
	if len(parts) != 2 {
		return false
	}
	return mailLocalRE.MatchString(parts[0]) && domainRE.MatchString(parts[1])
}

// mailForwarder sets or removes one alias line (source to destination, or to several addresses with
// commas between them, as an import from cPanel has them). A destination
// "|/home/<user>/bin/script" is a pipe forwarder run as payload "user" (mail_pipe.go).
func mailForwarder(payload map[string]any) (map[string]any, error) {
	source := strings.ToLower(str(payload, "source"))
	destination := str(payload, "destination")
	remove, _ := payload["remove"].(bool)
	pipe, isPipe := strings.CutPrefix(destination, "|")
	invalid := func(address string) bool { return !validMailAddress(address) }
	if !validMailAddress(source) || (!remove && !isPipe && slices.ContainsFunc(strings.Split(destination, ","), invalid)) {
		return nil, errors.New("invalid forwarder address")
	}
	forwarderMu.Lock()
	defer forwarderMu.Unlock()
	defer func() { _ = prunePipes() }() // also after a failure: no orphan pipe alias
	if !remove && isPipe {
		alias, err := pipeSet(str(payload, "user"), pipe)
		if err != nil {
			return nil, err
		}
		destination = alias
	}
	path := "/etc/postfix/otono-aliases"
	text, err := readMailMap(path)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, source+" ") || line == source {
			continue
		}
		lines = append(lines, line)
	}
	if !remove {
		lines = append(lines, source+" "+destination)
	}
	sort.Strings(lines)
	if err := writeMailFile(path, strings.Join(lines, "\n")+"\n"); err != nil {
		return nil, err
	}
	// A domain forwarded here gains or loses this address.
	refreshCatchall()
	if _, err := refreshSuspendAliases(); err != nil { // a new forwarder of a suspended domain stays blocked
		return nil, err
	}
	if err := prunePipes(); err != nil { // the old pipe alias of this source, if any
		return nil, err
	}
	if err := mailReload(); err != nil {
		return nil, err
	}
	return map[string]any{"source": source, "destination": destination, "removed": remove}, nil
}

// mailSieve stores a mailbox's Sieve script and creates the folders its fileinto rules name.
func mailSieve(payload map[string]any) (map[string]any, error) {
	email := strings.ToLower(str(payload, "email"))
	script := str(payload, "script")
	if !validMailAddress(email) {
		return nil, errors.New("invalid mailbox email")
	}
	if len(script) > 256*1024 || strings.Contains(script, "\x00") {
		return nil, errors.New("invalid sieve script")
	}
	parts := strings.SplitN(email, "@", 2)
	dir := filepath.Join("/var/vmail", parts[1], parts[0], "sieve")
	_, uid, maildir, _, _ := mailUserFields(mailUserLine(email))
	if mailInHome(maildir) {
		// In the account home the user writes the script (mail_home.go).
		owner := mailOwnerFromLine(uid, maildir)
		if owner == nil {
			return nil, errors.New("mailbox owner not found")
		}
		dir = filepath.Join(maildir, "sieve")
		if err := mailHomeMkdir(owner, dir); err != nil {
			return nil, err
		}
		if err := userWrite(owner.user, filepath.Join(dir, "dovecot.sieve"), script, "0600"); err != nil {
			return nil, err
		}
	} else {
		if err := vmailDomainDir(parts[1]); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(dir, 0770); err != nil {
			return nil, err
		}
		_ = os.Chown(filepath.Dir(dir), 5000, 5000) // made just now by root
		if err := os.WriteFile(filepath.Join(dir, "dovecot.sieve"), []byte(script), 0660); err != nil {
			return nil, err
		}
		_ = exec.Command("chown", "-R", "vmail:vmail", dir).Run()
	}
	folderRE := regexp.MustCompile(`fileinto\s+"([^"]+)"`)
	for _, match := range folderRE.FindAllStringSubmatch(script, -1) {
		if len(match) == 2 && mailFolderRE.MatchString(match[1]) { // never an option of doveadm
			_ = exec.Command("doveadm", "mailbox", "create", "-u", email, match[1]).Run()
		}
	}
	if !mailInHome(maildir) {
		_ = exec.Command("chcon", "-R", "-t", "mail_spool_t", dir).Run()
	} // a home folder got its label from mailHomeMkdir
	if err := exec.Command("systemctl", "reload", "dovecot").Run(); err != nil {
		return nil, fmt.Errorf("dovecot reload: %w", err)
	}
	return map[string]any{"email": email, "scriptPath": filepath.Join(dir, "dovecot.sieve")}, nil
}

// mailSecurity sets a domain's own options (BoxTrapper). Greylisting, blocklists and the copy of
// all mail are server-wide: mail.smtpchecks (mail_smtpchecks.go).
func mailSecurity(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid mail domain")
	}
	boxtrapper, _ := payload["boxtrapper"].(bool)
	if err := setBoxtrapper(domain, boxtrapper); err != nil {
		return nil, err
	}
	_ = os.Remove("/etc/otono/mail/mailscanner.enabled") // the old hook is gone (mailscanner.go is the engine)
	return map[string]any{"domain": domain, "boxtrapper": boxtrapper}, nil
}

// upgradeFilterTransport rewrites the filter's pipe once on a server whose master.cf
// still has the argv without the client facts (client=..., see ensureBoxtrapperTransport),
// and only while Postfix hands mail to the filter: an administrator who turned the filter
// off keeps master.cf as it is.
func upgradeFilterTransport() {
	master, err := os.ReadFile("/etc/postfix/master.cf")
	if err != nil || !strings.Contains(string(master), "otono-boxtrapper unix") || strings.Contains(string(master), "client=${client_address}") {
		return
	}
	out, err := exec.Command("postconf", "-h", "content_filter").Output()
	if err != nil || strings.TrimSpace(string(out)) != "otono-boxtrapper" {
		return
	}
	if err := ensureBoxtrapperTransport(); err != nil {
		log.Printf("mail filter transport upgrade: %v", err)
	}
}
