package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Phase 2 account tools: .htaccess managers, SSH keys, default (catch-all) address,
// mail submission ports and mail client autoconfig.
//
// Files inside account homes are read and written as the account user (runuser), so a
// symlink planted by the customer can only reach what the customer could already touch.

const userFileLimit = 1 << 20

// userRead reads at most 1 MiB with a timeout, so a symlink to /dev/zero or a FIFO
// planted by the customer cannot exhaust or hang the root agent.
func userRead(user, path string) ([]byte, error) {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "runuser", "-u", user, "--", "head", "-c", strconv.Itoa(userFileLimit+1), "--", path).Output()
	if err != nil {
		return nil, fmt.Errorf("cannot read %s", filepath.Base(path))
	}
	if len(out) > userFileLimit {
		return nil, fmt.Errorf("%s is larger than 1 MiB", filepath.Base(path))
	}
	return out, nil
}

// userWrite writes a sibling temp file as the user and renames it into place, so a
// full disk or quota leaves the old file intact instead of a truncated one.
func userWrite(user, path, content, mode string) error {
	temp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".otono-tmp")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "runuser", "-u", user, "--", "tee", "--", temp)
	cmd.Stdin = strings.NewReader(content)
	var stderr strings.Builder
	cmd.Stderr = &stderr // stdout (the content) is discarded
	if err := cmd.Run(); err != nil {
		_ = exec.Command("runuser", "-u", user, "--", "rm", "-f", "--", temp).Run()
		return fmt.Errorf("write %s: %s", filepath.Base(path), strings.TrimSpace(stderr.String()))
	}
	// The web server must read .htaccess/.user.ini, so the mode is set explicitly (the user's umask may be 077).
	if out, err := exec.CommandContext(ctx, "runuser", "-u", user, "--", "chmod", mode, "--", temp).CombinedOutput(); err != nil {
		return fmt.Errorf("chmod %s: %s", filepath.Base(path), strings.TrimSpace(string(out)))
	}
	if out, err := exec.CommandContext(ctx, "runuser", "-u", user, "--", "mv", "-f", "-T", "--", temp, path).CombinedOutput(); err != nil {
		return fmt.Errorf("write %s: %s", filepath.Base(path), strings.TrimSpace(string(out)))
	}
	return nil
}

// ---- .htaccess managers -------------------------------------------------------

var (
	htExtRE      = regexp.MustCompile(`^[a-z0-9]{1,10}$`)
	htErrPathRE  = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,200}$`)
	htMimeTypeRE = regexp.MustCompile(`^[a-z]+/[a-z0-9.+-]{1,80}$`)
	htErrorCodes = map[string]bool{"400": true, "401": true, "403": true, "404": true, "500": true, "502": true, "503": true}
	htKinds      = map[string]bool{"hotlink": true, "errorpages": true, "indexes": true, "mime": true}
)

const htSettingsPrefix = "# otono-settings: "

// htMarkers returns the comment lines that open and close one tool's block in .htaccess.
func htMarkers(kind string) (string, string) {
	name := strings.ToUpper(kind)
	return "# BEGIN OTONO " + name, "# END OTONO " + name
}

// asList returns value as a JSON array, or nil.
func asList(value any) []any {
	if list, ok := value.([]any); ok {
		return list
	}
	return nil
}

// renderHtaccess turns validated structured settings into directives. Customers never
// send raw directive text.
func renderHtaccess(kind string, settings map[string]any) ([]string, map[string]any, error) {
	clean := map[string]any{}
	lines := []string{}
	switch kind {
	case "hotlink":
		enabled, _ := settings["enabled"].(bool)
		domains := []string{}
		for _, raw := range asList(settings["allowed"]) {
			d := strings.ToLower(strings.TrimSpace(fmt.Sprint(raw)))
			if d == "" {
				continue
			}
			if !domainRE.MatchString(d) {
				return nil, nil, fmt.Errorf("invalid allowed domain %q", d)
			}
			domains = append(domains, d)
		}
		exts := []string{}
		for _, raw := range asList(settings["extensions"]) {
			e := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(fmt.Sprint(raw)), "."))
			if e == "" {
				continue
			}
			if !htExtRE.MatchString(e) {
				return nil, nil, fmt.Errorf("invalid extension %q", e)
			}
			exts = append(exts, e)
		}
		if len(exts) == 0 {
			exts = []string{"jpg", "jpeg", "gif", "png", "webp", "bmp"}
		}
		clean["enabled"], clean["allowed"], clean["extensions"] = enabled, domains, exts
		if !enabled {
			return nil, clean, nil
		}
		if len(domains) == 0 {
			return nil, nil, errors.New("hotlink protection needs at least one allowed domain")
		}
		lines = append(lines, "<IfModule mod_rewrite.c>", "RewriteEngine On", "RewriteCond %{HTTP_REFERER} !^$")
		for _, d := range domains {
			lines = append(lines, `RewriteCond %{HTTP_REFERER} !^https?://([a-z0-9-]+\.)*`+strings.ReplaceAll(d, ".", `\.`)+`(:[0-9]+)?(/|$) [NC]`)
		}
		lines = append(lines, `RewriteRule \.(`+strings.Join(exts, "|")+`)$ - [F,NC]`, "</IfModule>")
	case "errorpages":
		pages := map[string]string{}
		raw, _ := settings["pages"].(map[string]any)
		codes := []string{}
		for code, value := range raw {
			p := strings.TrimSpace(fmt.Sprint(value))
			if p == "" {
				continue
			}
			if !htErrorCodes[code] {
				return nil, nil, fmt.Errorf("unsupported error code %s", code)
			}
			if !htErrPathRE.MatchString(p) || strings.Contains(p, "..") {
				return nil, nil, fmt.Errorf("invalid page path for %s", code)
			}
			pages[code] = p
			codes = append(codes, code)
		}
		sort.Strings(codes)
		for _, code := range codes {
			lines = append(lines, "ErrorDocument "+code+" "+pages[code])
		}
		clean["pages"] = pages
	case "indexes":
		mode, _ := settings["mode"].(string)
		switch mode {
		case "default", "":
			mode = "default"
		case "none":
			lines = append(lines, "Options -Indexes")
		case "list":
			lines = append(lines, "Options +Indexes", "IndexOptions FancyIndexing NameWidth=*")
		case "names":
			lines = append(lines, "Options +Indexes", "IndexOptions -FancyIndexing")
		default:
			return nil, nil, errors.New("mode must be default, none, list or names")
		}
		clean["mode"] = mode
	case "mime":
		types := []map[string]string{}
		for _, raw := range asList(settings["types"]) {
			entry, _ := raw.(map[string]any)
			t := strings.ToLower(strings.TrimSpace(fmt.Sprint(entry["type"])))
			exts := []string{}
			for _, e := range strings.Fields(strings.ReplaceAll(fmt.Sprint(entry["extensions"]), ",", " ")) {
				e = strings.ToLower(strings.TrimPrefix(e, "."))
				if !htExtRE.MatchString(e) {
					return nil, nil, fmt.Errorf("invalid extension %q", e)
				}
				// A type for .php can make LiteSpeed show the source, passwords included.
				if webPHPExtRE.MatchString(e) {
					return nil, nil, fmt.Errorf("the .%s extension runs PHP and cannot be remapped", e)
				}
				exts = append(exts, "."+e)
			}
			if !htMimeTypeRE.MatchString(t) || len(exts) == 0 {
				return nil, nil, fmt.Errorf("invalid MIME type entry %q", t)
			}
			lines = append(lines, "AddType "+t+" "+strings.Join(exts, " "))
			types = append(types, map[string]string{"type": t, "extensions": strings.Join(exts, " ")})
		}
		clean["types"] = types
	}
	return lines, clean, nil
}

// siteHtaccess reads or replaces one Otono-managed block in a directory's .htaccess.
func siteHtaccess(payload map[string]any) (map[string]any, error) {
	kind := str(payload, "kind")
	if !htKinds[kind] {
		return nil, errors.New("unknown .htaccess tool")
	}
	rel := strings.Trim(str(payload, "documentRoot"), "/")
	if sub := strings.Trim(str(payload, "subdir"), "/"); sub != "" {
		rel += "/" + sub
	}
	_, dir, _, _, err := accountDir(payload, rel)
	if err != nil {
		return nil, err
	}
	user := str(payload, "username")
	path := filepath.Join(dir, ".htaccess")
	begin, end := htMarkers(kind)
	raw, err := userRead(user, path)
	if err != nil {
		return nil, err
	}
	kept, current := []string{}, map[string]any{}
	inside := false
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t == begin {
			inside = true
			continue
		}
		if t == end {
			inside = false
			continue
		}
		if inside {
			if strings.HasPrefix(t, htSettingsPrefix) {
				_ = json.Unmarshal([]byte(strings.TrimPrefix(t, htSettingsPrefix)), &current)
			}
			continue
		}
		kept = append(kept, line)
	}
	settings, write := payload["settings"].(map[string]any)
	if !write {
		return map[string]any{"path": path, "settings": current}, nil
	}
	lines, clean, err := renderHtaccess(kind, settings)
	if err != nil {
		return nil, err
	}
	body := strings.TrimRight(strings.Join(kept, "\n"), "\n")
	if len(lines) > 0 {
		encoded, _ := json.Marshal(clean)
		block := append([]string{begin, htSettingsPrefix + string(encoded)}, lines...)
		block = append(block, end)
		if body != "" {
			body += "\n"
		}
		body += strings.Join(block, "\n")
	}
	if body == "" && raw == nil {
		return map[string]any{"path": path, "settings": clean}, nil
	}
	if err := userWrite(user, path, body+"\n", "644"); err != nil {
		return nil, err
	}
	return map[string]any{"path": path, "settings": clean}, nil
}

// ---- SSH keys ------------------------------------------------------------------

var sshKeyTypes = map[string]bool{
	"ssh-ed25519": true, "ssh-rsa": true, "ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true,
	"ecdsa-sha2-nistp521": true, "sk-ssh-ed25519@openssh.com": true, "sk-ecdsa-sha2-nistp256@openssh.com": true,
}
var sshCommentRE = regexp.MustCompile(`^[A-Za-z0-9@._+-]{0,64}$`)

// sshKey is one authorized key without options.
type sshKey struct{ Type, Data, Comment, Fingerprint string }

// parseSSHKey accepts only "type base64 [comment]": option prefixes such as
// command= or from= are refused.
func parseSSHKey(line string) (sshKey, error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 || len(fields) > 3 || !sshKeyTypes[fields[0]] {
		return sshKey{}, errors.New("key must be: <type> <base64> [comment]")
	}
	key := sshKey{Type: fields[0], Data: fields[1]}
	if len(fields) == 3 {
		key.Comment = fields[2]
	}
	if !sshCommentRE.MatchString(key.Comment) {
		return sshKey{}, errors.New("invalid key comment")
	}
	cmd := exec.Command("ssh-keygen", "-l", "-E", "sha256", "-f", "/dev/stdin")
	cmd.Stdin = strings.NewReader(key.Type + " " + key.Data + "\n")
	out, err := cmd.Output()
	if err != nil {
		return sshKey{}, errors.New("not a valid public key")
	}
	if parts := strings.Fields(string(out)); len(parts) > 1 {
		key.Fingerprint = parts[1]
	}
	return key, nil
}

// sshKeys lists, adds or deletes keys in ~/.ssh/authorized_keys. Lines it cannot parse
// (keys with options) are kept as they are.
func sshKeys(payload map[string]any) (map[string]any, error) {
	home, _, _, _, err := accountDir(payload, "")
	if err != nil {
		return nil, err
	}
	user := str(payload, "username")
	dir := filepath.Join(home, ".ssh")
	path := filepath.Join(dir, "authorized_keys")
	raw, err := userRead(user, path)
	if err != nil {
		return nil, err
	}
	keys, others := []sshKey{}, []string{}
	for i, line := range strings.Split(string(raw), "\n") {
		if i >= 500 {
			return nil, errors.New("authorized_keys has more than 500 lines; edit it over SSH")
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		if key, err := parseSSHKey(line); err == nil {
			keys = append(keys, key)
		} else {
			others = append(others, line)
		}
	}
	action := str(payload, "action")
	switch action {
	case "", "list":
	case "add":
		key, err := parseSSHKey(str(payload, "key"))
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			if k.Fingerprint == key.Fingerprint {
				return nil, errors.New("key already authorized")
			}
		}
		keys = append(keys, key)
	case "delete":
		fp := str(payload, "fingerprint")
		next := []sshKey{}
		for _, k := range keys {
			if k.Fingerprint != fp {
				next = append(next, k)
			}
		}
		if len(next) == len(keys) {
			return nil, errors.New("key not found")
		}
		keys = next
	default:
		return nil, errors.New("action must be list, add or delete")
	}
	if action == "add" || action == "delete" {
		if out, err := exec.Command("runuser", "-u", user, "--", "mkdir", "-p", "-m", "0700", "--", dir).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("mkdir .ssh: %s", strings.TrimSpace(string(out)))
		}
		lines := append([]string{}, others...) // keep lines we do not manage (keys with options added over SSH)
		for _, k := range keys {
			lines = append(lines, strings.TrimSpace(k.Type+" "+k.Data+" "+k.Comment))
		}
		if err := userWrite(user, path, strings.Join(lines, "\n")+"\n", "600"); err != nil {
			return nil, err
		}
	}
	items := []map[string]any{}
	for _, k := range keys {
		items = append(items, map[string]any{"type": k.Type, "comment": k.Comment, "fingerprint": k.Fingerprint})
	}
	return map[string]any{"items": items, "unmanaged": len(others)}, nil
}

// ---- default (catch-all) address -------------------------------------------------

const catchallPath = "/etc/postfix/otono-catchall"

// mailCatchall sets or clears "@domain -> destination". Postfix tries the full address
// in every alias table before "@domain", so each mailbox of a catch-all domain also gets
// an identity line; otherwise the catch-all would swallow mail for real mailboxes.
func mailCatchall(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid mail domain")
	}
	if get, _ := payload["get"].(bool); get {
		targets, err := catchallTargets()
		if err != nil {
			return nil, err
		}
		return map[string]any{"domain": domain, "destination": targets[domain]}, nil
	}
	dest := strings.ToLower(strings.TrimSpace(str(payload, "destination")))
	if dest != "" && !validMailAddress(dest) {
		return nil, errors.New("invalid destination address")
	}
	if err := updateCatchall(func(st catchallState) error {
		if dest == "" {
			delete(st.targets, domain)
		} else {
			st.targets[domain] = dest
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := mailReload(); err != nil {
		return nil, err
	}
	return map[string]any{"domain": domain, "destination": dest}, nil
}

// catchallTargets reads the catch-all file: domain to destination, parked ones included.
func catchallTargets() (map[string]string, error) {
	text, err := readMailMap(catchallPath)
	if err != nil {
		return nil, err
	}
	return parseCatchall(text).targets, nil
}

// updateCatchall applies change to the catch-alls and domain forwards and writes the file again
// with the lines made from them (catchallText, mail_domain_forward.go). With an error from
// change, or when the change makes mail go round in a circle, nothing is written.
func updateCatchall(change func(st catchallState) error) error {
	mailMapMu.Lock()
	defer mailMapMu.Unlock()
	old, err := readMailMap(catchallPath)
	if err != nil {
		return err
	}
	st := parseCatchall(old)
	before := len(st.targets) + len(st.forwards)
	// Without the mailboxes the catch-all would take the mail of every real mailbox.
	boxes, err := readMailMap("/etc/postfix/otono-mailboxes")
	if err != nil {
		return err
	}
	aliases, err := readMailMap("/etc/postfix/otono-aliases")
	if err != nil {
		return err
	}
	local := func(domain string) bool { return mailRoutingMode(domain) == "local" }
	_, circlesBefore := catchallText(st, boxes, aliases, local)
	if err := change(st); err != nil {
		return err
	}
	if before == 0 && len(st.targets)+len(st.forwards) == 0 {
		return nil
	}
	text, circles := catchallText(st, boxes, aliases, local)
	// By name: a change may open one circle and close another.
	if slices.ContainsFunc(circles, func(c string) bool { return !slices.Contains(circlesBefore, c) }) {
		return errors.New("this would send the mail round in a circle: " + strings.Join(circles, ", "))
	}
	if err := writeMailFile(catchallPath, text); err != nil {
		return err
	}
	_, err = refreshSuspendAliases() // a suspended domain's new catch-all stays blocked
	return err
}

// refreshCatchall re-derives the lines after mailboxes, lists or forwarders change.
func refreshCatchall() {
	if err := updateCatchall(func(catchallState) error { return nil }); err != nil {
		log.Printf("catch-all: %v", err)
	}
}

// ---- submission ports and client autoconfig ------------------------------------

const submissionBegin = "# BEGIN OTONO SUBMISSION"
const submissionEnd = "# END OTONO SUBMISSION"

// ensureSubmission adds 587 (STARTTLS) and 465 (implicit TLS) with TLS-only SASL
// login. Called only when mail TLS is configured.
func ensureSubmission() error {
	masterCfMu.Lock()
	defer masterCfMu.Unlock() // ensureBoxtrapperTransport writes the same file
	raw, err := os.ReadFile("/etc/postfix/master.cf")
	if err != nil {
		return err
	}
	kept, current, inside := []string{}, []string{}, false
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t == submissionBegin {
			inside = true
			continue
		}
		if t == submissionEnd {
			inside = false
			continue
		}
		if inside {
			current = append(current, line)
		} else {
			kept = append(kept, line)
		}
	}
	opts := "  -o smtpd_sasl_auth_enable=yes\n  -o smtpd_tls_auth_only=yes\n  -o smtpd_client_restrictions=permit_sasl_authenticated,reject\n  -o smtpd_recipient_restrictions=permit_sasl_authenticated,reject\n"
	block := submissionBegin + "\n" +
		"submission inet n - n - - smtpd\n  -o syslog_name=postfix/submission\n  -o smtpd_tls_security_level=encrypt\n" + opts +
		"smtps inet n - n - - smtpd\n  -o syslog_name=postfix/smtps\n  -o smtpd_tls_wrappermode=yes\n" + opts +
		submissionEnd + "\n"
	if submissionBegin+"\n"+strings.Join(current, "\n")+"\n"+submissionEnd+"\n" == block {
		return nil
	}
	updated := strings.TrimRight(strings.Join(kept, "\n"), "\n") + "\n\n" + block
	if err := writeFileAtomic("/etc/postfix/master.cf", []byte(updated), 0644); err != nil {
		return err
	}
	if out, err := exec.Command("postfix", "check").CombinedOutput(); err != nil {
		_ = writeFileAtomic("/etc/postfix/master.cf", raw, 0644)
		return fmt.Errorf("postfix check: %s", strings.TrimSpace(string(out)))
	}
	for _, port := range []string{"587/tcp", "465/tcp", "993/tcp"} {
		_ = firewallOpen(port, true)
	}
	return nil
}

// mailPanelFile holds the address of the panel's account port, "https://<host>:<port>", where
// mail programs get their settings. The panel sends it (mail.autoconfig); no file: not known.
var mailPanelFile = "/etc/otono/mail-panel"

var mailPanelRE = regexp.MustCompile(`^https://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]:[0-9]{1,5}$`)

func mailPanelURL() string {
	raw, _ := os.ReadFile(mailPanelFile)
	if u := strings.TrimSpace(string(raw)); mailPanelRE.MatchString(u) {
		return u
	}
	return ""
}

// mailSetupScript answers mail programs on a server without the panel, also while the panel is
// down. It lies in a folder the open_basedir of the tools' PHP allows (hardenWWWDirs).
var mailSetupScript = "/usr/share/php/otono-mail/setup.php"

// mailSetupPHP gives the same answers as mailAutoconfig and mailAutodiscover (internal/api). It
// does not check that the domain has mail here: only names of this server's zones lead to it, and
// so it tells nobody which domains and mailboxes exist.
const mailSetupPHP = `<?php
// Otono Panel: settings for mail programs (generated; edits are overwritten).
$host = '{HOST}';
$outlook = stripos($_SERVER['REQUEST_URI'] ?? '', '/autodiscover/') !== false;
if ($outlook) {
    $body = (string) file_get_contents('php://input', false, null, 0, 16384);
    $user = preg_match('~<(?:\w+:)?EMailAddress>\s*([^<>\s]+)\s*</~i', $body, $m) ? $m[1] : '';
} else {
    $user = $_GET['emailaddress'] ?? '%EMAILADDRESS%'; // the mail program fills this in itself
}
$user = is_string($user) ? strtolower(trim($user)) : '';
if ($user === '%emailaddress%') {
    [$user, $domain] = ['%EMAILADDRESS%', $host];
} elseif (preg_match('/^[^@\s<>&"\']{1,64}@((?:[a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63})$/D', $user, $m)) {
    $domain = $m[1];
} else {
    http_response_code(404);
    exit;
}
header('Content-Type: application/xml; charset=utf-8');
echo '<?xml version="1.0" encoding="UTF-8"?>', "\n";
if ($outlook) {
    $part = fn($type, $port) => "<Protocol><Type>$type</Type><Server>$host</Server><Port>$port</Port><LoginName>$user</LoginName><SPA>off</SPA><SSL>on</SSL><AuthRequired>on</AuthRequired></Protocol>";
    echo '<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006"><Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a"><Account><AccountType>email</AccountType><Action>settings</Action>', $part('IMAP', 993), $part('SMTP', 465), "</Account></Response></Autodiscover>\n";
    exit;
}
$part = fn($tag, $type, $port, $socket) => "<$tag type=\"$type\"><hostname>$host</hostname><port>$port</port><socketType>$socket</socketType><authentication>password-cleartext</authentication><username>$user</username></$tag>";
echo "<clientConfig version=\"1.1\"><emailProvider id=\"$domain\"><domain>$domain</domain><displayName>$domain</displayName>", $part('incomingServer', 'imap', 993, 'SSL'), $part('outgoingServer', 'smtp', 465, 'SSL'), $part('outgoingServer', 'smtp', 587, 'STARTTLS'), "</emailProvider></clientConfig>\n";
`

// mailSetupHost is the name mail programs of this server's domains connect to: one its mail
// certificate has, "" without a certificate (only the ports with TLS are given out).
func mailSetupHost() string {
	status, _ := mailTLSStatus()
	primary, _ := status["main"].(map[string]any)
	host, _ := status["hostname"].(string)
	if covers, _ := primary["coversHostname"].(bool); !covers {
		host = ""
		if names, _ := primary["names"].([]string); len(names) > 0 {
			host = names[0]
		}
	}
	if host = strings.ToLower(host); !publicHostname(host) {
		return ""
	}
	return host
}

// ensureMailSetup keeps mailSetupScript and the web server's hosts that name it in step with the
// mail certificate, on servers without the panel. The caller holds webStackMu for reading.
func ensureMailSetup() error {
	if !isNode() {
		return nil
	}
	want := ""
	if host := mailSetupHost(); host != "" {
		want = strings.Replace(mailSetupPHP, "{HOST}", host, 1)
	}
	old, err := os.ReadFile(mailSetupScript)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	err = nil
	dir := filepath.Dir(mailSetupScript)
	if want == "" {
		err = os.RemoveAll(dir)
	} else if string(old) != want {
		if err = os.MkdirAll(dir, 0755); err == nil {
			_ = os.Chmod(filepath.Dir(dir), 0755) // whatever the umask is: apache reads it
			_ = os.Chmod(dir, 0755)
			err = writeFileAtomic(mailSetupScript, []byte(want), 0644)
		}
	}
	if err != nil {
		return err
	}
	// Also with the script unchanged: a config test or reload that failed is tried again. Nothing
	// is written or reloaded when the hosts are right.
	if currentStack() == "nginx_apache" { // Apache's catch-all, before NGINX sends requests to it
		if err := ensureApacheACME(); err != nil {
			return err
		}
	}
	return ensureHostnameCheck()
}

// apacheMailPanel answers mail programs that ask autoconfig.<domain> or autodiscover.<domain>
// (names no site has) with mailSetupScript, or without it sends them on to the panel, which
// knows every server's mailboxes. The query is kept.
func apacheMailPanel() string {
	if fileExists(mailSetupScript) {
		return "    AliasMatch ^/mail/config-v1\\.1\\.xml$ " + mailSetupScript + "\n" +
			"    AliasMatch (?i)^/autodiscover/autodiscover\\.xml$ " + mailSetupScript + "\n" +
			"    <Directory " + filepath.Dir(mailSetupScript) + "/>\n        Require all granted\n    </Directory>\n"
	}
	panel := mailPanelURL()
	if panel == "" {
		return ""
	}
	return "    RedirectMatch 302 ^/mail/config-v1\\.1\\.xml$ " + panel + "/mail/config-v1.1.xml\n" +
		"    RedirectMatch 302 (?i)^/autodiscover/autodiscover\\.xml$ " + panel + "/autodiscover/autodiscover.xml\n"
}

// mailAutoconfig is the op mail.autoconfig: it stores the panel's address and brings the
// server-wide host up to date.
func mailAutoconfig(payload map[string]any) (map[string]any, error) {
	panel := strings.ToLower(strings.TrimSpace(str(payload, "url")))
	if panel != "" && !mailPanelRE.MatchString(panel) {
		return nil, errors.New("invalid panel address")
	}
	if panel != mailPanelURL() {
		if err := writeFileAtomic(mailPanelFile, []byte(panel+"\n"), 0644); err != nil {
			return nil, err
		}
	}
	if err := ensureMailSetup(); err != nil {
		log.Printf("mail program setup: %v", err)
	}
	return map[string]any{"url": panel}, ensureHostnameCheck()
}

const autoconfigConf = "/etc/nginx/conf.d/otono-autoconfig.conf"

// ensureAutoconfig routes autoconfig.<domain> and autodiscover.<domain> to the
// panel's public XML endpoints so mail clients can find the server settings.
func ensureAutoconfig(panelPort int) error {
	if !nginxFront() {
		return nil
	} // needs NGINX's proxy; Apache has no HTTP proxy module loaded
	// nginx picks server blocks per listen address. Sites listen on "80" (apacheBoundRE in
	// webstack.go); a config an older build bound to an address (127.0.0.1:80) is copied
	// here too until unbindNginxSites rewrites it, or this block would never see its traffic.
	listens := map[string]bool{"80": true}
	confs, _ := filepath.Glob("/etc/nginx/conf.d/otono-*.conf")
	for _, path := range confs {
		if path == autoconfigConf {
			continue
		}
		raw, _ := os.ReadFile(path)
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(strings.TrimSuffix(strings.TrimSpace(line), ";"))
			if len(f) == 2 && f[0] == "listen" && strings.HasSuffix(f[1], ":80") {
				listens[f[1]] = true
			}
		}
	}
	// The mail hostname answers here too, when it is a public name and no site has it, unless
	// the default servers (nginxStackConf) hand it to Apache's catch-all, as on the Apache stack.
	hostName := ""
	if h := mailHostname(); publicHostname(h) && !siteHasName(h) && !fileExists(nginxStackConf) {
		hostName = " " + h
	}
	// These names used to reach the default server: keep its phpMyAdmin path, from Apache's
	// catch-all on 127.0.0.1:8008 (a name no site has).
	pma := ""
	if fileExists(nginxStackConf) || fileExists("/etc/nginx/conf.d/phpmyadmin.conf") {
		pma = "    location = /phpmyadmin { return 301 /phpmyadmin/; }\n    location /phpmyadmin/ { proxy_pass http://127.0.0.1:8008; proxy_set_header Host " + nginxCatchAllName + "; proxy_set_header X-Forwarded-Host $host; proxy_set_header Forwarded \"\"; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $remote_addr; proxy_set_header X-Forwarded-Proto $scheme; proxy_redirect http://" + nginxCatchAllName + ":8008/ /; proxy_redirect http://" + nginxCatchAllName + "/ /; }\n"
	}
	// The panel answers HTTPS unless OTONO_TLS=0; NGINX does not check the loopback certificate.
	panel := fmt.Sprintf("%s://127.0.0.1:%d", panelSchemeEnv(), panelPort)
	config, discover := "proxy_pass "+panel+"; proxy_set_header Host $host;", "rewrite ^ /autodiscover/autodiscover.xml break; proxy_pass "+panel+"; proxy_set_header Host $host;"
	if isNode() { // no panel here: it is another server's
		config, discover = "return 404;", "return 404;"
		if panel := mailPanelURL(); panel != "" {
			config, discover = "return 302 "+panel+"/mail/config-v1.1.xml$is_args$args;", "return 302 "+panel+"/autodiscover/autodiscover.xml;"
		}
		if fileExists(mailSetupScript) && fileExists(nginxStackConf) { // Apache's catch-all answers (apacheMailPanel)
			config = "proxy_pass http://127.0.0.1:8008; proxy_set_header Host " + nginxCatchAllName + "; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $remote_addr;"
			discover = config
		}
	}
	addrs := make([]string, 0, len(listens))
	for addr := range listens {
		addrs = append(addrs, "    listen "+addr+";")
	}
	sort.Strings(addrs)
	// The two endpoints are public and answer whether a domain has mail here, one database
	// query each: a per-client rate limit keeps that from being a cheap probe or flood.
	conf := fmt.Sprintf(`limit_req_zone $binary_remote_addr zone=otono_autoconfig:1m rate=5r/s;
server {
%s
    server_name ~^(autoconfig|autodiscover)\.;
    location = /mail/config-v1.1.xml { limit_req zone=otono_autoconfig burst=20 nodelay; %s }
    location ~* ^/autodiscover/autodiscover\.xml$ { limit_req zone=otono_autoconfig burst=20 nodelay; %s }
    location / { return 404; }
}
server {
%s
    server_name ~^mail\.%s;
    # Certificate checks for mail.<domain> and the mail hostname (mail_tls.go); nothing else is served.
    location /.well-known/acme-challenge/ { root %s; }
%s    location / { return 404; }
}
`, strings.Join(addrs, "\n"), config, discover, strings.Join(addrs, "\n"), hostName, acmeRoot, pma)
	old, oldErr := os.ReadFile(autoconfigConf)
	if oldErr == nil && string(old) == conf {
		return nil
	}
	if err := writeFileSynced(autoconfigConf, []byte(conf), 0644); err != nil {
		return err
	}
	if out, err := exec.Command("nginx", "-t").CombinedOutput(); err != nil {
		restoreFile(autoconfigConf, old, oldErr, 0644)
		return fmt.Errorf("nginx test: %s", strings.TrimSpace(string(out)))
	}
	if err := reloadNginx(); err != nil {
		restoreFile(autoconfigConf, old, oldErr, 0644)
		_ = reloadNginx()
		return err
	}
	return nil
}

// restoreFile puts back what path held before a refused change: old, or no file when reading
// it had failed (readErr).
func restoreFile(path string, old []byte, readErr error, mode os.FileMode) {
	if readErr != nil {
		_ = os.Remove(path)
		return
	}
	_ = os.WriteFile(path, old, mode)
}

// ---- mail disk usage per mailbox ----------------------------------------------

// mailboxUsage returns the disk use in KiB of each mailbox of a domain, wherever its maildir
// is (/var/vmail or the account home, as otono-users says). du -P never follows a link.
func mailboxUsage(domain string) map[string]int64 {
	usage := map[string]int64{}
	raw, _ := os.ReadFile(dovecotUsersFile)
	for _, line := range strings.Split(string(raw), "\n") {
		email, _, _ := strings.Cut(line, ":")
		if !strings.HasSuffix(email, "@"+domain) {
			continue
		}
		_, _, maildir, _, ok := mailUserFields(line)
		if !ok || !filepath.IsAbs(maildir) {
			continue
		}
		out, err := outFor(30*time.Second, "du", "-s", "-k", "-x", "-P", "--", maildir)
		if err != nil {
			continue
		}
		if f := strings.Fields(string(out)); len(f) > 0 {
			kb, _ := strconv.ParseInt(f[0], 10, 64)
			usage[email] = kb
		}
	}
	return usage
}

// reloadNginx reloads nginx and checks that it took effect. Some changes (such as a
// proxy_cache_path zone moving to a new directory) pass `nginx -t` but are rejected by
// the running master; that only shows in error.log, and every later reload then fails
// silently too. In that case fall back to a restart.
func reloadNginx() error {
	if !nginxFront() || webStackSwitching.Load() {
		return nil
	} // NGINX is not in use, or the switch starts it
	const errLog = "/var/log/nginx/error.log"
	before := int64(0)
	if info, err := os.Stat(errLog); err == nil {
		before = info.Size()
	}
	if err := exec.Command("systemctl", "reload", "nginx").Run(); err != nil {
		return err
	}
	time.Sleep(time.Second)
	f, err := os.Open(errLog)
	if err != nil {
		return nil
	}
	defer f.Close()
	if _, err := f.Seek(before, io.SeekStart); err != nil {
		return nil
	}
	tail, _ := io.ReadAll(io.LimitReader(f, 1<<20))
	if strings.Contains(string(tail), "[emerg]") {
		return exec.Command("systemctl", "restart", "nginx").Run()
	}
	return nil
}
