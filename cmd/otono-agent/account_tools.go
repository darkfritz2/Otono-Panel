package main

// Account tools: PHP settings in .user.ini, disk and inode usage, site logs, and deleting
// a mail domain.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// userINIKeys are the php.ini directives a customer may set in a site's .user.ini.
// All are PHP_INI_PERDIR/ALL; security directives (open_basedir, disable_functions,
// auto_prepend_file, ...) are deliberately absent.
var userINIKeys = map[string]bool{
	"memory_limit": true, "upload_max_filesize": true, "post_max_size": true,
	"max_execution_time": true, "max_input_time": true, "max_input_vars": true,
	"display_errors": true, "log_errors": true, "date.timezone": true,
	"session.gc_maxlifetime": true, "short_open_tag": true, "output_buffering": true,
	"zlib.output_compression": true, "default_charset": true, "error_reporting": true,
}

// error_reporting is an expression of E_* constants or a number: E_ALL & ~E_NOTICE & ~E_DEPRECATED.
var userINIErrorRE = regexp.MustCompile(`^[A-Z_0-9 &|~^()]{1,120}$`)

// parensBalanced: an unbalanced error_reporting expression makes the whole .user.ini unparsable.
func parensBalanced(v string) bool {
	depth := 0
	for _, c := range v {
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

var userINIValueRE = regexp.MustCompile(`^[A-Za-z0-9_./+-]{1,64}$`)

// accountDir resolves rel inside the account home and refuses symlink escapes.
func accountDir(payload map[string]any, rel string) (home, abs string, uid, gid int, err error) {
	username := str(payload, "username")
	if !usernameRE.MatchString(username) {
		return "", "", -1, -1, errors.New("invalid account")
	}
	if home, err = cleanManagedHome(str(payload, "homeDir")); err != nil {
		return
	}
	// The home must be this user's: a stale payload must not run one account's command in
	// another's folder, or root's in any.
	if err = panelUserHome(username, home); err != nil {
		return "", "", -1, -1, err
	}
	rel = strings.Trim(strings.TrimSpace(rel), "/")
	if strings.Contains(rel, "..") || strings.ContainsAny(rel, "\r\n\x00") {
		return "", "", -1, -1, errors.New("invalid path")
	}
	abs = filepath.Join(home, filepath.Clean("/"+rel))
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", "", -1, -1, err
	}
	if real != home && !strings.HasPrefix(real, home+"/") {
		return "", "", -1, -1, errors.New("path escapes account home")
	}
	uid, gid = fileOwner(username)
	if uid < 0 {
		return "", "", -1, -1, errors.New("Linux account does not exist")
	}
	return home, real, uid, gid, nil
}

// phpUserINI reads the allowed keys of a site's .user.ini and, with settings in the
// payload, rewrites them. Lines for other keys are kept as they are.
func phpUserINI(payload map[string]any) (map[string]any, error) {
	_, dir, _, _, err := accountDir(payload, str(payload, "documentRoot"))
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, ".user.ini")
	// Read as the account user: a root read races with symlink swaps in a user-writable directory.
	raw, err := userRead(str(payload, "username"), path)
	if err != nil {
		return nil, err
	}
	current := map[string]string{}
	other := []string{}
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, found := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if found && userINIKeys[key] {
			current[key] = strings.Trim(strings.TrimSpace(value), `"`)
			continue
		}
		if strings.TrimSpace(line) != "" {
			other = append(other, line)
		}
	}
	settings, write := payload["settings"].(map[string]any)
	if !write {
		return map[string]any{"path": path, "settings": current, "defaults": userINIDefaults(payload)}, nil
	}
	for key, rawValue := range settings {
		if !userINIKeys[key] {
			return nil, fmt.Errorf("php.ini key %s is not allowed", key)
		}
		value := strings.TrimSpace(fmt.Sprint(rawValue))
		if value == "" {
			delete(current, key)
			continue
		}
		if key == "error_reporting" && (!userINIErrorRE.MatchString(value) || !parensBalanced(value)) || key != "error_reporting" && !userINIValueRE.MatchString(value) {
			return nil, fmt.Errorf("invalid value for %s", key)
		}
		current[key] = value
	}
	keys := make([]string, 0, len(current))
	for key := range current {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out strings.Builder
	for _, line := range other {
		out.WriteString(line + "\n")
	}
	for _, key := range keys {
		fmt.Fprintf(&out, "%s = %s\n", key, current[key])
	}
	// Write as the account user: a path swapped under us can then reach nothing the user could not already write.
	if err := userWrite(str(payload, "username"), path, out.String(), "644"); err != nil {
		return nil, err
	}
	return map[string]any{"path": path, "settings": current, "defaults": userINIDefaults(payload)}, nil
}

// userINIDefaultsPHP reads the values the site gets without a .user.ini, from the runtime's
// php.ini and php.d files (the CLI forces some keys, e.g. max_execution_time=0, so ini_get
// would lie); keys set nowhere get PHP's built-in default.
const userINIDefaultsPHP = `$c=[];foreach(array_filter(array_merge([php_ini_loaded_file()],array_map("trim",explode(",",(string)php_ini_scanned_files())))) as $f){$p=@parse_ini_file($f,false,INI_SCANNER_RAW);if(is_array($p)){$c=array_merge($c,$p);}}$cli=["max_execution_time"=>"30","max_input_time"=>"-1","display_errors"=>"1","output_buffering"=>"0"];$b=["display_errors","log_errors","short_open_tag","zlib.output_compression"];$o=[];foreach(array_slice($argv,1) as $k){$v=$c[$k]??$cli[$k]??ini_get($k);$v=trim((string)$v,"\" ");if(in_array($k,$b)){$f=filter_var($v,FILTER_VALIDATE_BOOLEAN,FILTER_NULL_ON_FAILURE);if($f!==null){$v=$f?"On":"Off";}}$o[$k]=$v;}echo json_encode($o);`

// userINIDefaults: the server-wide values for the site's PHP version, so the form starts filled in.
func userINIDefaults(payload map[string]any) map[string]string {
	out := map[string]string{}
	rt, err := phpRuntimeInstalled(str(payload, "version"), str(payload, "handler"))
	if err != nil || rt.CLI == "" {
		return out
	}
	keys := make([]string, 0, len(userINIKeys))
	for key := range userINIKeys {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	raw, err := runFor(15*time.Second, rt.CLI, append([]string{"-r", userINIDefaultsPHP, "--"}, keys...)...)
	if err != nil {
		return out
	}
	_ = json.Unmarshal([]byte(strings.TrimSpace(raw)), &out)
	return out
}

// accountInodes counts the files and folders in the home (the account home page's file count).
// du runs as the account user, like accountDiskUsage.
func accountInodes(payload map[string]any) (map[string]any, error) {
	home, _, _, _, err := accountDir(payload, "")
	if err != nil {
		return nil, err
	}
	// userRun: in the user's slice, and the whole scope is killed at the timeout.
	out, err := userRun(str(payload, "username"), home, 20*time.Second, "", nil, "/usr/bin/du", "--inodes", "-s", "-x", home)
	n, perr := strconv.ParseInt(strings.Fields(out + " x")[0], 10, 64)
	if perr != nil {
		return nil, fmt.Errorf("du failed: %v", err)
	}
	return map[string]any{"inodes": n}, nil
}

// accountDiskUsage reports the home's size, its 100 largest folders two levels deep, and
// the size of the account's mail domains and mailboxes.
func accountDiskUsage(payload map[string]any) (map[string]any, error) {
	home, _, _, _, err := accountDir(payload, "")
	if err != nil {
		return nil, err
	}
	// du runs as the account user so it reads only what the account can read, in its slice.
	// Sorted and cut there: the home's total is among the largest, and a home with a million
	// folders does not fill this process.
	buf := &cappedBuffer{limit: 1 << 20}
	err = userRunIO(str(payload, "username"), home, 50*time.Second, nil, nil, buf, io.Discard,
		"/bin/sh", "-c", `du -x -k --max-depth=2 "$1" | sort -rn | head -n 103`, "du", home)
	out := buf.String()
	if out == "" {
		return nil, fmt.Errorf("du failed: %v", err)
	}
	type entry struct {
		Path string `json:"path"`
		KB   int64  `json:"kb"`
	}
	entries := []entry{}
	var total int64
	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		size, path, found := strings.Cut(scanner.Text(), "\t")
		if !found {
			continue
		}
		kb, _ := strconv.ParseInt(size, 10, 64)
		if path == home {
			total = kb
			continue
		}
		entries = append(entries, entry{Path: strings.TrimPrefix(path, home+"/"), KB: kb})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].KB > entries[j].KB })
	if len(entries) > 100 {
		entries = entries[:100]
	}
	mail := map[string]int64{}
	mailboxes := map[string]int64{}
	if domains, ok := payload["mailDomains"].([]any); ok {
		for _, raw := range domains {
			domain := strings.ToLower(fmt.Sprint(raw))
			if !domainRE.MatchString(domain) {
				continue
			}
			// The sum of its mailboxes; those in the account home are also in the home's total.
			for box, kb := range mailboxUsage(domain) {
				mailboxes[box] = kb
				mail[domain] += kb
			}
		}
	}
	return map[string]any{"totalKb": total, "entries": entries, "mailKb": mail, "mailboxKb": mailboxes}, nil
}

// siteLog returns the last lines of a site's Apache access or error log.
func siteLog(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	kind := str(payload, "kind")
	if kind != "access" && kind != "error" {
		return nil, errors.New("log kind must be access or error")
	}
	lines := intValue(payload, "lines", 200)
	if lines < 1 || lines > 1000 {
		lines = 200
	}
	path := filepath.Join("/var/log/httpd", "otono-"+strings.ReplaceAll(domain, ".", "_")+"-"+kind+".log")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return map[string]any{"path": path, "lines": []string{}}, nil
	}
	out, err := exec.Command("tail", "-n", strconv.Itoa(lines), "--", path).Output()
	if err != nil {
		return nil, fmt.Errorf("read log: %w", err)
	}
	text := strings.TrimRight(string(out), "\n")
	result := []string{}
	if text != "" {
		result = strings.Split(text, "\n")
	}
	return map[string]any{"path": path, "lines": result}, nil
}

// mailDomainDelete removes a domain and every mailbox and alias on it from the
// Postfix/Dovecot maps. Mail data moves to /var/backups/otono instead of being deleted.
func mailDomainDelete(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid mail domain")
	}
	forwarderMu.Lock() // otono-aliases and the pipe forwarders (mail_pipe.go)
	defer forwarderMu.Unlock()
	suffix := "@" + domain
	onDomain := func(line string) bool {
		key := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == ':' })
		return len(key) > 0 && (key[0] == domain || strings.HasSuffix(key[0], suffix))
	}
	_ = os.Remove(filepath.Join(mailRoutingDir, domain))
	removeDomainLists(domain)
	unholdMailboxGone(suffix)
	dmarcForget(domain)
	mailArchiveForget(domain)
	radicaleDelete(suffix) // the domain's calendar logins and their calendars
	dropDomain := func() error {
		mailUsersMu.Lock()
		defer mailUsersMu.Unlock()
		mailMapMu.Lock()
		defer mailMapMu.Unlock()
		for _, path := range []string{"/etc/postfix/otono-domains", "/etc/postfix/otono-mailboxes", "/etc/postfix/otono-aliases", catchallPath, "/etc/dovecot/otono-users", relayDomainsPath} {
			raw, err := os.ReadFile(path)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return err
			}
			lines := []string{}
			for _, line := range strings.Split(string(raw), "\n") {
				if strings.TrimSpace(line) == "" || onDomain(line) {
					continue
				}
				lines = append(lines, line)
			}
			if err := writeMailFile(path, strings.Join(lines, "\n")+"\n"); err != nil {
				return err
			}
		}
		return nil
	}
	if err := dropDomain(); err != nil {
		return nil, err
	}
	if err := forgetDomainForwards(domain); err != nil {
		return nil, err
	}
	if _, err := refreshSuspendAliases(); err != nil { // the domain's identity lines go too
		return nil, err
	}
	if err := prunePipes(); err != nil { // the domain's pipe forwarders
		return nil, err
	}
	archived := ""
	if purge, _ := payload["purge"].(bool); purge {
		// A terminate: the account's final backup holds this mail. RemoveAll removes links,
		// never what they point to.
		if err := os.RemoveAll(filepath.Join("/var/vmail", domain)); err != nil {
			return nil, err
		}
	} else if _, err := os.Lstat(filepath.Join("/var/vmail", domain)); err == nil {
		_ = os.MkdirAll("/var/backups/otono", 0700)
		archived = filepath.Join("/var/backups/otono", fmt.Sprintf("vmail-%s-%d", domain, time.Now().Unix()))
		if err := os.Rename(filepath.Join("/var/vmail", domain), archived); err != nil {
			return nil, err
		}
	}
	// The domain's DKIM key and signing entries, and webmail sign-on secrets of its mailboxes.
	if fileExists("/etc/opendkim/KeyTable") {
		_ = os.RemoveAll(filepath.Join("/etc/opendkim/keys", domain))
		for _, path := range []string{"/etc/opendkim/KeyTable", "/etc/opendkim/SigningTable"} {
			text, err := readMailMap(path)
			if err != nil {
				return nil, err
			}
			lines := []string{}
			for _, line := range strings.Split(text, "\n") {
				f := strings.Fields(line)
				if len(f) == 0 || f[0] == "otono._domainkey."+domain || f[0] == "*@"+domain {
					continue
				}
				lines = append(lines, line)
			}
			if err := writeFileAtomic(path, []byte(strings.Join(lines, "\n")+"\n"), 0644); err != nil {
				return nil, err // it holds every domain's entries
			}
		}
		_ = exec.Command("systemctl", "try-reload-or-restart", "opendkim").Run()
	}
	mailSSOPrune()
	_ = exec.Command("doveadm", "reload").Run()
	if err := mailReload(); err != nil {
		return nil, err
	}
	// Postfix no longer takes mail for it: its filtering policy, quarantine and log go too.
	mailScanForgetDomain(domain)
	if err := setBoxtrapper(domain, false); err != nil { // a domain of this name added later starts without it
		log.Printf("mail domain %s: boxtrapper stays on: %v", domain, err)
	}
	return map[string]any{"domain": domain, "deleted": true, "archivedTo": archived}, nil
}
