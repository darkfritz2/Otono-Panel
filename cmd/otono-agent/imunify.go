package main

// Our side of the stand-alone ("generic panel") interface of Imunify, a third-party security
// product an administrator may install beside the panel (docs/IMUNIFY.md). The panel neither
// ships nor downloads it: imunify.setup prepares the server before the vendor's installer runs:
//
//   - integration.conf, and scripts that print who has which account and site. The scripts
//     only print files written by imunify.sync, so they need no database and no password;
//   - the folder for its web page, with a PHP-FPM pool and a user of its own: the vendor's PHP
//     does not run beside webmail and phpMyAdmin, and it asks for a user that is not root;
//   - a PAM service that refuses everybody. The product's page has a sign-in form that checks
//     passwords, root's too, with PAM; on the web that would be a place to guess root's
//     password. The only way in is a token the panel asks for (imunify.login).

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// imunifyPaths are the files of the connection; a test puts them elsewhere.
type imunifyPaths struct {
	conf   string // the product reads this file
	own    string // our scripts and data; its presence means the connection is ours
	ui     string // below the catch-all host's folder, so every web stack's tools host has it
	httpd  string // not otono-*.conf: that glob means site configs
	pool   string // nor here
	pam    string
	av, i3 string // the command-line tools of ImunifyAV and Imunify360
}

var imunify = imunifyPaths{
	conf:  "/etc/sysconfig/imunify360/integration.conf",
	own:   "/usr/local/lib/otono-imunify", // not in the vendor's folder: its uninstaller may empty that
	ui:    "/var/www/html/otono-imunify",
	httpd: "/etc/httpd/conf.d/00-imunify-ui.conf",
	pool:  "/etc/php-fpm.d/imunify-ui.conf",
	pam:   "/etc/pam.d/otono-imunify",
	av:    "/usr/bin/imunify-antivirus",
	i3:    "/usr/bin/imunify360-agent",
}

const (
	imunifyUser   = "otono-imunify" // runs the PHP of its web page
	imunifySocket = "/run/php-fpm/imunify-ui.sock"
)

var imunifyMu sync.Mutex

// imunifyScripts are the options of [integration_scripts] we provide. Packages and resellers
// are in the vendor's general panel interface, not in the one of this product, which is why
// integration.conf names only the first four; the other two are there for its other tools.
var imunifyScripts = []string{"panel_info", "admins", "users", "domains", "packages", "resellers"}

// imunifyConfig renders integration.conf. Every value is one of ours; none comes from a request.
func imunifyConfig(p imunifyPaths) string {
	b := "# Otono Panel (generated; docs/IMUNIFY.md)\n" +
		"[paths]\nui_path = " + p.ui + "\nui_path_owner = " + imunifyUser + ":apache\n\n" +
		"[PAM]\nservice_name = " + filepath.Base(p.pam) + "\n\n" +
		"[malware]\nbasedir = /home"
	if fileExists("/home2") {
		b += " /home2"
	}
	b += "\n\n[web_server]\nserver_type = apache\ngraceful_restart_script = /usr/sbin/apachectl graceful\nconfig_test_script = /usr/sbin/apachectl -t\n" +
		"modsec_audit_log = /var/log/httpd/modsec_audit.log\n\n[integration_scripts]\n"
	for _, name := range imunifyScripts[:4] {
		b += name + " = " + filepath.Join(p.own, name) + "\n"
	}
	return b
}

// imunifyScript prints one data file, or the documented error answer.
func imunifyScript(p imunifyPaths, name string) string {
	return "#!/bin/sh\n# Otono Panel (generated; docs/IMUNIFY.md)\nf='" + filepath.Join(p.own, name+".json") + "'\n[ -r \"$f\" ] && exec cat \"$f\"\n" +
		`echo '{"data":null,"metadata":{"result":"InternalAPIError","message":"The panel has not written this list yet"}}'` + "\nexit 1\n"
}

// imunifyHTTPD serves the page over TLS only: the sign-in token would cross the network in
// the clear otherwise. Behind NGINX the request reaches Apache as HTTP with HTTPS=on set by
// 00-otono-stack.conf (proxyHTTPSEnv). The product's ModSecurity rules are read once it wrote
// them; whether they block in a site stays the account's WAF switch (SecRuleEngine per host).
func imunifyHTTPD(p imunifyPaths) string {
	return "# Otono Panel (generated; docs/IMUNIFY.md)\n" +
		"<Directory " + p.ui + ">\n    Options -Indexes\n    AllowOverride None\n    DirectoryIndex index.html index.php\n" +
		"    Require expr \"%{HTTPS} == 'on' || %{reqenv:HTTPS} == 'on'\"\n" +
		"    <FilesMatch \"\\.(php|phar|phtml)$\">\n        SetHandler \"proxy:unix:" + imunifySocket + "|fcgi://imunify-ui\"\n    </FilesMatch>\n" +
		"    <IfModule headers_module>\n        Header always set Referrer-Policy no-referrer\n        Header always set X-Frame-Options SAMEORIGIN\n    </IfModule>\n</Directory>\n" +
		"<IfModule security2_module>\n    IncludeOptional /etc/sysconfig/imunify360/generic/modsec.conf\n</IfModule>\n"
}

// imunifyPool is the PHP-FPM pool. No open_basedir: which of its own folders the product's PHP
// opens is not documented; its user owns nothing else on the server.
func imunifyPool() string {
	return "; Otono Panel (generated; docs/IMUNIFY.md)\n[imunify-ui]\nuser = " + imunifyUser + "\ngroup = " + imunifyUser + "\nlisten = " + imunifySocket + "\n" +
		"listen.owner = root\nlisten.group = apache\nlisten.mode = 0660\npm = ondemand\npm.max_children = 5\npm.process_idle_timeout = 30s\npm.max_requests = 200\n" +
		"php_admin_value[disable_functions] =\nphp_admin_flag[log_errors] = on\n"
}

const imunifyPAM = "# Otono Panel: nobody signs in to the Imunify page with a password; the panel opens it.\n" +
	"auth     required pam_deny.so\naccount  required pam_deny.so\npassword required pam_deny.so\nsession  required pam_deny.so\n"

// imunifyStackErr refuses a web stack that would serve the page without its rules for Apache.
func imunifyStackErr(p imunifyPaths, stack string) error {
	if fileExists(p.own) && stack != "apache" && stack != "nginx_apache" {
		return errors.New("remove the Imunify connection first (Malware scanner, Imunify)")
	}
	return nil
}

// imunifyTool is the installed product ("imunify360", "imunifyav" or "") and its command.
func imunifyTool(p imunifyPaths) (product, command string) {
	// Imunify360 first: it contains the other one.
	if fileExists(p.i3) {
		return "imunify360", p.i3
	}
	if fileExists(p.av) {
		return "imunifyav", p.av
	}
	return "", ""
}

// imunifySetup is imunify.setup. Payload: action connect or disconnect.
func imunifySetup(payload map[string]any) (map[string]any, error) {
	imunifyMu.Lock()
	defer imunifyMu.Unlock()
	switch str(payload, "action") {
	case "connect":
		if err := imunifyConnect(imunify); err != nil {
			return nil, err
		}
	case "disconnect":
		if product, _ := imunifyTool(imunify); product != "" {
			return nil, errors.New("the product is still installed; uninstall it first with the vendor's command")
		}
		if err := imunifyDisconnect(imunify); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("action must be connect or disconnect")
	}
	return map[string]any{"connected": fileExists(imunify.own)}, nil
}

func imunifyConnect(p imunifyPaths) error {
	if stack := currentStack(); stack != "apache" && stack != "nginx_apache" {
		return fmt.Errorf("the web server stack %s does not serve the Imunify page; use Apache, or NGINX with Apache", stack)
	}
	if !sslModuleLoaded() {
		return errors.New("the server has no TLS certificate for its hostname yet; the page opens over https only")
	}
	if !fileExists(filepath.Dir(p.pool)) || !unitActive("php-fpm") {
		return errors.New("PHP-FPM of the system is not running; the Imunify page needs it")
	}
	if !fileExists(p.own) {
		if fileExists(p.conf) {
			return errors.New(p.conf + " exists already and is not from this panel; move it away first")
		}
		if entries, err := os.ReadDir(p.ui); err == nil && len(entries) > 0 {
			return errors.New(p.ui + " is not empty; the installer needs an empty folder")
		}
	}
	if _, err := user.Lookup(imunifyUser); err != nil {
		if out, err := runFor(time.Minute, "useradd", "-r", "-M", "-d", "/nonexistent", "-s", "/sbin/nologin", imunifyUser); err != nil {
			return fmt.Errorf("make the user %s: %s", imunifyUser, lastLines(out, 2))
		}
	}
	again := fileExists(p.own)
	err := imunifyWrite(p)
	if err == nil {
		err = imunifyReload()
	}
	if err != nil && !again {
		_ = imunifyDisconnect(p)
	}
	return err
}

// imunifyWrite writes every file of the connection.
func imunifyWrite(p imunifyPaths) error {
	for _, dir := range []string{filepath.Dir(p.conf), p.own, p.ui} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0755); err != nil { // the agent's umask is 0077
			return err
		}
	}
	for _, name := range imunifyScripts {
		if err := writeFileAtomic(filepath.Join(p.own, name), []byte(imunifyScript(p, name)), 0755); err != nil {
			return err
		}
	}
	for path, content := range map[string]string{p.conf: imunifyConfig(p), p.pam: imunifyPAM, p.pool: imunifyPool(), p.httpd: imunifyHTTPD(p)} {
		if err := writeFileAtomic(path, []byte(content), 0644); err != nil {
			return err
		}
	}
	return nil
}

// imunifyReload tests both configs and only then reloads the two services.
func imunifyReload() error {
	if out, err := runFor(time.Minute, "php-fpm", "-t"); err != nil {
		return fmt.Errorf("PHP-FPM config: %s", lastLines(out, 2))
	}
	if out, err := runFor(time.Minute, "httpd", "-t"); err != nil {
		return fmt.Errorf("Apache config: %s", lastLines(out, 2))
	}
	if out, err := runFor(time.Minute, "systemctl", "reload", "php-fpm"); err != nil {
		return fmt.Errorf("reload PHP-FPM: %s", lastLines(out, 2))
	}
	return reloadHTTPD()
}

// imunifyDisconnect removes what connect made. The vendor's other files stay.
func imunifyDisconnect(p imunifyPaths) error {
	if !fileExists(p.own) {
		return nil // not ours
	}
	for _, path := range []string{p.httpd, p.pool, p.pam, p.conf} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := imunifyReload(); err != nil {
		return err
	}
	_ = os.RemoveAll(p.ui)
	if _, err := user.Lookup(imunifyUser); err == nil {
		_, _ = runFor(time.Minute, "userdel", imunifyUser)
	}
	return os.RemoveAll(p.own) // last: until here a second try finds the connection as ours
}

// imunifyAnswer wraps data the way the vendor's interface documents it.
func imunifyAnswer(data any) []byte {
	raw, _ := json.MarshalIndent(map[string]any{"data": data, "metadata": map[string]string{"result": "ok"}}, "", "  ")
	return append(raw, '\n')
}

type imunifyPackage struct {
	Name  string `json:"name"`
	Owner string `json:"owner"`
}

type imunifyAccount struct {
	ID       int             `json:"id"`
	Username string          `json:"username"`
	Owner    string          `json:"owner"`
	Domain   *string         `json:"domain"`
	Package  *imunifyPackage `json:"package"`
	Email    *string         `json:"email"`
	Locale   *string         `json:"locale_code"`
}

type imunifyDomain struct {
	Root  string `json:"document_root"`
	Main  bool   `json:"is_main"`
	Owner string `json:"owner"`
}

// imunifySites is what imunify.sync gets of one account.
type imunifySites struct {
	Username string
	Package  string
	Sites    []struct {
		Domain, Root string
		Main         bool
	}
}

// imunifyData renders the data files. uidOf tells an account's uid and home, or fails for a
// name that is no account. Addresses of customers are left out (null): the lists are read by
// another program, which does not need them.
func imunifyData(version string, accounts []imunifySites, uidOf func(string) (int, string, error)) map[string][]byte {
	locale := "en_US"
	users, domains := []imunifyAccount{}, map[string]imunifyDomain{}
	packages, seen := []imunifyPackage{}, map[string]bool{}
	for _, a := range accounts {
		uid, home, err := uidOf(a.Username)
		if err != nil {
			continue
		}
		entry := imunifyAccount{ID: uid, Username: a.Username, Owner: "root", Locale: &locale}
		if name := cleanText(a.Package, 100); name != "" {
			entry.Package = &imunifyPackage{name, "root"}
			if !seen[name] {
				seen[name] = true
				packages = append(packages, *entry.Package)
			}
		}
		for _, s := range a.Sites {
			root := filepath.Clean(s.Root)
			if _, taken := domains[s.Domain]; taken || !domainRE.MatchString(s.Domain) || root != home && !strings.HasPrefix(root, home+"/") {
				continue
			}
			domains[s.Domain] = imunifyDomain{Root: root, Main: s.Main, Owner: a.Username}
			if s.Main {
				domain := s.Domain
				entry.Domain = &domain
			}
		}
		users = append(users, entry)
	}
	// One administrator, root: the panel's administrators have no system user, and the page is
	// opened as root for them. Resellers have none either, so every account belongs to root.
	admins := []map[string]any{{"name": "root", "unix_user": "root", "locale_code": locale, "email": nil, "is_main": true}}
	return map[string][]byte{
		"panel_info": imunifyAnswer(map[string]string{"name": "Otono Panel", "version": version}),
		"admins":     imunifyAnswer(admins),
		"users":      imunifyAnswer(users),
		"domains":    imunifyAnswer(domains),
		"packages":   imunifyAnswer(packages),
		"resellers":  imunifyAnswer([]any{}),
	}
}

// imunifySync is imunify.sync: writes the lists (payload: version, accounts) and tells the
// state of the product. Every list is checked against the server's own accounts.
func imunifySync(payload map[string]any) (map[string]any, error) {
	imunifyMu.Lock()
	defer imunifyMu.Unlock()
	if !fileExists(imunify.own) {
		return map[string]any{"connected": false}, nil
	}
	raw, _ := json.Marshal(payload["accounts"])
	var accounts []imunifySites
	if err := json.Unmarshal(raw, &accounts); err != nil {
		return nil, errors.New("invalid accounts")
	}
	files := imunifyData(cleanText(str(payload, "version"), 40), accounts, func(username string) (int, string, error) {
		u, uid, err := panelUser(username)
		if err != nil {
			return 0, "", err
		}
		return uid, filepath.Clean(u.HomeDir), nil
	})
	// The product reads the lists as root or as a user of its own. Not readable by everybody:
	// a customer with a shell would see every other customer's sites.
	group, mode := imunifyGroup(user.LookupGroup), os.FileMode(0600)
	if group != 0 {
		mode = 0640
	}
	for name, content := range files {
		path := filepath.Join(imunify.own, name+".json")
		if err := writeFileAtomic(path, content, 0600); err != nil {
			return nil, err
		}
		if err := os.Chown(path, 0, group); err != nil {
			return nil, err
		}
		if err := os.Chmod(path, mode); err != nil {
			return nil, err
		}
	}
	product, _ := imunifyTool(imunify)
	return map[string]any{"connected": true, "product": product, "active": imunifyActive(product)}, nil
}

// imunifyGroup is the group of the product that may read the lists, or 0. Only a group of the
// system counts: an account has a group of its own name, and one called like the product must
// not get the lists of all the others.
func imunifyGroup(lookup func(string) (*user.Group, error)) int {
	for _, name := range []string{"imunify360", "_imunify"} { // the first is in the vendor's docs
		if g, err := lookup(name); err == nil {
			if gid, err := strconv.Atoi(g.Gid); err == nil && gid > 0 && gid < 1000 {
				return gid
			}
		}
	}
	return 0
}

func imunifyActive(product string) bool {
	return product == "imunify360" && unitActive("imunify360") || product == "imunifyav" && unitActive("imunify-antivirus")
}

// imunifyTokenRE is a signed token: three parts in base64url.
var imunifyTokenRE = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// imunifyToken finds the sign-in token in the tool's answer and checks whom it lets in. A
// token for a customer must say "client" and carry exactly that name: should the product see
// the account as an administrator (its auth.admin file, a changed list), nothing is opened.
func imunifyToken(out, username string) (string, error) {
	token := ""
	for _, line := range strings.Split(out, "\n") {
		if line = strings.Trim(strings.TrimSpace(line), `"`); imunifyTokenRE.MatchString(line) {
			token = line
		}
	}
	if token == "" {
		return "", errors.New("Imunify gave no sign-in token")
	}
	var claims struct {
		Type string `json:"user_type"`
		Name string `json:"username"`
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err != nil || json.Unmarshal(raw, &claims) != nil {
		return "", errors.New("Imunify gave a sign-in token of an unknown form")
	}
	if claims.Name != username || (username == "root") == (claims.Type == "client") || claims.Type == "" {
		return "", errors.New("the sign-in token of Imunify is not for this user alone; the page was not opened")
	}
	return token, nil
}

// imunifyLogin is imunify.login: a sign-in token. Payload: admin (true: as root) or username
// (an account of this server). The token is returned to the panel and never logged.
func imunifyLogin(payload map[string]any) (map[string]any, error) {
	_, command := imunifyTool(imunify)
	if command == "" || !fileExists(imunify.own) {
		return nil, errors.New("Imunify is not installed and connected on this server")
	}
	username := str(payload, "username")
	if admin, _ := payload["admin"].(bool); admin {
		if username != "" {
			return nil, errors.New("give admin or username, not both")
		}
		username = "root"
	} else {
		if _, _, err := panelUser(username); err != nil {
			return nil, errors.New("not an account of this server")
		}
		if !accountActive(username) {
			return nil, errors.New("the account is suspended")
		}
	}
	out, err := runFor(time.Minute, command, "login", "get", "--username", username)
	if err != nil {
		return nil, errors.New("Imunify refused the sign-in (its login command failed)") // without its output: it may hold the token
	}
	token, err := imunifyToken(out, username)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	if !domainRE.MatchString(host) {
		return nil, errors.New("the server has no valid hostname")
	}
	// After the #: a browser sends that part to no server, so it is in no access log.
	return map[string]any{"url": "https://" + host + "/" + filepath.Base(imunify.ui) + "/#/login?token=" + token}, nil
}

var imunifyKeyRE = regexp.MustCompile(`^[A-Za-z0-9_-]{3,128}$`)

// imunifyRegister is imunify.register. Payload: key ("IPL" for a licence by address).
// shortcut: the vendor's tool takes the key as an argument only, so it is in the process list
// for the seconds the command runs; change it when the tool reads it from a file or stdin.
func imunifyRegister(payload map[string]any) (map[string]any, error) {
	key := str(payload, "key")
	if !imunifyKeyRE.MatchString(key) || strings.HasPrefix(key, "-") {
		return nil, errors.New("invalid licence key")
	}
	_, command := imunifyTool(imunify)
	if command == "" {
		return nil, errors.New("Imunify is not installed on this server")
	}
	if out, err := runFor(3*time.Minute, command, "register", key); err != nil {
		return nil, errors.New("the licence was not accepted: " + cleanText(strings.ReplaceAll(lastLines(out, 2), key, "(key)"), 200))
	}
	return map[string]any{"registered": true}, nil
}

// imunifyCheck is one line of the requirements.
type imunifyCheck struct {
	Text string `json:"text"`
	AV   bool   `json:"av"`   // enough for ImunifyAV
	Full bool   `json:"full"` // enough for Imunify360
}

// imunifyOS: the vendor's lists for stand-alone servers (as read in December 2026), Red Hat family only.
var imunifyOS = map[string][2]string{ // ID: versions for ImunifyAV, for Imunify360
	"almalinux":  {"8 9 10", "8 9 10"},
	"rocky":      {"8 9", "8 9 10"},
	"rhel":       {"7 8 9", "7 8 9"},
	"centos":     {"7 8 9", "7 8 9"},
	"cloudlinux": {"7 8 9", "7 8 9 10"},
}

func imunifyOSCheck(release string) imunifyCheck {
	kv := map[string]string{}
	for _, line := range strings.Split(release, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			kv[k] = strings.Trim(v, `"`)
		}
	}
	major, _, _ := strings.Cut(kv["VERSION_ID"], ".")
	has := func(list string) bool { return major != "" && strings.Contains(" "+list+" ", " "+major+" ") }
	list := imunifyOS[kv["ID"]]
	return imunifyCheck{"Operating system: " + cleanText(kv["PRETTY_NAME"], 80), has(list[0]), has(list[1])}
}

// imunifyRequirements compares the server with the vendor's published needs.
func imunifyRequirements() []imunifyCheck {
	release, _ := os.ReadFile("/etc/os-release")
	checks := []imunifyCheck{imunifyOSCheck(string(release))}
	x86 := runtime.GOARCH == "amd64"
	checks = append(checks, imunifyCheck{"Processor: 64-bit x86", x86, x86})
	var mem unix.Sysinfo_t
	if unix.Sysinfo(&mem) == nil {
		// A server sold with 1 GB shows a little less.
		mb := int(uint64(mem.Totalram) * uint64(mem.Unit) >> 20)
		checks = append(checks, imunifyCheck{fmt.Sprintf("Memory: %d MB, %d MB of it free now (ImunifyAV needs 512 MB, Imunify360 1 GB for itself)", mb, memAvailableMB()), mb >= 460, mb >= 920})
	}
	var disk unix.Statfs_t
	if unix.Statfs("/var", &disk) == nil {
		gb := int(disk.Bavail * uint64(disk.Bsize) >> 30)
		checks = append(checks, imunifyCheck{fmt.Sprintf("Free disk space: %d GB (the vendor asks for 20 GB)", gb), gb >= 20, gb >= 20})
	}
	out, err := runFor(20*time.Second, "php", "-r", "echo function_exists('proc_open') && extension_loaded('json') ? 'yes' : 'no';")
	php := err == nil && out == "yes"
	checks = append(checks, imunifyCheck{"PHP of the system with json and proc_open", php, php})
	stack := currentStack()
	web := stack == "apache" || stack == "nginx_apache"
	checks = append(checks, imunifyCheck{"Web server: " + stack + " (the page needs Apache, alone or behind NGINX)", web, web})
	modsec := fileExists("/usr/lib64/httpd/modules/mod_security2.so")
	checks = append(checks, imunifyCheck{"ModSecurity for Apache (Imunify360 only)", true, modsec})
	remoteip := fileExists("/usr/lib64/httpd/modules/mod_remoteip.so")
	return append(checks, imunifyCheck{"Apache's remoteip module (Imunify360 only)", true, remoteip})
}

// imunifyConflicts says what of this server the product touches as well.
func imunifyConflicts() []string {
	notes := []string{}
	if unitActive("fail2ban") {
		notes = append(notes, "Fail2ban runs here. Imunify360 switches it off, because both change the firewall: the bans of the panel's Fail2ban page end then. ImunifyAV leaves it alone. After an uninstall, switch Fail2ban on again.")
	}
	if unitActive("firewalld") {
		notes = append(notes, "firewalld runs here. The vendor calls it not fully compatible with Imunify360: a port you open in one may stay closed in the other. ImunifyAV has no firewall.")
	}
	if unitActive("csf") || fileExists("/etc/csf/csf.conf") {
		notes = append(notes, "CSF is installed here. Imunify360 works beside it and then leaves blocked ports, DoS protection and mail traffic to CSF. The vendor advises LF_MODSEC = 0 in CSF.")
	}
	if fileExists("/usr/lib64/httpd/modules/mod_security2.so") {
		notes = append(notes, "The panel has its own ModSecurity rules. Imunify360 adds a larger set beside them; both follow the WAF switch of each account. Watch for wrongly blocked requests after the installation.")
	}
	if out, err := exec.Command("getenforce").Output(); err == nil && strings.TrimSpace(string(out)) == "Enforcing" {
		notes = append(notes, "SELinux is on. The vendor's installer loads an SELinux module of its own.")
	}
	return notes
}

// imunifyStatus is imunify.status: what the administrator's card shows.
func imunifyStatus(map[string]any) (map[string]any, error) {
	product, command := imunifyTool(imunify)
	host, _ := os.Hostname()
	page, _ := os.ReadDir(imunify.ui)
	status := map[string]any{"connected": fileExists(imunify.own), "product": product, "active": imunifyActive(product), "page": len(page) > 0, "host": host,
		"foreign": fileExists(imunify.conf) && !fileExists(imunify.own), "fail2ban": unitActive("fail2ban"), "requirements": imunifyRequirements(), "conflicts": imunifyConflicts()}
	if command != "" {
		out, _ := runFor(30*time.Second, command, "rstatus", "--json")
		status["license"] = imunifyLicense(out)
	}
	return status, nil
}

// imunifyLicense takes the harmless fields of the licence answer. The id stays out: it names
// the licence.
func imunifyLicense(out string) map[string]any {
	var answer struct {
		Version string
		License struct {
			Status     bool
			Type       string `json:"license_type"`
			Message    string
			Expiration any
			Count      int64 `json:"user_count"`
			Limit      int64 `json:"user_limit"`
		}
	}
	start := strings.Index(out, "{")
	if start < 0 || json.NewDecoder(strings.NewReader(out[start:])).Decode(&answer) != nil {
		return map[string]any{"known": false}
	}
	l := answer.License
	expires := ""
	if n, ok := l.Expiration.(float64); ok && n > 0 {
		expires = time.Unix(int64(n), 0).UTC().Format(time.RFC3339)
	}
	return map[string]any{"known": true, "valid": l.Status, "type": cleanText(l.Type, 40), "message": cleanText(l.Message, 200), "expires": expires, "users": l.Count, "limit": l.Limit, "version": cleanText(answer.Version, 40)}
}
