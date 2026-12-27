package main

// The parts of a cPanel archive beyond the home, databases and zone: the domains (as sites),
// the database users with their own password hashes, the certificates, the mailboxes, the
// forwarders and the contact email. migrationRestore calls these; the worker turns the
// result into panel rows and the usual jobs. The archive is untrusted: every value that
// reaches SQL, a config file or a path passes a strict pattern first, and anything that
// does not fit is named in "skipped" instead of being imported.

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	cpDocRootRE  = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	cpEmailRE    = regexp.MustCompile(`^[a-z0-9._+-]{1,64}@[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$`)
	cpLocalRE    = regexp.MustCompile(`^[a-z0-9._+-]{1,63}$`)
	cpCryptRE    = regexp.MustCompile(`^\$(1|5|6)\$(rounds=[1-9][0-9]{3,4}\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{22,86}$`)
	cpNativeRE   = regexp.MustCompile(`^\*[0-9A-F]{40}$`)
	cpGrantUser  = regexp.MustCompile("^GRANT USAGE ON \\*\\.\\* TO '([a-z0-9_]{1,80})'@'([^']{1,255})' IDENTIFIED BY PASSWORD '([^']*)';?$")
	cpGrantDB    = regexp.MustCompile("^GRANT ([A-Z ,]{3,400}) ON `([A-Za-z0-9_\\\\]{1,128})`\\.\\* TO '([a-z0-9_]{1,80})'@'([^']{1,255})';?$")
	cpPrivileges = map[string]bool{"ALL PRIVILEGES": true, "SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true, "CREATE": true, "DROP": true, "REFERENCES": true, "INDEX": true, "ALTER": true, "CREATE TEMPORARY TABLES": true, "LOCK TABLES": true, "EXECUTE": true, "CREATE VIEW": true, "SHOW VIEW": true, "CREATE ROUTINE": true, "ALTER ROUTINE": true, "EVENT": true, "TRIGGER": true}
)

// cpReadSmall reads a regular file of the archive, never a link, up to 4 MB.
func cpReadSmall(file string) (string, bool) {
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return "", false
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

// cpYAMLValue returns the value of a top-level "key: value" line of a cPanel userdata file.
func cpYAMLValue(text, key string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, key+":") {
			return strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, key+":")), `'"`)
		}
	}
	return ""
}

// cpYAMLList returns the items of a top-level list ("key:" then "  - item" lines) or of a
// top-level map ("key:" then "  name: value" lines, as name=value).
func cpYAMLList(text, key string) []string {
	var items []string
	inside := false
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "-") {
			inside = strings.HasPrefix(line, key+":") && strings.TrimSpace(strings.TrimPrefix(line, key+":")) == ""
			continue
		}
		if !inside {
			continue
		}
		if strings.HasPrefix(trimmed, "- ") {
			items = append(items, strings.Trim(strings.TrimSpace(trimmed[2:]), `'"`))
		} else if name, value, ok := strings.Cut(trimmed, ":"); ok {
			items = append(items, strings.Trim(strings.TrimSpace(name), `'"`)+"="+strings.Trim(strings.TrimSpace(value), `'"`))
		}
	}
	return items
}

// cpDocRoot maps a cPanel document root to the same place in the new home.
func cpDocRoot(root, oldHome, home string) (string, bool) {
	if oldHome == "" || (root != oldHome && !strings.HasPrefix(root, oldHome+"/")) {
		return "", false
	}
	mapped := path.Clean(home + strings.TrimPrefix(root, oldHome))
	if !strings.HasPrefix(mapped, home+"/") || !cpDocRootRE.MatchString(mapped) {
		return "", false
	}
	return mapped, true
}

// cpSites lists the account's other domains from userdata/: subdomains and addon domains
// with their document roots, parked domains as aliases of the main domain.
func cpSites(source, username, home, mainDomain string) (sites []map[string]any, skipped []string) {
	mainText, ok := cpReadSmall(filepath.Join(source, "userdata", "main"))
	if !ok {
		return nil, nil
	}
	oldHome := "/home/" + username
	if text, ok := cpReadSmall(filepath.Join(source, "userdata", mainDomain)); ok {
		if value := cpYAMLValue(text, "homedir"); value != "" {
			oldHome = path.Clean(value)
		}
	}
	addonOf := map[string]string{} // subdomain that backs an addon domain -> addon domain
	for _, item := range cpYAMLList(mainText, "addon_domains") {
		addon, sub, _ := strings.Cut(item, "=")
		addonOf[strings.ToLower(sub)] = strings.ToLower(addon)
	}
	seen := map[string]bool{strings.ToLower(mainDomain): true}
	add := func(domain, kind, backing string) {
		domain = strings.ToLower(domain)
		if seen[domain] {
			return
		}
		seen[domain] = true
		if !domainRE.MatchString(domain) || !domainRE.MatchString(backing) {
			skipped = append(skipped, "domain "+domain+" (invalid name)")
			return
		}
		text, ok := cpReadSmall(filepath.Join(source, "userdata", backing))
		root, rootOK := cpDocRoot(path.Clean(cpYAMLValue(text, "documentroot")), oldHome, home)
		if !ok || !rootOK {
			skipped = append(skipped, "domain "+domain+" (document root outside the home)")
			return
		}
		sites = append(sites, map[string]any{"domain": domain, "type": kind, "documentRoot": root, "phpVersion": cpPHPVersion(text)})
	}
	for _, sub := range cpYAMLList(mainText, "sub_domains") {
		sub = strings.ToLower(sub)
		if addon, ok := addonOf[sub]; ok {
			add(addon, "addon", sub)
			continue
		}
		add(sub, "subdomain", sub)
	}
	for sub, addon := range addonOf {
		add(addon, "addon", sub)
	}
	for _, parked := range cpYAMLList(mainText, "parked_domains") {
		parked = strings.ToLower(parked)
		if seen[parked] {
			continue
		}
		seen[parked] = true
		if !domainRE.MatchString(parked) {
			skipped = append(skipped, "domain "+parked+" (invalid name)")
			continue
		}
		sites = append(sites, map[string]any{"domain": parked, "type": "alias", "documentRoot": home + "/public_html"})
	}
	sort.Slice(sites, func(i, j int) bool { return sites[i]["domain"].(string) < sites[j]["domain"].(string) })
	return sites, skipped
}

var cpPHPRE = regexp.MustCompile(`^(?:ea-php|alt-php|lsphp)(\d)(\d)$`)

// cpPHPVersion reads the PHP version a site ran on the old server (userdata "phpversion:
// ea-php74") as "7.4", or "" when it names none.
func cpPHPVersion(userdata string) string {
	if m := cpPHPRE.FindStringSubmatch(strings.TrimSpace(cpYAMLValue(userdata, "phpversion"))); m != nil {
		return m[1] + "." + m[2]
	}
	return ""
}

// cpSplitPEM returns the first private key and the certificates of a PEM bundle.
func cpSplitPEM(text string) (keyPEM, chainPEM []byte) {
	rest := []byte(text)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return keyPEM, chainPEM
		}
		switch {
		case strings.HasSuffix(block.Type, "PRIVATE KEY") && keyPEM == nil:
			keyPEM = pem.EncodeToMemory(block)
		case block.Type == "CERTIFICATE":
			chainPEM = append(chainPEM, pem.EncodeToMemory(block)...)
		}
	}
}

// cpCertificates returns the archive's apache_tls/<domain> certificates (key and chain in
// one file) whose key matches, whose leaf covers the domain and that have not expired.
// A domain without a usable one of its own (cPanel keeps none for a parked domain) gets the archive's
// certificate that names it as well: often a wildcard of the main domain.
// Nothing is installed here: the worker queues ssl.install only for domains this import
// gave the account, so an archive cannot replace another account's certificate.
func cpCertificates(source string, domains []string) (certs []map[string]any, skipped []string) {
	type bundle struct {
		domain           string
		keyPEM, chainPEM []byte
		chain            [][]byte
		leaf             *x509.Certificate
	}
	usable, problem := []bundle{}, map[string]string{}
	for _, domain := range domains {
		text, ok := cpReadSmall(filepath.Join(source, "apache_tls", domain))
		if !ok {
			continue
		}
		keyPEM, chainPEM := cpSplitPEM(text)
		pair, err := tls.X509KeyPair(chainPEM, keyPEM)
		if err != nil || len(pair.Certificate) == 0 {
			problem[domain] = "key does not match"
			continue
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil || time.Now().After(leaf.NotAfter) {
			problem[domain] = "expired or for another name"
			continue
		}
		if leaf.VerifyHostname(domain) != nil {
			problem[domain] = "expired or for another name"
		}
		usable = append(usable, bundle{domain, keyPEM, chainPEM, pair.Certificate, leaf})
	}
	for _, domain := range domains {
		var own *bundle
		for i, b := range usable {
			if b.leaf.VerifyHostname(domain) == nil && (own == nil || b.domain == domain) {
				own = &usable[i]
			}
		}
		if own == nil {
			if why := problem[domain]; why != "" {
				skipped = append(skipped, "certificate "+domain+" ("+why+")")
			}
			continue
		}
		if domainRE.MatchString(domain) && betterCert(loadRanked([2]string{filepath.Join("/etc/otono/ssl", domain+".crt"), filepath.Join("/etc/otono/ssl", domain+".key")}), rankCert(own.chain)) {
			skipped = append(skipped, "certificate "+domain+" (this server has a better one)")
			continue
		}
		certs = append(certs, map[string]any{"domain": domain, "certificate": string(own.chainPEM), "privateKey": string(own.keyPEM)})
	}
	return certs, skipped
}

// cpContactEmail returns the account's contact address from cp/<user>, or "".
func cpContactEmail(source, username string) string {
	text, _ := cpReadSmall(filepath.Join(source, "cp", username))
	for _, line := range strings.Split(text, "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "CONTACTEMAIL="); ok {
			value = strings.ToLower(strings.TrimSpace(value))
			if cpEmailRE.MatchString(value) {
				return value
			}
		}
	}
	return ""
}

// cpMainDomain returns the account's main domain from the text of cp/<user> (DNS=), or "".
func cpMainDomain(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "DNS="); ok {
			if value = strings.ToLower(strings.TrimSpace(value)); domainRE.MatchString(value) {
				return value
			}
		}
	}
	return ""
}

// cpServerIP returns the old server's IPv4 address for the account from cp/<user> (IP=), or
// "". Zone records with this address are the ones that move here; any other address is the
// customer's own and is imported as it is.
func cpServerIP(source, username string) string {
	text, _ := cpReadSmall(filepath.Join(source, "cp", username))
	for _, line := range strings.Split(text, "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "IP="); ok {
			if ip := net.ParseIP(strings.TrimSpace(value)); ip != nil && ip.To4() != nil {
				return ip.String()
			}
		}
	}
	return ""
}

// cpDBUser is one database user of mysql.sql: its hash and its grants per database.
type cpDBUser struct {
	hash   string
	grants map[string]string // database -> privilege list
}

// cpParseGrants reads cPanel's mysql.sql: only 'user'@'localhost' (the other hosts are the
// old server's), only mysql_native_password hashes and only known privilege words. The
// statements are rebuilt from the parsed values, never run as written.
func cpParseGrants(text string) (map[string]*cpDBUser, []string) {
	users := map[string]*cpDBUser{}
	var skipped []string
	remote := map[string]bool{}
	user := func(name string) *cpDBUser {
		if users[name] == nil {
			users[name] = &cpDBUser{grants: map[string]string{}}
		}
		return users[name]
	}
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if m := cpGrantUser.FindStringSubmatch(line); m != nil {
			if m[2] != "localhost" {
				remote[m[1]] = true
			} else if cpNativeRE.MatchString(m[3]) {
				user(m[1]).hash = m[3]
			} else {
				skipped = append(skipped, "database user "+m[1]+" (password hash of another kind)")
			}
			continue
		}
		if m := cpGrantDB.FindStringSubmatch(line); m != nil && m[4] == "localhost" {
			privileges := []string{}
			for _, word := range strings.Split(m[1], ",") {
				word = strings.TrimSpace(word)
				if !cpPrivileges[word] {
					privileges = nil
					break
				}
				privileges = append(privileges, word)
			}
			db := strings.ReplaceAll(m[2], `\_`, "_")
			if privileges == nil || !databaseIdent(db) {
				skipped = append(skipped, "grant of "+m[3]+" on "+db+" (unknown privilege)")
				continue
			}
			user(m[3]).grants[db] = strings.Join(privileges, ", ")
		}
	}
	if len(remote) > 0 {
		names := make([]string, 0, len(remote))
		for name := range remote {
			names = append(names, name)
		}
		sort.Strings(names)
		skipped = append(skipped, "remote access from the old server's hosts for database users "+strings.Join(names, ", "))
	}
	return users, skipped
}

// cpDatabaseUsers creates the archive's database users with their own password hashes, so
// the sites' configuration keeps working, on the databases this import created. A user
// must carry the account's name or prefix and must not exist yet. It returns, per
// database, the user the panel shows (the one with the fewest databases), the other users,
// and what was left out.
func cpDatabaseUsers(source, username string, created []string) (primary map[string]string, extra []string, skipped []string) {
	primary = map[string]string{}
	text, ok := cpReadSmall(filepath.Join(source, "mysql.sql"))
	if !ok {
		return primary, nil, nil
	}
	users, skipped := cpParseGrants(text)
	isCreated := map[string]bool{}
	for _, db := range created {
		isCreated[db] = true
	}
	names := make([]string, 0, len(users))
	for name := range users {
		names = append(names, name)
	}
	sort.Strings(names)
	scope := map[string]int{}
	var made []string
	for _, name := range names {
		u := users[name]
		dbs := []string{}
		for db := range u.grants {
			if isCreated[db] {
				dbs = append(dbs, db)
			}
		}
		sort.Strings(dbs)
		if u.hash == "" || len(dbs) == 0 {
			continue
		}
		if !databaseUserOf(username, name) || !databaseIdent(name) || len(name) > 80 {
			skipped = append(skipped, "database user "+name+" (not of this account)")
			continue
		}
		if there, err := dbUserAnywhere(name); err != nil || there { // "exists" when it cannot tell
			skipped = append(skipped, "database user "+name+" (exists already)")
			continue
		}
		groups, err := groupByServer(dbs)
		newOn := []*dbServer{}
		for _, g := range groups {
			if err != nil {
				break
			}
			// The registry knows only the panel's users there: another one is somebody else's.
			there := false
			if there, err = g.server.hasUser(name); err == nil && there {
				err = errors.New("exists already on the server of " + strings.Join(g.names, ", "))
			}
			if err != nil {
				break
			}
			account := "'" + name + "'@'" + g.server.userHost() + "'"
			statements := []string{}
			for _, db := range g.names {
				// "_" is a wildcard in a GRANT's database name: escaped, it names this database only.
				statements = append(statements, fmt.Sprintf("GRANT %s ON `%s`.* TO %s;", u.grants[db], strings.ReplaceAll(db, "_", `\_`), account))
			}
			if err = rememberDBUser(g.server, name, true); err != nil {
				break
			}
			if _, err = g.server.script("", fmt.Sprintf("CREATE USER %s IDENTIFIED BY PASSWORD '%s';", account, u.hash)); err != nil {
				_ = rememberDBUser(g.server, name, false)
				break
			}
			newOn = append(newOn, g.server)
			_, err = g.server.script("", strings.Join(statements, "\n")+"\nFLUSH PRIVILEGES;\n")
		}
		if err != nil {
			for _, s := range newOn { // a half-made user would block the next try as "exists already"
				_ = s.dropUser(name)
			}
			skipped = append(skipped, "database user "+name+" ("+lastLines(err.Error(), 1)+")")
			continue
		}
		made = append(made, name)
		scope[name] = len(dbs)
		for _, db := range dbs {
			if current, ok := primary[db]; !ok || scope[name] < scope[current] {
				primary[db] = name
			}
		}
	}
	isPrimary := map[string]bool{}
	for _, name := range primary {
		isPrimary[name] = true
	}
	for _, name := range made {
		if !isPrimary[name] {
			extra = append(extra, name)
		}
	}
	return primary, extra, skipped
}

// localUserExists is replaced in tests.
var localUserExists = func(name string) bool {
	_, err := user.Lookup(name)
	return err == nil
}

// databaseUserOf reports whether a database user is named after an account: "<account>",
// "<account>_x", or the form cPanel gives an account with a longer name, "<first 8 characters>_x".
// That one could also be of an account whose whole name is those 8 characters: while there is one
// on this server, it is that account's.
func databaseUserOf(account, name string) bool {
	if name == account || strings.HasPrefix(name, account+"_") {
		return true
	}
	return len(account) > 8 && strings.HasPrefix(name, account[:8]+"_") && !localUserExists(account[:8])
}

// databaseUserDelete is the database.user.delete operation: it drops a MariaDB user an
// import created beyond the one per database (account termination).
func databaseUserDelete(payload map[string]any) (map[string]any, error) {
	name := str(payload, "username")
	account := str(payload, "account")
	// Only a user of this account: a tampered row must not drop root or another account's user.
	if !usernameRE.MatchString(account) || !databaseIdent(name) || len(name) > 80 || !databaseUserOf(account, name) {
		return nil, fmt.Errorf("invalid database user")
	}
	if err := dropDBUser(name); err != nil {
		return nil, err
	}
	return map[string]any{"username": name, "deleted": true}, nil
}

// cpMailboxes reads homedir/etc/<domain>/{passwd,shadow,quota}: the mailboxes, their
// crypt(3) hashes and quotas, for the given domains.
func cpMailboxes(source string, domains []string) (boxes []map[string]any, skipped []string) {
	for _, domain := range domains {
		// homedir/ may hold links (cpmoveEntriesSafe allows them there): every step of the
		// path must be a real folder, or root would read files outside the archive.
		dir, real := source, true
		for _, part := range []string{"homedir", "etc", domain} {
			dir = filepath.Join(dir, part)
			if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
				real = false
				break
			}
		}
		if !real {
			continue
		}
		passwd, _ := cpReadSmall(filepath.Join(dir, "passwd"))
		shadow, _ := cpReadSmall(filepath.Join(dir, "shadow"))
		quotaText, _ := cpReadSmall(filepath.Join(dir, "quota"))
		hashes, quotas := map[string]string{}, map[string]int64{}
		for _, line := range strings.Split(shadow, "\n") {
			if f := strings.Split(strings.TrimSpace(line), ":"); len(f) >= 2 {
				hashes[strings.ToLower(f[0])] = f[1]
			}
		}
		for _, line := range strings.Split(quotaText, "\n") {
			if local, value, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
				if n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil && n > 0 {
					quotas[strings.ToLower(local)] = n
				}
			}
		}
		for _, line := range strings.Split(passwd, "\n") {
			local := strings.ToLower(strings.SplitN(strings.TrimSpace(line), ":", 2)[0])
			if local == "" {
				continue
			}
			if len(local) > 64 || !mailboxLocalRE.MatchString(local) {
				skipped = append(skipped, "mailbox "+local+"@"+domain+" (invalid name)")
				continue
			}
			hash := hashes[local]
			if !cpCryptRE.MatchString(hash) {
				skipped = append(skipped, "password of mailbox "+local+"@"+domain+" (no usable hash: set a new one)")
				hash = ""
			}
			quotaMB := (quotas[local] + (1<<20 - 1)) >> 20
			boxes = append(boxes, map[string]any{"email": local + "@" + domain, "passwordHash": hash, "quotaMb": quotaMB})
		}
	}
	return boxes, skipped
}

// cpForwarders reads va/<domain>: "local@domain: destination, destination", as cPanel writes it (the
// short "local: destination" is read too). Plain addresses are
// imported, and a pipe to a script in the old home's bin/ becomes a pipe forwarder to the
// same script under home (mail_pipe.go: pipes run from ~/bin only). Other pipes and files
// are named. ":fail:" and ":blackhole:" lines are cPanel's way
// of refusing an address, which the panel does anyway.
//
// On cPanel an address that is a mailbox too keeps its copy. Postfix sends the mail to the forwarder
// only, so such an address (in mailboxes) becomes a destination of its own forwarder.
//
// A destination that is just the old account's name is the account's own mailbox: accountBox, the address it
// got here (cpAccountMailbox).
func cpForwarders(source string, domains []string, home string, mailboxes []map[string]any, account, accountBox string) (forwarders []map[string]any, catchall map[string]string, skipped []string) {
	catchall = map[string]string{}
	isBox := map[string]bool{}
	for _, box := range mailboxes {
		isBox[str(box, "email")] = true
	}
	for _, domain := range domains {
		text, ok := cpReadSmall(filepath.Join(source, "va", domain))
		if !ok {
			continue
		}
		for _, line := range strings.Split(text, "\n") {
			local, value, ok := strings.Cut(strings.TrimSpace(line), ":")
			if !ok {
				continue
			}
			local, value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(local)), "@"+strings.ToLower(domain)), strings.TrimSpace(value)
			address := local + "@" + domain
			if strings.HasPrefix(value, ":fail:") || strings.HasPrefix(value, ":blackhole:") {
				continue
			}
			var targets []string
			pipe := ""
			parts := strings.Split(value, ",")
			for _, dest := range parts {
				dest = strings.Trim(strings.TrimSpace(dest), `"`)
				if strings.HasPrefix(dest, "|") {
					// Paths keep their case. Only a pipe that is the whole destination: the
					// panel's forwarder has one target.
					if script, err := cpPipeScript(dest, home); err != nil || len(parts) > 1 {
						if err == nil {
							err = errors.New("a pipe next to other destinations")
						}
						skipped = append(skipped, fmt.Sprintf("forwarder %s@%s to %q (%v)", local, domain, dest, err))
					} else {
						pipe = "|" + script
					}
					continue
				}
				dest = strings.ToLower(dest)
				if dest == account && accountBox != "" {
					dest = accountBox
				}
				if dest == address { // its own mailbox, added below
					continue
				}
				if cpEmailRE.MatchString(dest) && validMailAddress(dest) { // one bad address would fail the whole forwarder
					targets = append(targets, dest)
				} else if dest != "" {
					skipped = append(skipped, fmt.Sprintf("forwarder %s@%s to %q (only addresses and pipes to bin/ are imported)", local, domain, dest))
				}
			}
			if pipe != "" {
				targets = []string{pipe}
			} else if len(targets) > 0 && isBox[address] {
				targets = append([]string{address}, targets...)
			}
			destination := strings.Join(targets, ",")
			switch {
			case len(targets) == 0:
			case local == "*" && pipe != "":
				skipped = append(skipped, "catch-all of "+domain+" to a pipe (a catch-all forwards to an address)")
			case local == "*":
				catchall[domain] = targets[0]
			case !cpLocalRE.MatchString(local):
				skipped = append(skipped, "forwarder "+address+" (invalid name)")
			case pipe != "" && isBox[address]:
				skipped = append(skipped, "forwarder "+address+" to a pipe (the address is a mailbox, which would get no more mail)")
			case len(destination) > 500: // mail_forwarders.destination
				skipped = append(skipped, "forwarder "+address+" (too many destinations: make a mailing list)")
			default:
				forwarders = append(forwarders, map[string]any{"source": address, "destination": destination})
			}
		}
	}
	return forwarders, catchall, skipped
}

// cpPipeScript maps a cPanel pipe "|/home/<old user>/bin/script" to the script under home.
// Pipes with arguments (an interpreter and a script) or outside bin/ are refused: the panel
// runs pipe scripts from ~/bin only (SELinux, mail_pipe.go).
func cpPipeScript(dest, home string) (string, error) {
	old := strings.TrimSpace(strings.TrimPrefix(dest, "|"))
	if strings.ContainsAny(old, " \t") {
		return "", errors.New("a pipe with arguments; make it one script in ~/bin")
	}
	parts := strings.SplitN(strings.TrimPrefix(old, "/"), "/", 3)
	if len(parts) != 3 || !strings.HasPrefix(parts[0], "home") || !strings.HasPrefix(parts[2], "bin/") {
		return "", errors.New("pipes run scripts in ~/bin only; move the script there")
	}
	script := home + "/" + parts[2]
	if err := pipeScriptOK(home, script); err != nil {
		return "", err
	}
	return script, nil
}

// cpNotImported names the parts of the archive the panel has no place for.
func cpNotImported() []string {
	return []string{"the cPanel login password (the account has the password set at import)"}
}

// cpFTPLogins reads proftpdpasswd ("name:hash:uid:gid:owner:home:shell"): the extra logins
// (name@domain) with their crypt hash, which Pure-FTPd checks with crypt() as well. The
// panel has extra logins at the main domain only, so one at another domain of the account
// becomes local@main (named). oldHome is the main user's home, for moving their folders.
func cpFTPLogins(source, username, mainDomain string, domains []string) (logins []map[string]any, oldHome string, skipped []string) {
	text, ok := cpReadSmall(filepath.Join(source, "proftpdpasswd"))
	if !ok {
		return nil, "", nil
	}
	ours := map[string]bool{}
	for _, d := range domains {
		ours[strings.ToLower(d)] = true
	}
	taken := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 6 {
			continue
		}
		name := strings.ToLower(f[0])
		switch {
		case name == username:
			oldHome = f[5]
			continue
		case name == "" || name == username+"_logs" || name == "ftp" || name == "anonymous":
			continue
		}
		if len(logins) >= 100 {
			skipped = append(skipped, "FTP login "+name+" (more than 100 extra logins: create the rest by hand)")
			continue
		}
		local, domain, _ := strings.Cut(name, "@")
		if !cpLocalRE.MatchString(local) || len(local) > 32 || (domain != "" && !ours[domain]) {
			skipped = append(skipped, "FTP login "+name+" (not a login of this account's domains)")
			continue
		}
		login := local + "@" + strings.ToLower(mainDomain)
		if taken[login] {
			skipped = append(skipped, "FTP login "+name+" (another login is "+login+" already)")
			continue
		}
		taken[login] = true
		if login != name {
			skipped = append(skipped, "FTP login "+name+" imported as "+login+" (extra logins are at the main domain)")
		}
		hash := f[1]
		if !cpCryptRE.MatchString(hash) {
			hash = "" // the worker names it: a new password is needed
		}
		logins = append(logins, map[string]any{"username": login, "homeDir": f[5], "passwordHash": hash})
	}
	return logins, oldHome, skipped
}

// cpAutoresponders reads ~/.autorespond/<email>: headers (From, Subject, Charset), a blank
// line, then the body. Only mailbox addresses of the account's domains; the worker skips one
// without an imported mailbox. cPanel's schedule (<email>.json start/stop) and interval are
// not kept: the panel's autoresponder is on until removed and replies once a day per sender.
func cpAutoresponders(source string, domains []string) (list []map[string]any, skipped []string) {
	dir := filepath.Join(source, "homedir", ".autorespond")
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return nil, nil
	}
	ours := map[string]bool{}
	for _, d := range domains {
		ours[strings.ToLower(d)] = true
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		email := strings.ToLower(e.Name())
		if strings.HasSuffix(email, ".json") || strings.HasSuffix(email, ".conf") {
			continue
		}
		if !cpEmailRE.MatchString(email) || !ours[email[strings.LastIndex(email, "@")+1:]] {
			skipped = append(skipped, "autoresponder "+e.Name()+" (not an address of this account)")
			continue
		}
		text, ok := cpReadSmall(filepath.Join(dir, e.Name()))
		if !ok {
			skipped = append(skipped, "autoresponder "+email+" (unreadable)")
			continue
		}
		text = strings.ReplaceAll(text, "\r\n", "\n")
		head, body, found := strings.Cut(text, "\n\n")
		if !found {
			head, body = "", text
		}
		subject := ""
		for _, line := range strings.Split(head, "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "subject") {
				subject = strings.TrimSpace(v)
			}
		}
		if subject == "" {
			subject = "Auto-reply"
		}
		subject = cutUTF8(strings.ToValidUTF8(subject, "?"), 255)
		body = strings.TrimSpace(body)
		if body == "" {
			skipped = append(skipped, "autoresponder "+email+" (empty)")
			continue
		}
		body = cutUTF8(strings.ToValidUTF8(body, "?"), 60000)
		if strings.Contains(body, "%subject%") || strings.Contains(body, "%from%") || strings.Contains(subject, "%subject%") {
			skipped = append(skipped, "autoresponder "+email+": cPanel's %subject%/%from% stay as written")
		}
		list = append(list, map[string]any{"email": email, "subject": subject, "body": body})
	}
	return list, skipped
}

// cpPHPDirectiveRE matches a php_flag/php_value line of an .htaccess (mod_php syntax).
// Apache directive names are case-insensitive.
var cpPHPDirectiveRE = regexp.MustCompile(`(?i)^\s*(php_flag|php_value|php_admin_flag|php_admin_value)\s+([A-Za-z0-9_.]+)\s+(.*?)\s*$`)

// cpPHPModuleBlockRE is an <IfModule> on mod_php (not negated): Apache skips its body here,
// so the php_ lines in it do no harm and are left alone.
var cpPHPModuleBlockRE = regexp.MustCompile(`(?i)^<ifmodule\s+"?(mod_php\d*\.c|php\d*_module)"?\s*>`)

// cpMigratedINIKeys are the directives the migration writes to .user.ini: the ones a
// customer may set (userINIKeys) and a few harmless ones old sites often set. Anything
// else (auto_prepend_file, open_basedir, ...) is commented out and named, as the panel
// does not let a customer set it either.
var cpMigratedINIKeys = map[string]bool{
	"include_path": true, "error_log": true, "session.save_path": true, "allow_url_fopen": true,
	"max_file_uploads": true, "default_socket_timeout": true, "html_errors": true,
	"display_startup_errors": true, "session.cookie_lifetime": true, "session.gc_probability": true,
	"session.gc_divisor": true, "mbstring.func_overload": true, "mbstring.internal_encoding": true,
	"session.use_trans_sid": true, "register_argc_argv": true, "implicit_flush": true,
}

// cpPHPDirectivesToINI moves the php_flag/php_value lines of an .htaccess into .user.ini
// lines. They work only with mod_php; under PHP-FPM Apache stops at them ("Invalid command
// 'php_flag'", a 500 for the whole folder), while PHP-FPM reads .user.ini from the script's
// folder up to the document root, as the .htaccess applied to its folder and below. A line
// inside <Files>/<If> applies to the whole folder after the move (keeping it is a 500).
// It returns the new .htaccess, the .user.ini lines and the names it only commented out.
func cpPHPDirectivesToINI(htaccess string) (string, []string, []string) {
	lines := strings.Split(htaccess, "\n")
	ini, dropped := []string{}, []string{}
	var blocks []bool // one per open <IfModule>: true when it is a mod_php block
	inPHPBlock := func() bool {
		for _, php := range blocks {
			if php {
				return true
			}
		}
		return false
	}
	for i, line := range lines {
		trimmed := strings.ToLower(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(trimmed, "<ifmodule"):
			blocks = append(blocks, cpPHPModuleBlockRE.MatchString(trimmed))
			continue
		case strings.HasPrefix(trimmed, "</ifmodule"):
			if len(blocks) > 0 {
				blocks = blocks[:len(blocks)-1]
			}
			continue
		}
		m := cpPHPDirectiveRE.FindStringSubmatch(line)
		if m == nil || inPHPBlock() {
			continue
		}
		lines[i] = "# moved to .user.ini by the migration: " + strings.TrimSpace(line)
		kind, name := strings.ToLower(m[1]), strings.ToLower(m[2])
		value := m[3]
		if len(value) >= 2 && (value[0] == '"' && value[len(value)-1] == '"' || value[0] == '\'' && value[len(value)-1] == '\'') {
			value = value[1 : len(value)-1]
		}
		// A quote, backslash or ${ would end, escape or expand the ini string; a newline
		// would add a directive.
		if strings.HasPrefix(kind, "php_admin_") || !(userINIKeys[name] || cpMigratedINIKeys[name]) ||
			strings.ContainsAny(value, "\"\\\r\n") || strings.Contains(value, "${") {
			dropped = append(dropped, name)
			continue
		}
		if strings.HasSuffix(kind, "_flag") {
			switch strings.ToLower(value) {
			case "on", "1", "true", "yes":
				value = "On"
			default:
				value = "Off"
			}
			ini = append(ini, name+" = "+value)
			continue
		}
		ini = append(ini, name+` = "`+value+`"`)
	}
	return strings.Join(lines, "\n"), ini, dropped
}

// cpMovePHPDirectives runs cpPHPDirectivesToINI on each .htaccess in the home that has a
// php_ line, as the user (search, read and write: the home is the user's), and names each
// file it changed.
func cpMovePHPDirectives(username, home string) (changed []string, problems []string) {
	// One process finds the candidates; errors (an unreadable folder) only shorten the list.
	out, err := userRun(username, home, 2*time.Minute, "", nil, "/bin/sh", "-c",
		`find "$1" -xdev -type f -name .htaccess -exec grep -lZIiE '^[[:space:]]*php_(flag|value|admin_flag|admin_value)[[:space:]]' {} + 2>/dev/null; exit 0`, "find-php", home)
	if err != nil {
		problems = append(problems, "php_flag/php_value lines in .htaccess files (the search stopped early: some folders may still answer 500)")
	}
	files := strings.Split(out, "\x00")
	const limit = 2000
	if len(files) > limit {
		problems = append(problems, fmt.Sprintf("%d more .htaccess files with php_flag/php_value lines (not converted)", len(files)-limit))
		files = files[:limit]
	}
	for _, file := range files {
		if file == "" || !strings.HasPrefix(file, home+"/") || strings.ContainsAny(file, "\n\r") {
			continue
		}
		rel := strings.TrimPrefix(file, home+"/")
		raw, err := userRead(username, file)
		if err != nil {
			problems = append(problems, rel+" (php_ lines kept: "+err.Error()+")")
			continue
		}
		htaccess, ini, dropped := cpPHPDirectivesToINI(string(raw))
		if htaccess == string(raw) {
			continue
		}
		if len(ini) > 0 {
			userIni := filepath.Join(filepath.Dir(file), ".user.ini")
			old, err := userRead(username, userIni)
			if err != nil {
				problems = append(problems, rel+" (php_ lines kept: .user.ini unreadable)")
				continue
			}
			text := string(old)
			if text != "" && !strings.HasSuffix(text, "\n") {
				text += "\n"
			}
			text += "; moved from .htaccess by the migration (php_flag/php_value need mod_php)\n" + strings.Join(ini, "\n") + "\n"
			if err := userWrite(username, userIni, text, "0644"); err != nil {
				problems = append(problems, rel+" (php_ lines kept: "+err.Error()+")")
				continue
			}
		}
		if err := userWrite(username, file, htaccess, "0644"); err != nil {
			problems = append(problems, rel+" ("+err.Error()+"; .user.ini already has the values)")
			continue
		}
		changed = append(changed, rel)
		if len(dropped) > 0 {
			problems = append(problems, rel+": "+strings.Join(dropped, ", ")+" (not allowed in .user.ini or an unsafe value: commented out)")
		}
	}
	return changed, problems
}

// cutUTF8 shortens s to at most n bytes without splitting a character.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
