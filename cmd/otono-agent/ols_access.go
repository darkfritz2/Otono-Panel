package main

// .htaccess access control on OpenLiteSpeed. OLS reads only rewrite rules from .htaccess;
// it ignores AuthType, Require, Order/Allow/Deny and <Files>. Left alone, a password-
// protected folder would turn public after a switch. So the agent translates those rules
// into OLS's own config for the folder (docs/WEB_SERVER.md):
//
//   - a password (AuthType Basic, AuthName, AuthUserFile, Require valid-user | user ...)
//     becomes a realm (the same htpasswd file) and a context with "required";
//   - Require all denied, Require ip, Order/Allow/Deny from become the context's
//     accessControl lists;
//   - <Files>/<FilesMatch> blocks that deny every client become rewrite [F] rules.
//
// Rules are merged down the folders as Apache does: a sub-folder keeps its parent's
// password settings unless it sets its own, and its own Require lines replace the parent's.
// What cannot be translated (Require group/host/env/expr, Satisfy any, <Limit>, <If>,
// RequireAll/Any, host names) is named by olsAccessProblems: the stack switch refuses it.
// When such a rule appears while OLS already serves the site, the folder is denied to
// everyone (fail closed) and the agent logs why. olsHtaccessWatch renders the blocks
// again when a .htaccess changes.

import (
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	olsAccessBegin = "# otono-htaccess-access begin (generated from .htaccess: ols_access.go)"
	olsAccessEnd   = "# otono-htaccess-access end"
	olsFilesBegin  = "# otono-htaccess-files begin"
	olsFilesEnd    = "# otono-htaccess-files end"
)

// htaccessRules is what one .htaccess says about access (fields empty when not set there).
type htaccessRules struct {
	authType, authName, userFile string
	hasAuthz                     bool     // the file has Require or Order/Allow/Deny lines
	validUser                    bool     // Require valid-user
	users                        []string // Require user a b
	denyAll                      bool
	allow, deny                  []string // client addresses (OLS accessControl lists)
	deniedFiles                  []string // regexps on the request path (<Files>, <FilesMatch>)
	problems                     []string
}

var (
	htLineRE      = regexp.MustCompile(`^\s*(\S+)\s*(.*?)\s*$`)
	htSectionRE   = regexp.MustCompile(`(?i)^<\s*(/?)\s*([a-z]+)\s*(.*?)\s*>$`)
	htSafeNameRE  = regexp.MustCompile(`^[A-Za-z0-9 ._,:()'-]{1,80}$`)
	htUserRE      = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	htURIPathRE   = regexp.MustCompile(`^[A-Za-z0-9._~/-]*$`) // a path OLS config can hold as is
	htRegexSafeRE = regexp.MustCompile(`^[^\s"'{}<>]{1,200}$`)
	// Any line that may be about access (wider than htaccessAccessRE): a "Require local"
	// left out here would leave its folder open on OLS.
	htAccessAnyRE = regexp.MustCompile(`(?im)^\s*(<\s*files|<\s*limit|<\s*if\b|<\s*require|auth[a-z]*\s|require\s|satisfy\s|allow\s|deny\s|order\s)`)
)

// parseHtaccessAccess reads the access directives of one .htaccess. Directives inside
// <IfModule> count (the module checks are for Apache builds; the access rules are what
// the owner meant). Only directives about access are looked at.
func parseHtaccessAccess(text string) htaccessRules {
	var r htaccessRules
	type section struct{ name, arg string }
	var stack []section
	order := ""
	var allowFrom, denyFrom []string
	filesDeny := false
	requires := 0
	plainCompat := false // Allow/Deny outside an <IfModule !mod_authz_core.c> (Apache 2.2 only) block
	problem := func(s string) { r.problems = append(r.problems, s) }
	inCompat := func() bool {
		for _, sec := range stack {
			if sec.name == "ifmodule" && strings.HasPrefix(sec.arg, "!") {
				return true
			}
		}
		return false
	}
	inFiles := func() *section {
		for i := len(stack) - 1; i >= 0; i-- {
			if n := stack[i].name; n == "files" || n == "filesmatch" {
				return &stack[i]
			}
		}
		return nil
	}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := htSectionRE.FindStringSubmatch(line); m != nil {
			name := strings.ToLower(m[2])
			if m[1] == "/" {
				if len(stack) > 0 {
					top := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					if top.name == "files" || top.name == "filesmatch" {
						if filesDeny {
							if re := filesRegexp(top.name, top.arg); re != "" {
								r.deniedFiles = append(r.deniedFiles, re)
							} else {
								problem("<" + top.name + " " + top.arg + "> (pattern not supported)")
							}
						}
						filesDeny = false
					}
				}
				continue
			}
			switch {
			case name == "ifmodule":
			case name == "files" || name == "filesmatch":
				if inFiles() != nil {
					problem("nested <" + m[2] + ">")
				}
				filesDeny = false
			case isAccessSection(name):
				problem("<" + m[2] + " " + m[3] + ">")
			}
			stack = append(stack, section{name, strings.Trim(m[3], `"'`)})
			continue
		}
		m := htLineRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key, value := strings.ToLower(m[1]), strings.Trim(m[2], `"'`)
		words := strings.Fields(strings.ToLower(m[2]))
		if f := inFiles(); f != nil {
			// Inside <Files>: only "deny everyone" is translated; other access rules there
			// cannot be expressed per file.
			switch {
			case key == "require" && strings.Join(words, " ") == "all denied",
				key == "deny" && strings.Join(words, " ") == "from all":
				filesDeny = true
			case key == "order" || key == "satisfy":
				// "Order allow,deny" before "Deny from all": no effect on its own
			case isAccessDirective(key):
				problem("<" + f.name + " " + f.arg + "> " + m[1] + " " + m[2])
			}
			continue
		}
		switch key {
		case "authtype":
			r.authType = strings.ToLower(value)
			if r.authType != "basic" {
				problem("AuthType " + value)
			}
		case "authname":
			r.authName = value
		case "authuserfile":
			r.userFile = value
		case "authgroupfile", "authbasicprovider", "authdigestprovider":
			problem(m[1])
		case "satisfy":
			if strings.Join(words, " ") != "all" {
				problem("Satisfy " + m[2])
			}
		case "require":
			r.hasAuthz = true
			requires++
			switch {
			case len(words) == 1 && words[0] == "valid-user":
				r.validUser = true
			case len(words) >= 2 && words[0] == "user":
				for _, u := range strings.Fields(m[2])[1:] {
					if htUserRE.MatchString(u) {
						r.users = append(r.users, u)
					} else {
						problem("Require user " + u)
					}
				}
			case strings.Join(words, " ") == "all denied":
				r.denyAll = true
			case strings.Join(words, " ") == "all granted":
			case len(words) >= 2 && words[0] == "ip":
				for _, a := range words[1:] {
					if cidr := apacheAddress(a); cidr != "" {
						r.allow = append(r.allow, cidr)
					} else {
						problem("Require ip " + a)
					}
				}
			default:
				problem("Require " + m[2])
			}
		case "order":
			r.hasAuthz = true
			order = strings.Join(words, "")
			if order != "deny,allow" && order != "allow,deny" {
				problem("Order " + m[2])
			}
		case "allow", "deny":
			r.hasAuthz = true
			if !inCompat() {
				plainCompat = true
			}
			if len(words) < 2 || words[0] != "from" {
				problem(m[1] + " " + m[2])
				continue
			}
			for _, a := range words[1:] {
				if a == "all" {
					a = "ALL"
				} else if a = apacheAddress(a); a == "" {
					problem(m[1] + " from " + strings.Join(words[1:], " ") + " (host names and env= are not supported)")
					continue
				}
				if key == "allow" {
					allowFrom = append(allowFrom, a)
				} else {
					denyFrom = append(denyFrom, a)
				}
			}
		}
	}
	// Require (Apache 2.4) decides when present; Order/Allow/Deny is then the fallback for
	// Apache 2.2 inside <IfModule !mod_authz_core.c>.
	if requires > 0 {
		if plainCompat {
			// Apache 2.4 merges both kinds in ways that differ by module order: not guessed.
			problem("Require together with Allow/Deny lines")
		}
		if (r.validUser || len(r.users) > 0) && len(r.allow) > 0 {
			problem("Require ip together with a password (either one lets a client in on Apache)")
		}
		if r.denyAll {
			r.validUser, r.users, r.allow = false, nil, nil // denied wins
		}
		return r
	}
	if len(allowFrom) == 0 && len(denyFrom) == 0 {
		return r
	}
	allowAll, denyAllFrom := contains(allowFrom, "ALL"), contains(denyFrom, "ALL")
	switch {
	case allowAll && denyAllFrom:
		problem("Allow from all together with Deny from all")
	case denyAllFrom:
		// Deny from all, maybe Allow from <some>: those only, under "Order deny,allow".
		if len(allowFrom) == 0 || order == "allow,deny" {
			r.denyAll = true
		} else {
			r.allow = allowFrom
		}
	case allowAll:
		r.deny = denyFrom // Allow from all, Deny from <some>
	case order == "allow,deny":
		// no "Allow from all": only the allowed get in
		if len(denyFrom) > 0 {
			problem("Order allow,deny with both Allow and Deny addresses")
		}
		if r.allow = allowFrom; len(allowFrom) == 0 {
			r.denyAll = true
		}
	default:
		// Order deny,allow (Apache's default): everyone but the denied
		r.deny = denyFrom
	}
	return r
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func isAccessSection(name string) bool {
	switch name {
	case "limit", "limitexcept", "if", "elseif", "else", "requireall", "requireany", "requirenone":
		return true
	}
	return false
}

func isAccessDirective(key string) bool {
	switch key {
	case "require", "allow", "deny", "authtype", "authname", "authuserfile", "authgroupfile":
		return true
	}
	return false
}

// apacheAddress turns an Apache client address (1.2.3.4, 10.0.0.0/8, 192.168, ::1,
// 2001:db8::/32) into what OLS's accessControl takes, or "" for anything else (host names).
func apacheAddress(a string) string {
	if ip := net.ParseIP(a); ip != nil {
		return ip.String()
	}
	if _, n, err := net.ParseCIDR(a); err == nil {
		return n.String()
	}
	// A partial IPv4 address ("192.168" or "10.") is a prefix of whole octets.
	parts := strings.Split(strings.TrimSuffix(a, "."), ".")
	if len(parts) < 1 || len(parts) > 3 {
		return ""
	}
	octets := []string{"0", "0", "0", "0"}
	for i, p := range parts {
		if net.ParseIP("0.0.0."+p) == nil || (strings.HasPrefix(p, "0") && p != "0") {
			return ""
		}
		octets[i] = p
	}
	return strings.Join(octets, ".") + fmt.Sprintf("/%d", 8*len(parts))
}

// filesRegexp turns a <Files name> or <FilesMatch regexp> into a regexp on the request
// path's last part (the file name), anchored to a "/" before it, or "" when it cannot.
func filesRegexp(kind, arg string) string {
	if arg == "" || !htRegexSafeRE.MatchString(arg) {
		return ""
	}
	if kind == "files" {
		re := regexp.QuoteMeta(arg)
		// Apache wildcards in a name: * and ?, and [...] classes.
		re = strings.NewReplacer(`\*`, `[^/]*`, `\?`, `[^/]`, `\[`, `[`, `\]`, `]`).Replace(re)
		return filesEnd("/" + re + "$")
	}
	if strings.Contains(arg, "/") {
		return ""
	}
	re := "/[^/]*" + arg // unanchored at the start: the name may begin anywhere
	if strings.HasPrefix(arg, "^") {
		re = "/" + strings.TrimPrefix(arg, "^") // the name starts after a "/"
	}
	return filesEnd(re)
}

// filesEnd lets a name anchored at its end also match with PATH_INFO after it
// (/wp-config.php/x), as Apache's <Files> does; the result must compile.
func filesEnd(re string) string {
	if strings.HasSuffix(re, "$") && !strings.HasSuffix(re, `\$`) {
		re = strings.TrimSuffix(re, "$") + "(/|$)"
	}
	if _, err := regexp.Compile(re); err != nil {
		return ""
	}
	return re
}

// olsFolderAccess is one folder's merged rules, ready for OLS.
type olsFolderAccess struct {
	uri       string // "/old/admin/"
	dir       string // absolute folder
	rules     htaccessRules
	userFile  string // checked password file
	closedWhy string // translated as "deny everyone" because of this
}

// olsAccessScan walks a document root and returns the folders whose .htaccess (or a
// parent's) restricts access, and what could not be translated (path: reason). home bounds
// the password files OLS may read for this site.
func olsAccessScan(root, home string) (folders []olsFolderAccess, problems []string) {
	files := map[string]htaccessRules{}
	seen, capped := 0, false
	// Every folder counts, vendor/ and cache/ too (their .htaccess is often "Deny from
	// all"): a folder not looked at would be open on OLS.
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if seen++; seen > olsAccessMaxWalk {
			problems = append(problems, root+": too many files to check for .htaccess access rules")
			capped = true
			return fs.SkipAll
		}
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.Name() != ".htaccess" || !d.Type().IsRegular() {
			return nil
		}
		// O_NOFOLLOW|O_NONBLOCK: a symlink or FIFO swapped in after the listing cannot hang root.
		raw, err := readNoFollow(path)
		if err != nil {
			problems = append(problems, path+": unreadable ("+err.Error()+")")
			return nil
		}
		if htAccessAnyRE.Match(raw) {
			files[filepath.Dir(path)] = parseHtaccessAccess(string(raw))
		}
		return nil
	})
	dirs := make([]string, 0, len(files))
	for dir := range files {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs) // parents before children
	merged := map[string]htaccessRules{}
	for _, dir := range dirs {
		own := files[dir]
		for _, p := range own.problems {
			problems = append(problems, filepath.Join(dir, ".htaccess")+": "+p)
		}
		eff := own
		for parent := filepath.Dir(dir); parent != dir && (parent == root || strings.HasPrefix(parent, root+"/")); parent = filepath.Dir(parent) {
			p, ok := merged[parent]
			if !ok {
				continue
			}
			// The nearest parent with rules: its password settings carry down, and its
			// Require lines too unless this folder has its own.
			if eff.authType == "" {
				eff.authType = p.authType
			}
			if eff.authName == "" {
				eff.authName = p.authName
			}
			if eff.userFile == "" {
				eff.userFile = p.userFile
			}
			if !own.hasAuthz {
				eff.hasAuthz, eff.validUser, eff.users, eff.denyAll, eff.allow, eff.deny = p.hasAuthz, p.validUser, p.users, p.denyAll, p.allow, p.deny
			}
			eff.problems = append(append([]string{}, p.problems...), own.problems...)
			break
		}
		merged[dir] = eff
		rel, err := filepath.Rel(root, dir)
		if err != nil {
			continue
		}
		uri := "/"
		if rel != "." {
			uri = "/" + filepath.ToSlash(rel) + "/"
		}
		f := olsFolderAccess{uri: uri, dir: dir, rules: eff}
		if !htURIPathRE.MatchString(uri) || !htURIPathRE.MatchString(dir) {
			// The name never goes into the config: the nearest folder above it whose
			// name is safe is closed instead.
			problems = append(problems, strings.Map(printableRune, dir)+": a folder name the OpenLiteSpeed config cannot hold")
			f.uri, f.closedWhy = olsSafeAncestor(root, dir), "folder name"
			if f.uri == "" {
				continue // even the document root's path is unsafe: nothing can be written
			}
			f.dir = filepath.Join(root, filepath.FromSlash(strings.Trim(f.uri, "/")))
		}
		if len(eff.problems) > 0 && f.closedWhy == "" {
			f.closedWhy = "rules OpenLiteSpeed cannot apply"
		}
		if (eff.validUser || len(eff.users) > 0) && f.closedWhy == "" {
			f.userFile, f.closedWhy = olsPasswordFile(eff.userFile, home)
		}
		if f.rules.authName != "" && !htSafeNameRE.MatchString(f.rules.authName) {
			f.rules.authName = "Restricted"
		}
		folders = append(folders, f)
	}
	if capped && htURIPathRE.MatchString(root) {
		// Folders after the cap were not seen: close the whole site rather than serve them open.
		folders = append(folders, olsFolderAccess{uri: "/", dir: root, closedWhy: "too many files to check"})
	}
	return folders, problems
}

// olsAccessMaxWalk caps the access scan of one document root. A site past it is denied to
// everyone on OLS, and the switch refuses it.
const olsAccessMaxWalk = 1000000

// olsSafeAncestor returns the URI of the nearest folder at or above dir (inside root) whose
// URI and path the config can hold, or "" when not even root qualifies.
func olsSafeAncestor(root, dir string) string {
	for d := dir; d == root || strings.HasPrefix(d, root+"/"); d = filepath.Dir(d) {
		rel, err := filepath.Rel(root, d)
		if err != nil {
			return ""
		}
		uri := "/"
		if rel != "." {
			uri = "/" + filepath.ToSlash(rel) + "/"
		}
		if htURIPathRE.MatchString(uri) && htURIPathRE.MatchString(d) {
			return uri
		}
		if d == root {
			break
		}
	}
	return ""
}

// printableRune replaces control characters in a name that goes into a message.
func printableRune(r rune) rune {
	if r < 0x20 || r == 0x7f {
		return '?'
	}
	return r
}

// olsPasswordFile checks an AuthUserFile: inside the account's home, a regular file, no
// link on the way. A missing file is no problem: Apache then lets nobody in, and so does
// the "deny everyone" this gives.
func olsPasswordFile(path, home string) (file, closedWhy string) {
	if path == "" || !filepath.IsAbs(path) {
		return "", "no AuthUserFile"
	}
	clean := filepath.Clean(path)
	real, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", "password file missing"
	}
	if real != clean || !strings.HasPrefix(real, strings.TrimSuffix(home, "/")+"/") || !htURIPathRE.MatchString(real) {
		return "", "password file outside the home"
	}
	if info, err := os.Lstat(real); err != nil || !info.Mode().IsRegular() {
		return "", "password file missing"
	}
	return real, ""
}

// olsAccessProblems lists what the switch to OpenLiteSpeed cannot translate under a
// document root (empty: every rule is translated).
func olsAccessProblems(root, home string) []string {
	_, problems := olsAccessScan(root, home)
	return problems
}

// olsAccessBlocks renders the folders as OLS realms and contexts (for the end of the
// vhost) and the <Files> denials as rewrite rules (for the vhost's rewrite block).
//
// front tells whether OLS is the front server: behind a proxy it sees the proxy's address,
// so IP rules cannot work and their folder is closed instead.
func olsAccessBlocks(site olsSite, folders []olsFolderAccess, front bool) (contexts, rewrites string) {
	var c, w strings.Builder
	c.WriteString(olsAccessBegin + "\n")
	w.WriteString(olsFilesBegin + "\n")
	realms := map[string]string{}
	// One context per URI: a closed one (an unsafe sub-folder mapped onto its parent) wins.
	closed := map[string]bool{}
	for i := range folders {
		f := &folders[i]
		if !htURIPathRE.MatchString(f.uri) || !htURIPathRE.MatchString(f.dir) || !htURIPathRE.MatchString(f.userFile) {
			f.uri = "" // last resort: never write a value the config cannot hold
			continue
		}
		if !front && f.closedWhy == "" && (len(f.rules.allow) > 0 || len(f.rules.deny) > 0) {
			f.closedWhy = "IP rules while OpenLiteSpeed sits behind a proxy"
		}
		if f.closedWhy != "" || f.rules.denyAll {
			closed[f.uri] = true
		}
	}
	written := map[string]bool{}
	for _, f := range folders {
		if f.uri == "" {
			continue
		}
		r := f.rules
		for _, re := range r.deniedFiles {
			fmt.Fprintf(&w, "RewriteCond %%{REQUEST_URI} ^%s\nRewriteCond %%{REQUEST_URI} %s\nRewriteRule .* - [F,L]\n", regexp.QuoteMeta(f.uri), re)
		}
		needsAuth := r.validUser || len(r.users) > 0
		if f.closedWhy == "" && !needsAuth && !r.denyAll && len(r.allow) == 0 && len(r.deny) == 0 {
			continue // only <Files> rules, or "Require all granted"
		}
		isClosed := f.closedWhy != "" || r.denyAll
		if written[f.uri] || (closed[f.uri] && !isClosed) {
			continue
		}
		written[f.uri] = true
		realm := ""
		if needsAuth && f.closedWhy == "" {
			if realm = realms[f.userFile]; realm == "" {
				realm = fmt.Sprintf("otono-auth-%d", len(realms)+1)
				realms[f.userFile] = realm
				fmt.Fprintf(&c, "realm %s {\n  userDB  {\n    location              %s\n    maxCacheSize          200\n    cacheTimeout          60\n  }\n}\n\n", realm, f.userFile)
			}
		}
		fmt.Fprintf(&c, "context %s {\n  location                %s/\n  allowBrowse             1\n", f.uri, strings.TrimSuffix(f.dir, "/"))
		if f.closedWhy != "" || r.denyAll {
			c.WriteString("  accessControl  {\n    deny                  ALL\n  }\n")
			if f.closedWhy != "" {
				log.Printf("ols access %s%s: denied to everyone (%s)", site.Domain, f.uri, f.closedWhy)
			}
		} else {
			if realm != "" {
				name := r.authName
				if name == "" {
					name = "Restricted"
				}
				required := "valid-user"
				if !r.validUser {
					required = "user " + strings.Join(r.users, " ")
				}
				fmt.Fprintf(&c, "  realm                   %s\n  authName                %s\n  required                %s\n", realm, name, required)
			}
			if len(r.allow) > 0 {
				fmt.Fprintf(&c, "  accessControl  {\n    allow                 %s\n    deny                  ALL\n  }\n", strings.Join(r.allow, ", "))
			} else if len(r.deny) > 0 {
				fmt.Fprintf(&c, "  accessControl  {\n    allow                 ALL\n    deny                  %s\n  }\n", strings.Join(r.deny, ", "))
			}
		}
		// No rewrite block here: the vhost's rules (proxy check, dotfiles) and the
		// .htaccess rewrites keep applying in the folder.
		c.WriteString("  addDefaultCharset       off\n}\n\n")
	}
	c.WriteString(olsAccessEnd + "\n")
	w.WriteString(olsFilesEnd + "\n")
	return c.String(), w.String()
}

// olsWithAccess puts fresh access blocks into a vhost config in place of the old ones. A
// vhost without the markers (redirect-only) comes back unchanged.
func olsWithAccess(conf, contexts, rewrites string) string {
	replace := func(s, begin, end, block string) string {
		i := strings.Index(s, begin)
		if i < 0 {
			return s
		}
		j := strings.Index(s[i:], end)
		if j < 0 {
			return s
		}
		return s[:i] + block + strings.TrimPrefix(s[i+j+len(end):], "\n")
	}
	return replace(replace(conf, olsFilesBegin, olsFilesEnd, rewrites), olsAccessBegin, olsAccessEnd, contexts)
}

// olsSiteAccess renders a site's access blocks from its document root now.
func olsSiteAccess(site olsSite) (contexts, rewrites string) {
	empty := func() (string, string) {
		return olsAccessBegin + "\n" + olsAccessEnd + "\n", olsFilesBegin + "\n" + olsFilesEnd + "\n"
	}
	account, err := user.Lookup(site.User)
	if err != nil {
		return empty()
	}
	home := filepath.Clean(account.HomeDir)
	root, err := filepath.EvalSymlinks(filepath.Clean(site.Root))
	if err != nil || !strings.HasPrefix(root, home+"/") {
		return empty()
	}
	folders, _ := olsAccessScan(root, home)
	return olsAccessBlocks(site, folders, currentStack() == "openlitespeed")
}

// olsAccessRender renders every OLS site's access blocks now. It walks the document
// roots, so it runs without olsMu.
func olsAccessRender() map[string][2]string {
	blocks := map[string][2]string{}
	for _, site := range olsSites() {
		contexts, rewrites := olsSiteAccess(site)
		blocks[site.Safe] = [2]string{contexts, rewrites}
	}
	return blocks
}

// olsRefreshAccess puts the rendered blocks into the vhosts. It returns an undo that writes
// the previous files back (nil when nothing changed). The caller holds olsMu.
func olsRefreshAccess(blocks map[string][2]string) (undo func()) {
	previous := map[string][]byte{}
	for safe, b := range blocks {
		path := filepath.Join(olsVhosts, "otono-"+safe, "vhconf.conf")
		raw, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(raw), olsAccessBegin) {
			continue
		}
		next := olsWithAccess(string(raw), b[0], b[1])
		if next == string(raw) {
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if err := os.WriteFile(path, []byte(next), info.Mode().Perm()); err != nil {
			log.Printf("ols access %s: %v", safe, err)
			continue
		}
		previous[path] = raw
	}
	if len(previous) == 0 {
		return nil
	}
	return func() {
		for path, raw := range previous {
			_ = os.WriteFile(path, raw, 0640)
		}
	}
}
