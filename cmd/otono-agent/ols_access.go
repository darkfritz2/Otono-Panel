package main

// .htaccess access control on OpenLiteSpeed. OLS reads only rewrite rules from .htaccess;
// it ignores AuthType, Require, Order/Allow/Deny and <Files>. Left alone, a password-
// protected folder would turn public after a switch. So the agent translates those rules
// into OLS's own config for the folder (docs/WEB_SERVER.md):
//
//   - a password (AuthType Basic, AuthName, AuthUserFile, Require valid-user | user ...)
//     becomes a realm (the same htpasswd file) and a context with "required";
//   - Require all denied, Require ip, Require local, Order/Allow/Deny from become the context's
//     accessControl lists;
//   - <Files>/<FilesMatch> blocks that deny every client become rewrite [F] rules;
//   - blocks that let everyone in become exceptions to those rules, and to the denial of the
//     whole folder, which is then a rewrite rule too (a context has no exceptions).
//
// Rules are merged down the folders as Apache does: a sub-folder keeps its parent's
// password settings unless it sets its own, and its own Require lines replace the parent's.
// <RequireAll> is translated where a context can say the same (a password and addresses must both fit
// there), <RequireAny> around Require lines as those lines alone, "Satisfy any" where its result is one rule (everyone, or only the password).
// What cannot be translated (Require group/env/expr, an address or a password, <Limit>, <If>,
// RequireNone) is named by olsAccessProblems: the stack switch refuses it. So are host names: Apache
// looks up the client's name for each request, and OLS compares addresses only.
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
	"slices"
	"sort"
	"strconv"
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
	files                        []fileRule
	kind                         int // which Apache module's rules these are (byRequire, byAllow)
	satisfyAny                   bool
	open                         bool // Satisfy any with Allow from all: everyone, whatever a parent asks
	problems                     []string
}

// fileRule is a <Files> or <FilesMatch> block that denies everyone, or lets everyone in.
type fileRule struct {
	re   string // regexp on a part of the request path (filesRegexp)
	open bool
	kind int
}

// localAddresses is Require local. Apache also counts a request from the server's own address as local;
// that one stays closed here, as an address in the config would outlive a change of it.
var localAddresses = []string{"127.0.0.0/8", "::1"}

// Apache asks two modules, and both must let a client in: mod_authz_core (Require) and
// mod_access_compat (Order, Allow, Deny). A rule of one never lifts a denial by the other.
const (
	byRequire = 1
	byAllow   = 2
)

var (
	htLineRE     = regexp.MustCompile(`^\s*(\S+)\s*(.*?)\s*$`)
	htSectionRE  = regexp.MustCompile(`(?i)^<\s*(/?)\s*([a-z]+)\s*(.*?)\s*>$`)
	htSafeNameRE = regexp.MustCompile(`^[A-Za-z0-9 ._,:()'-]{1,80}$`)
	htUserRE     = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	htURIPathRE  = regexp.MustCompile(`^[A-Za-z0-9._~/-]*$`) // a path OLS config can hold as is
	htUnsafeRE   = regexp.MustCompile(`[^A-Za-z0-9._~/-]+`)
	// Modules that this Apache has: only inside these does an <IfModule> block let anyone in.
	htModuleRE    = regexp.MustCompile(`^(mod_(authz_core|authz_host|access_compat|rewrite|headers|setenvif|mime|dir)\.c|(authz_core|authz_host|access_compat|rewrite|headers|setenvif|mime|dir)_module)$`)
	noRepeatRE    = regexp.MustCompile(`(\\b|\(\?[a-zA-Z-]*\))$`) // Go lets these be repeated, PCRE does not
	htRegexSafeRE = regexp.MustCompile(`^[^\s"'>]{1,500}$`)
	htRepeatRE    = regexp.MustCompile(`^\{([0-9]{1,2})(,([0-9]{0,2}))?\}`)
	htVersionRE   = regexp.MustCompile(`^(>=|>|<=|<|==?)?\s*([0-9]{1,2})\.([0-9]{1,2})$`)
	// A look back is only taken for plain text: PCRE wants a fixed length there.
	htLookBackRE = regexp.MustCompile(`\(\?<[!=]([A-Za-z0-9_-]|\\[.-])+\)`)
	// Go has no lookarounds: read as plain groups they still show whether the rest of a pattern is sound.
	htLookAround = strings.NewReplacer("(?<!", "(?:", "(?<=", "(?:", "(?!", "(?:", "(?=", "(?:")
	// Any line that may be about access (wider than htaccessAccessRE): a "Require local"
	// left out here would leave its folder open on OLS.
	htAccessAnyRE = regexp.MustCompile(`(?im)^\s*(<\s*files|<\s*limit|<\s*if\b|<\s*require|auth[a-z]*\s|require\s|satisfy\s|allow\s|deny\s|order\s)`)
)

// parseHtaccessAccess reads the access directives of one .htaccess. Directives inside
// <IfModule> count (the module checks are for Apache builds; the access rules are what
// the owner meant). Only directives about access are looked at.
func parseHtaccessAccess(text string) htaccessRules {
	var r htaccessRules
	type section struct {
		name, arg string
		requires  int // Require lines before a <RequireAny>
	}
	var stack []section
	order, orderDenies := "", false // orderDenies: "Order allow,deny", whose default is to refuse
	var allowFrom, denyFrom []string
	filesDeny, filesOpen, filesMaybe := 0, 0, 0 // byRequire | byAllow; maybe: a denial Apache skips, counted when it is the only rule
	filesOrder := false                         // "Order allow,deny" in this <Files>
	tooMany := false
	// "Order allow,deny" and "Allow from all" in a section that Apache may or may not read: the first
	// without the second could be a denial. Per file, and for the folder.
	var maybe, filesMaybeRead struct{ order, allowAll bool }
	requires := 0
	var all [][]string // the Require lines of a <RequireAll>
	allBlocks := 0
	sureCompat := true   // Apache reads every Order, Allow and Deny line here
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
	// sure: Apache does read this line. An <IfModule> of another module may be skipped.
	sure := func() bool {
		for _, sec := range stack {
			if sec.name != "files" && sec.name != "filesmatch" && sec.name != "requireall" && sec.name != "requireany" && (sec.name != "ifmodule" || !htModuleRE.MatchString(sec.arg)) {
				return false
			}
		}
		return true
	}
	// skipped: Apache does not read this line, as it has the module of an <IfModule !...>.
	skipped := func() bool {
		for _, sec := range stack {
			if module, not := strings.CutPrefix(sec.arg, "!"); not && sec.name == "ifmodule" && htModuleRE.MatchString(module) {
				return true
			}
		}
		return false
	}
	inAll := func() bool {
		return slices.ContainsFunc(stack, func(sec section) bool { return sec.name == "requireall" })
	}
	inFiles := func() *section {
		for i := len(stack) - 1; i >= 0; i-- {
			if n := stack[i].name; n == "files" || n == "filesmatch" {
				return &stack[i]
			}
		}
		return nil
	}
	var unread []string // open sections of an <IfVersion> that does not hold, itself included: Apache reads none of it
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := htSectionRE.FindStringSubmatch(line)
		if len(unread) > 0 {
			switch last := len(unread) - 1; {
			case m == nil:
			case m[1] == "":
				unread = append(unread, strings.ToLower(m[2]))
			case strings.ToLower(m[2]) == unread[last]:
				unread = unread[:last]
			default:
				problem("</" + m[2] + "> closes nothing") // Apache answers 500
			}
			continue
		}
		if m != nil {
			name := strings.ToLower(m[2])
			if m[1] == "/" {
				if len(stack) > 0 {
					top := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					if top.name == "requireall" && !inAll() {
						for _, p := range r.requireAll(all) {
							problem(p)
						}
						all = nil
					}
					if top.name == "requireany" && top.requires == requires {
						problem("<RequireAny> without a line that lets someone in")
					}
					if top.name == "files" || top.name == "filesmatch" {
						filesOrder = filesOrder || filesMaybeRead.order && !filesMaybeRead.allowAll
						if filesOrder && filesDeny&byAllow == 0 && filesOpen&byAllow == 0 {
							filesDeny |= byAllow // "Order allow,deny" alone lets nobody in
						}
						if filesDeny == 0 && filesOpen == 0 {
							filesDeny = filesMaybe
						}
						if filesDeny&filesOpen != 0 {
							problem("<" + top.name + " " + top.arg + "> denies and allows everyone")
						} else if filesDeny|filesOpen != 0 {
							re := filesRegexp(top.name, top.arg)
							if len(r.files) == olsAccessMaxFiles {
								if !tooMany {
									problem("too many <Files> blocks")
								}
								tooMany = true
							} else if re == "" {
								problem("<" + top.name + " " + top.arg + "> (pattern not supported)")
							} else if filesDeny != 0 {
								r.files = append(r.files, fileRule{re, false, filesDeny}) // the other module's "everyone" does not help
							} else {
								r.files = append(r.files, fileRule{re, true, filesOpen})
							}
						}
						filesDeny, filesOpen, filesMaybe, filesOrder = 0, 0, 0, false
						filesMaybeRead.order, filesMaybeRead.allowAll = false, false
					}
				}
				continue
			}
			switch {
			case name == "ifmodule":
			case name == "ifversion":
				if read, known := apacheVersion(m[3]); known && !read {
					unread = []string{name}
					continue
				}
			case name == "files" || name == "filesmatch":
				if inFiles() != nil {
					problem("nested <" + m[2] + ">")
				}
				filesDeny, filesOpen, filesMaybe, filesOrder = 0, 0, 0, false
				filesMaybeRead.order, filesMaybeRead.allowAll = false, false
			case name == "requireall" && sure() && inFiles() == nil && !inAll():
				allBlocks++
				requires++
				r.hasAuthz = true
			case name == "requireany" && sure() && inFiles() == nil && !inAll():
				// Apache reads the Require lines of a file as if they stood in a <RequireAny>.
			case isAccessSection(name):
				problem("<" + m[2] + " " + m[3] + ">")
			}
			arg := strings.Trim(m[3], `"'`)
			if _, known := apacheVersion(m[3]); name == "ifversion" && known {
				// Decided by the server alone, like an <IfModule> of a module it has.
				name, arg = "ifmodule", "mod_authz_core.c"
			}
			stack = append(stack, section{name, arg, requires})
			continue
		}
		m = htLineRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key, value := strings.ToLower(m[1]), strings.Trim(m[2], `"'`)
		words := strings.Fields(strings.ToLower(m[2]))
		if f := inFiles(); f != nil {
			// Inside <Files>: only "deny everyone" and "let everyone in" are translated; other
			// access rules there cannot be expressed per file.
			kind := byAllow
			if key == "require" {
				kind = byRequire
			}
			switch all := strings.Join(words, " "); {
			case key == "require" && all == "all denied", key == "deny" && all == "from all":
				if skipped() {
					filesMaybe |= kind
				} else {
					filesDeny |= kind
				}
			case key == "require" && all == "all granted", key == "allow" && all == "from all":
				if sure() {
					filesOpen |= kind
				} else if key == "allow" {
					filesMaybeRead.allowAll = true
				}
			case key == "order":
				if strings.Join(words, "") == "allow,deny" {
					filesOrder = filesOrder || sure()
					filesMaybeRead.order = filesMaybeRead.order || !sure() && !skipped()
				} else if strings.Join(words, "") != "deny,allow" {
					problem("<" + f.name + " " + f.arg + "> " + m[1] + " " + m[2])
				}
			case key == "satisfy" && all == "all":
			case isAccessDirective(key):
				problem("<" + f.name + " " + f.arg + "> " + m[1] + " " + m[2])
			}
			continue
		}
		if inAll() && key == "require" {
			if !sure() {
				problem("Require " + m[2] + " in a section that Apache may skip")
			}
			all = append(all, strings.Fields(m[2]))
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
			switch r.satisfyAny = strings.Join(words, " ") == "any"; {
			case !r.satisfyAny && strings.Join(words, " ") != "all":
				problem("Satisfy " + m[2])
			case r.satisfyAny && !sure():
				problem("Satisfy any in a section that Apache may skip")
			}
		case "require":
			if strings.Join(words, " ") == "all granted" && !sure() {
				continue // Apache may skip it: the parent folder's rules stay
			}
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
			case strings.Join(words, " ") == "local":
				r.allow = append(r.allow, localAddresses...)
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
			sureCompat = sureCompat && sure()
			if !sure() {
				maybe.order = maybe.order || !skipped() && strings.Join(words, "") == "allow,deny"
				continue
			}
			order = strings.Join(words, "")
			if order != "deny,allow" && order != "allow,deny" {
				problem("Order " + m[2])
			}
			r.hasAuthz = true
			orderDenies = order == "allow,deny"
			plainCompat = plainCompat || orderDenies
		case "allow", "deny":
			sureCompat = sureCompat && sure()
			if key == "allow" && !sure() {
				if strings.Join(words, " ") == "from all" {
					maybe.allowAll = true
				} else if !skipped() {
					problem(m[1] + " " + m[2] + " in a section that Apache may skip")
				}
				continue
			}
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
	// Rules of these sections are read at the closing tag: without it they would be lost and the
	// folder open. Apache answers 500 for such a file.
	for _, sec := range stack {
		if sec.name == "requireall" || sec.name == "requireany" || sec.name == "files" || sec.name == "filesmatch" {
			problem("<" + sec.name + "> is not closed")
		}
	}
	if len(unread) > 0 {
		problem("<IfVersion> is not closed")
	}
	if maybe.order && !maybe.allowAll && len(denyFrom) == 0 {
		problem("Order allow,deny in a section that Apache may skip")
	}
	if allBlocks > 0 && requires > 1 {
		problem("<RequireAll> beside other Require lines")
	}
	if r.satisfyAny {
		// One of the two modules is enough. Only the cases with a single answer are translated.
		everyone := len(denyFrom) == 0 && (contains(allowFrom, "ALL") || len(allowFrom) == 0 && order == "deny,allow")
		nobody := len(allowFrom) == 0 && (contains(denyFrom, "ALL") || len(denyFrom) == 0 && orderDenies)
		switch {
		case !sureCompat || len(r.files) > 0:
			problem("Satisfy any with <Files> blocks, or with lines that Apache may skip")
		case everyone:
			return htaccessRules{hasAuthz: true, satisfyAny: true, open: true, kind: byRequire | byAllow, problems: r.problems}
		case nobody && requires > 0:
			plainCompat = false // the Require lines alone decide
		default:
			problem("Satisfy any")
		}
	}
	// Require (Apache 2.4) decides when present; Order/Allow/Deny is then the fallback for
	// Apache 2.2 inside <IfModule !mod_authz_core.c>.
	if requires > 0 {
		r.kind = byRequire
		if r.satisfyAny {
			r.kind |= byAllow
		}
		if plainCompat {
			// Apache 2.4 merges both kinds in ways that differ by module order: not guessed.
			problem("Require together with Allow/Deny lines")
		}
		if (r.validUser || len(r.users) > 0) && len(r.allow) > 0 && allBlocks == 0 {
			problem("Require ip together with a password (either one lets a client in on Apache)")
		}
		if r.denyAll {
			r.validUser, r.users, r.allow, r.deny = false, nil, nil, nil // denied wins
		}
		return r
	}
	if r.hasAuthz {
		r.kind = byAllow
	}
	if len(allowFrom) == 0 && len(denyFrom) == 0 {
		r.denyAll = orderDenies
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

// requireAll adds the lines of a <RequireAll>, which must all hold, and returns what a context cannot
// say. One line's addresses or users are alternatives, so two such lines would be an intersection.
func (r *htaccessRules) requireAll(lines [][]string) (problems []string) {
	refuse := func(why string) { problems = append(problems, "<RequireAll> "+why) }
	lets, logins, addresses := 0, 0, 0 // lines that let someone in
	for _, line := range lines {
		words := strings.Fields(strings.ToLower(strings.Join(line, " ")))
		text := strings.Join(words, " ")
		switch {
		case text == "all granted":
			lets++
		case text == "all denied":
			lets++
			r.denyAll = true
		case text == "valid-user":
			logins++
			r.validUser = true
		case text == "local":
			addresses++
			r.allow = append(r.allow, localAddresses...)
		case len(words) >= 2 && words[0] == "user":
			logins++
			for _, u := range line[1:] {
				if !htUserRE.MatchString(u) {
					refuse("Require user " + u)
				}
				r.users = append(r.users, u)
			}
		case len(words) >= 2 && words[0] == "ip", len(words) >= 3 && words[0] == "not" && words[1] == "ip":
			list, from := &r.allow, words[1:]
			if words[0] == "not" {
				list, from = &r.deny, words[2:]
			} else {
				addresses++
			}
			for _, a := range from {
				cidr := apacheAddress(a)
				if cidr == "" {
					refuse("Require " + text)
				}
				*list = append(*list, cidr)
			}
		default:
			refuse("Require " + text)
		}
	}
	switch {
	case lets+logins+addresses == 0:
		refuse("without a line that lets someone in")
	case logins > 1 || addresses > 1:
		refuse("with several user or ip lines")
	case addresses > 0 && len(r.deny) > 0:
		refuse("with Require ip and Require not ip")
	}
	return problems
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
	case "require", "allow", "deny", "satisfy", "authtype", "authname", "authuserfile", "authgroupfile":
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

// apacheVersion tells whether Apache reads an <IfVersion> section. Every supported server has Apache 2.4 with
// a patch level above 0, and a version without one counts as patch level 0: "= 2.4" and "<= 2.4" do not hold.
// known is false for a patch level, a regexp and a negation.
func apacheVersion(condition string) (read, known bool) {
	m := htVersionRE.FindStringSubmatch(condition)
	if m == nil {
		return false, false
	}
	major, _ := strconv.Atoi(m[2])
	minor, _ := strconv.Atoi(m[3])
	newer := major < 2 || major == 2 && minor <= 4 // this Apache is newer than that version
	switch m[1] {
	case ">", ">=":
		return newer, true
	case "<", "<=":
		return !newer, true
	}
	return false, true
}

// expandRepeats writes [0-9a-f]{3} as [0-9a-f][0-9a-f][0-9a-f], as the web servers' configs give braces a
// meaning of their own. "" when it cannot: a repeated group, a brace in a name, over 99 times, a very long result.
func expandRepeats(re string) string {
	if !strings.ContainsAny(re, "{}") {
		return re
	}
	out, atom := "", -1 // atom: where the last thing that can be repeated starts
	for i := 0; i < len(re); i++ {
		if len(out) > 2000 {
			return ""
		}
		switch re[i] {
		case '{':
			m := htRepeatRE.FindStringSubmatch(re[i:])
			if m == nil || atom < 0 {
				return ""
			}
			i += len(m[0]) - 1
			if i+1 < len(re) && strings.IndexByte("?*+{", re[i+1]) >= 0 {
				return "" // a{3}? is not a repeat of the expanded text
			}
			unit := out[atom:]
			from, _ := strconv.Atoi(m[1])
			to, _ := strconv.Atoi(m[3])
			out = out[:atom] + strings.Repeat(unit, from)
			switch {
			case m[2] == ",":
				out += unit + "*"
			case m[2] != "" && to < from:
				return ""
			case m[2] != "":
				// Nested, so that a name that does not match is not tried in 2^n ways.
				out += strings.Repeat("(?:"+unit, to-from) + strings.Repeat(")?", to-from)
			}
			atom = -1
		case '}':
			return ""
		case '\\':
			if i++; i == len(re) || re[i] == '{' || re[i] == '}' {
				return ""
			}
			atom, out = len(out), out+re[i-1:i+1]
		case '[':
			end := strings.IndexByte(re[i:], ']')
			if end < 0 || strings.ContainsAny(re[i:i+end], `{}\`) {
				return ""
			}
			atom, out = len(out), out+re[i:i+end+1]
			i += end
		case '(', ')', '|', '*', '+', '?', '^', '$':
			atom, out = -1, out+re[i:i+1]
		default:
			atom, out = len(out), out+re[i:i+1]
		}
	}
	if len(out) > 2000 {
		return ""
	}
	return out
}

// filesRegexp turns a <Files name> or <FilesMatch regexp> into a regexp (PCRE) that finds the name in
// a request path, or "" when it cannot. Any part of the path may be the file: what follows is its
// PATH_INFO (/wp-config.php/x), as for Apache.
func filesRegexp(kind, arg string) string {
	if re, ok := strings.CutPrefix(arg, "~"); ok && kind == "files" { // <Files ~ "regexp">
		kind, arg = "filesmatch", strings.Trim(strings.TrimSpace(re), `"'`)
	}
	if arg == "" || !htRegexSafeRE.MatchString(arg) || strings.Contains(arg, "/") {
		return ""
	}
	if kind == "files" {
		if strings.ContainsAny(arg, `[]\`) {
			return "" // shortcut: character classes in a name are refused; write a <FilesMatch>
		}
		arg = "^" + strings.NewReplacer(`\*`, `[^/]*`, `\?`, `.`).Replace(regexp.QuoteMeta(arg)) + "$"
	}
	if arg = expandRepeats(arg); arg == "" || strings.Count(arg, "<") != len(htLookBackRE.FindAllString(arg, -1)) {
		return ""
	}
	if _, err := regexp.Compile(htLookAround.Replace(arg)); err != nil {
		return ""
	}
	// The name starts and ends at a "/" of the path, and "." must not cross one.
	var b strings.Builder
	class := false
	for i := 0; i < len(arg); i++ {
		c := arg[i]
		if !class && strings.IndexByte("*+?", c) >= 0 && noRepeatRE.MatchString(arg[:i]) {
			return ""
		}
		switch {
		case c == '\\':
			// Only escapes that mean the same in Go and PCRE and do not anchor (\A) or quote (\Q).
			if i++; i == len(arg) || (isAlnum(arg[i]) && !strings.ContainsRune("dwsb", rune(arg[i]))) {
				return ""
			}
			b.WriteString(arg[i-1 : i+1])
		case class:
			if c == '[' {
				return "" // [[:alpha:]] and the like
			}
			class = c != ']'
			b.WriteByte(c)
		case c == '[':
			class = true
			b.WriteByte(c)
			if i+1 < len(arg) && arg[i+1] == '^' {
				i++
				b.WriteString("^/")
				if i+1 < len(arg) && arg[i+1] == '-' { // "/-_" would be a range
					i++
					b.WriteString(`\-`)
				}
			}
			if i+1 < len(arg) && arg[i+1] == ']' {
				return ""
			}
		case c == '^':
			b.WriteString("(?<=/)")
			if strings.HasPrefix(arg[i+1:], "(?!") {
				// "All but" matches the name of a folder on the way too. The file is the last name, or one
				// with a dot (only a script takes a PATH_INFO).
				b.WriteString(`(?=[^/]*(?:$|\.[^/]*(?:$|/)))`)
			}
		case c == '$':
			b.WriteString("(?=/|$)")
		case c == '.':
			b.WriteString("[^/]")
		default:
			b.WriteByte(c)
		}
	}
	return "(?:" + b.String() + ")"
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// olsFolderAccess is one folder's merged rules, ready for OLS.
type olsFolderAccess struct {
	uri       string // "/old/admin/"
	own       bool   // its .htaccess has its own Require or Allow/Deny lines
	dir       string // absolute folder
	rules     htaccessRules
	userFile  string // checked password file
	closedWhy string // translated as "deny everyone" because of this
}

// olsAccessScan walks a document root and returns the folders whose .htaccess (or a
// parent's) restricts access, and what could not be translated (path: reason). home bounds
// the password files OLS may read for this site.
func olsAccessScan(root, home string) (folders []olsFolderAccess, problems []string) {
	return olsScan(root, home, func(string, string) {})
}

// olsScan is olsAccessScan; each also gets the folder and the text of every .htaccess.
func olsScan(root, home string, each func(dir, text string)) (folders []olsFolderAccess, problems []string) {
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
		each(filepath.Dir(path), string(raw))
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
	blocks := 0
	for _, rules := range files {
		blocks += len(rules.files)
	}
	if blocks > olsAccessMaxBlocks || len(files) > olsAccessMaxFolders {
		why := "too many .htaccess access rules in the site"
		return []olsFolderAccess{{uri: "/", dir: root, closedWhy: why}}, append(problems, root+": "+why)
	}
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
			if p.satisfyAny && (own.hasAuthz || own.satisfyAny) && !own.open {
				problem := "access rules in a folder below one with Satisfy any"
				problems = append(problems, filepath.Join(dir, ".htaccess")+": "+problem)
				own.problems = append(own.problems, problem)
			}
			if own.open && (p.validUser || len(p.users) > 0) {
				// An OLS context cannot drop the password of the one above: it keeps asking for it.
				problems = append(problems, filepath.Join(dir, ".htaccess")+": Satisfy any that opens a folder below one with a password")
				own.hasAuthz, own.open, own.satisfyAny = false, false, false
				eff.open, eff.satisfyAny = false, false
			}
			restricts := p.denyAll || p.validUser || len(p.users)+len(p.allow)+len(p.deny) > 0
			if own.hasAuthz && restricts && p.kind&^own.kind != 0 {
				// The parent's rules are the other module's: they still count.
				if own.validUser || len(own.users)+len(own.allow)+len(own.deny) > 0 {
					problem := "Require together with Allow/Deny lines (one of them in a folder above)"
					problems = append(problems, filepath.Join(dir, ".htaccess")+": "+problem)
					own.problems = append(own.problems, problem)
				}
				own.hasAuthz = own.denyAll
			}
			if own.denyAll && p.denyAll {
				eff.kind |= p.kind // a file is open only when both modules open it
			}
			if !own.hasAuthz {
				eff.kind, eff.satisfyAny, eff.open = p.kind, p.satisfyAny, p.open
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
		restricted := eff.validUser || len(eff.users) > 0 || len(eff.allow) > 0 || len(eff.deny) > 0
		for _, rule := range own.files {
			if rule.open && restricted {
				// Apache lets everyone read such a file without the folder's password or address.
				p := "a <Files> block that lets everyone in, in a folder with a password or address rules"
				problems = append(problems, filepath.Join(dir, ".htaccess")+": "+p)
				eff.problems = append(eff.problems, p)
				break
			}
		}
		f := olsFolderAccess{uri: uri, dir: dir, own: own.hasAuthz, rules: eff}
		if f.unsafeName() && restricted && !eff.denyAll {
			// A password or address rule needs a context, which cannot hold this name.
			problems = append(problems, strings.Map(printableRune, dir)+": a folder name the OpenLiteSpeed config cannot hold")
			f.closedWhy = "folder name"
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
	if capped {
		// Folders after the cap were not seen: close the whole site rather than serve them open.
		folders = append(folders, olsFolderAccess{uri: "/", dir: root, closedWhy: "too many files to check"})
	}
	return folders, problems
}

// olsAccessMaxWalk caps the access scan of one document root. A site past it is denied to
// everyone on OLS, and the switch refuses it.
const olsAccessMaxWalk = 1000000

// olsAccessMaxSize caps the config made from one site's .htaccess files: every denied file repeats the
// files opened after it. A site past it is denied to everyone.
const olsAccessMaxSize = 4 << 20

// Caps on the <Files> blocks of one .htaccess and of one site, and on the folders with rules. The switch refuses a site past them.
const (
	olsAccessMaxFiles   = 200
	olsAccessMaxBlocks  = 2000
	olsAccessMaxFolders = 5000
)

// unsafeName says that the config cannot hold the folder's name in a context (a space, a quote,
// non-ASCII). Such a folder is closed with a rewrite rule, which matches the name by olsURIRegexp.
func (f olsFolderAccess) unsafeName() bool {
	return !htURIPathRE.MatchString(f.uri) || !htURIPathRE.MatchString(f.dir)
}

// olsURIRegexp is the start of a request path as a regexp. Each run of characters the config cannot
// hold becomes [^/]+: it matches them raw and percent-encoded (and closes a folder named alike too).
func olsURIRegexp(uri string) string {
	parts := htUnsafeRE.Split(uri, -1)
	for i, part := range parts {
		parts[i] = regexp.QuoteMeta(part)
	}
	return "^" + strings.Join(parts, "[^/]+")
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
		if !front && f.closedWhy == "" && (len(f.rules.allow) > 0 || len(f.rules.deny) > 0) {
			f.closedWhy = "IP rules while OpenLiteSpeed sits behind a proxy"
		}
		if f.closedWhy != "" || f.rules.denyAll {
			closed[f.uri] = true
		}
	}
	written := map[string]bool{}
	for _, f := range folders {
		if c.Len()+w.Len() > olsAccessMaxSize {
			return olsAccessBlocks(site, []olsFolderAccess{{uri: "/", dir: site.Root, closedWhy: "too many .htaccess rules"}}, front)
		}
		r := f.rules
		for i, rule := range r.files {
			if c.Len()+w.Len() > olsAccessMaxSize {
				break
			}
			if !rule.open {
				// Apache applies the blocks from the top folder down, each file from its first line:
				// the last one that names the file counts.
				olsDenyRule(&c, &w, f, rule.re, append(olsOpenFiles(f, r.files[i+1:], rule.kind), olsOpenBelow(f, folders, rule.kind)...), nil)
			}
		}
		needsAuth := r.validUser || len(r.users) > 0
		if f.closedWhy == "" && !needsAuth && !r.open && !r.denyAll && len(r.allow) == 0 && len(r.deny) == 0 {
			continue // only <Files> rules, or "Require all granted"
		}
		isClosed := f.closedWhy != "" || r.denyAll
		if written[f.uri] || (closed[f.uri] && !isClosed) {
			continue
		}
		written[f.uri] = true
		if isClosed {
			// A folder closed for everyone keeps the files its own, a parent's or a sub-folder's
			// .htaccess opens. Then, or with a name a context cannot hold, a rewrite rule closes it.
			var open []string
			if f.closedWhy == "" {
				open = append(olsOpenAbove(f, folders, r.kind), olsOpenBelow(f, folders, r.kind)...)
				open = append(open, olsOpenFiles(f, r.files, r.kind)...)
			}
			if len(open) > 0 || f.unsafeName() || f.closedWhy == "" && olsOpenedBelow(f, folders) {
				if f.closedWhy != "" {
					log.Printf("ols access %s%q: denied to everyone (%s)", site.Domain, f.uri, f.closedWhy)
				}
				olsDenyRule(&c, &w, f, "", open, folders)
				continue
			}
		}
		// The one guard for a context: the folder's name goes into the config as it is, and the
		// account chose that name. A closed folder of such a name got its rewrite rule above; an
		// open one gets nothing and keeps the rules of the folder above it.
		if f.unsafeName() {
			log.Printf("ols access %s%q: no rule of its own, the config cannot hold the folder's name", site.Domain, f.uri)
			continue
		}
		realm := ""
		if needsAuth && f.closedWhy == "" {
			if realm = realms[f.userFile]; realm == "" {
				realm = fmt.Sprintf("otono-auth-%d", len(realms)+1)
				realms[f.userFile] = realm
				fmt.Fprintf(&c, "realm %s {\n  userDB  {\n    location              %s\n    maxCacheSize          200\n    cacheTimeout          60\n  }\n}\n\n", realm, f.userFile)
			}
		}
		fmt.Fprintf(&c, "context %s {\n  location                %s/\n  allowBrowse             1\n", f.uri, strings.TrimSuffix(f.dir, "/"))
		if isClosed {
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
			} else if r.open {
				c.WriteString("  accessControl  {\n    allow                 ALL\n  }\n")
			}
		}
		// No rewrite block here: the vhost's rules (proxy check, dotfiles) and the
		// .htaccess rewrites keep applying in the folder.
		c.WriteString("  addDefaultCharset       off\n}\n\n")
	}
	if c.Len()+w.Len() > olsAccessMaxSize {
		return olsAccessBlocks(site, []olsFolderAccess{{uri: "/", dir: site.Root, closedWhy: "too many .htaccess rules"}}, front)
	}
	if front && site.PageCache {
		olsCachedPages(&c, &w, written)
	}
	c.WriteString(olsAccessEnd + "\n")
	w.WriteString(olsFilesEnd + "\n")
	return c.String(), w.String()
}

// olsCachePath is wp-content/cache of a WordPress in the root or in a folder.
const olsCachePath = "^/(?:(?!wp-content/)[^/]+/)*wp-content/cache/"

// olsCachedPages serves the compressed files that WordPress cache plugins write (W3 Total Cache, WP Rocket,
// WP Super Cache: index.html_gzip, index.html.gz). Their .htaccess leads a visitor to such a file and names its
// type and encoding with AddType and AddEncoding, which OpenLiteSpeed ignores: the browser downloaded the page.
//
// A context replaces the rules of the site's .htaccess for its files. So nobody may ask for such a file by its
// own name, and a folder with an access rule (own: the contexts written so far) keeps its context instead.
// shortcut: gzip only; add _br and .br when a customer's cache plugin writes Brotli.
func olsCachedPages(c, w *strings.Builder, own map[string]bool) {
	except := ""
	uris := []string{}
	for uri := range own {
		uris = append(uris, uri)
	}
	sort.Strings(uris) // the same config for the same rules
	for _, uri := range uris {
		if uri == "/" {
			return
		}
		if strings.Contains(uri, "/wp-content/") && !strings.HasSuffix(uri, "/wp-content/") && !strings.Contains(uri, "/wp-content/cache/") {
			continue // cannot hold a cache folder that olsCachePath matches
		}
		except += lookahead("!", olsURIRegexp(uri))
	}
	if len(except) > 4000 {
		return // no room in one expression: the files stay as they are
	}
	w.WriteString("RewriteCond %{REQUEST_URI} " + olsCachePath + ".*\\.(?:html|xml|css|js)(?:_gzip|\\.gz)$\nRewriteRule .* - [F,L]\n")
	for _, t := range [][2]string{{"html", "text/html"}, {"xml", "text/xml"}, {"css", "text/css"}, {"js", "application/javascript"}} {
		// no-gzip: OpenLiteSpeed would compress the file a second time.
		fmt.Fprintf(c, "context exp:%s%s.*\\.%s(?:_gzip|\\.gz)$ {\n  allowBrowse             1\n  addMIMEType             %s %s_gzip, %s gz\n  addDefaultCharset       off\n"+
			"  rewrite  {\n    enable                1\n    rules                 <<<END_encoded\nRewriteRule .* - [E=no-gzip:1]\nEND_encoded\n  }\n"+
			"  extraHeaders            <<<END_encoded\nContent-Encoding: gzip\nVary: Accept-Encoding\nEND_encoded\n}\n\n", except, olsCachePath, t[0], t[1], t[0], t[1])
	}
}

// olsOpenedBelow tells whether a sub-folder of f is open to everyone by its own .htaccess (Require all granted).
// It has no context of its own, so one that closes f would close it too.
func olsOpenedBelow(f olsFolderAccess, folders []olsFolderAccess) bool {
	return slices.ContainsFunc(folders, func(g olsFolderAccess) bool {
		r := g.rules
		return g.own && g.uri != f.uri && strings.HasPrefix(g.uri, f.uri) && g.closedWhy == "" &&
			!r.denyAll && !r.validUser && len(r.users)+len(r.allow)+len(r.deny) == 0
	})
}

// olsOpenFiles returns the files that rules of f open, as regexps on the whole request path. A folder
// with an unsafe name gives none (its files stay closed): its regexp could match another folder. Only
// rules of the module that denied count (denied: byRequire, byAllow).
func olsOpenFiles(f olsFolderAccess, rules []fileRule, denied int) []string {
	var open []string
	for _, rule := range rules {
		if rule.open && rule.kind&denied == denied && !f.unsafeName() {
			open = append(open, olsURIRegexp(f.uri)+"(.*/)?(?=[^/]*$)[^/]*"+rule.re) // the last part only
		}
	}
	return open
}

func olsOpenBelow(f olsFolderAccess, folders []olsFolderAccess, denied int) []string {
	var open []string
	for _, g := range folders {
		if g.uri != f.uri && strings.HasPrefix(g.uri, f.uri) {
			open = append(open, olsOpenFiles(g, g.rules.files, denied)...)
		}
	}
	return open
}

func olsOpenAbove(f olsFolderAccess, folders []olsFolderAccess, denied int) []string {
	var open []string
	for _, g := range folders {
		if g.uri != f.uri && strings.HasPrefix(f.uri, g.uri) {
			open = append(open, olsOpenFiles(g, g.rules.files, denied)...)
		}
	}
	return open
}

// olsDenyRule denies the folder f, or only its files that match file, but for the open ones.
// Sub-folders with rules of their own are left to those when folders is given. The rules are
// written twice: as rewrite rules, and as a regexp context, which also holds for a path that a
// rewrite rule of the site (RewriteRule ^(.*)$ public/$1) leads into the folder.
func olsDenyRule(c, w *strings.Builder, f olsFolderAccess, file string, open []string, folders []olsFolderAccess) {
	match, except := []string{olsURIRegexp(f.uri)}, []string{}
	if file != "" {
		match = append(match, file)
	}
	for _, g := range folders {
		if g.own && g.uri != f.uri && strings.HasPrefix(g.uri, f.uri) && !g.unsafeName() {
			except = append(except, olsURIRegexp(g.uri))
		}
	}
	if len(open) > 0 {
		// An open name after another file's (/secret.php/logo.png) runs that file: such a path stays
		// closed. shortcut: so does an open file in a sub-folder with a dot in its name.
		olsDeny(c, w, append(match[:len(match):len(match)], olsURIRegexp(f.uri)+`(.*/)?[^/]*\.[^/]*/`), except)
	}
	olsDeny(c, w, match, append(except, open...))
}

// olsDeny denies the request paths that match every regexp of match and none of except.
func olsDeny(c, w *strings.Builder, match, except []string) {
	var b strings.Builder
	b.WriteString("^")
	for _, m := range match {
		w.WriteString("RewriteCond %{REQUEST_URI} " + m + "\n")
		b.WriteString(lookahead("=", m))
	}
	for _, m := range except {
		w.WriteString("RewriteCond %{REQUEST_URI} !" + m + "\n")
		b.WriteString(lookahead("!", m))
	}
	w.WriteString("RewriteRule .* - [F,L]\n")
	// shortcut: a regexp with braces or quotes cannot be a context's name; the rewrite rule alone
	// closes those files. Give each a context without them if a site needs it.
	if re := strings.ReplaceAll(b.String(), " ", `\x20`); !strings.ContainsAny(re, "{}\"'`\t") {
		c.WriteString("context exp:" + re + " {\n  allowBrowse             1\n  accessControl  {\n    deny                  ALL\n  }\n}\n\n")
	}
}

// lookahead tests re on the whole path; one that is not anchored may match anywhere in it.
func lookahead(kind, re string) string {
	if !strings.HasPrefix(re, "^") {
		re = ".*(?:" + re + ")"
	}
	return "(?" + kind + "(?:" + re + "))"
}

// olsWithAccess puts fresh access blocks into a vhost config in place of the old ones. A
// vhost without the markers (redirect-only) comes back unchanged.
func olsWithAccess(conf string, blocks [3]string) string {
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
	conf = replace(replace(conf, olsFilesBegin, olsFilesEnd, blocks[1]), olsAccessBegin, olsAccessEnd, blocks[0])
	return replace(conf, olsPHPNamesBegin, olsPHPNamesEnd, blocks[2])
}

// olsSiteAccess renders what a site's .htaccess files ask for, from its document root now: the contexts,
// the rewrite rules and the refused extensions.
func olsSiteAccess(site olsSite) [3]string {
	noNames, _ := olsPHPNames(nil)
	empty := [3]string{olsAccessBegin + "\n" + olsAccessEnd + "\n", olsFilesBegin + "\n" + olsFilesEnd + "\n", noNames}
	account, err := user.Lookup(site.User)
	if err != nil {
		return empty
	}
	home := filepath.Clean(account.HomeDir)
	root, err := filepath.EvalSymlinks(filepath.Clean(site.Root))
	if err != nil || !strings.HasPrefix(root, home+"/") {
		return empty
	}
	var names []phpNames
	folders, _ := olsScan(root, home, func(dir, text string) {
		site.PageCache = site.PageCache || strings.Contains(text, "wp-content/cache/")
		if n := htaccessPHPNames(strings.TrimPrefix(dir, root)+"/", text); len(n.extensions)+len(n.files) > 0 {
			names = append(names, n)
		}
	})
	contexts, rewrites := olsAccessBlocks(site, folders, currentStack() == "openlitespeed")
	handler, rules := olsPHPNames(names)
	return [3]string{contexts, strings.Replace(rewrites, olsFilesEnd, rules+olsFilesEnd, 1), handler}
}

// olsAccessRender renders every OLS site's access blocks now. It walks the document
// roots, so it runs without olsMu.
func olsAccessRender() map[string][3]string {
	blocks := map[string][3]string{}
	for _, site := range olsSites() {
		blocks[site.Safe] = olsSiteAccess(site)
	}
	return blocks
}

// olsRefreshAccess puts the rendered blocks into the vhosts. It returns an undo that writes
// the previous files back (nil when nothing changed). The caller holds olsMu.
func olsRefreshAccess(blocks map[string][3]string) (undo func()) {
	previous := map[string][]byte{}
	for safe, b := range blocks {
		path := filepath.Join(olsVhosts, "otono-"+safe, "vhconf.conf")
		raw, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(raw), olsAccessBegin) {
			continue
		}
		next := olsWithAccess(string(raw), b)
		if next == string(raw) {
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if err := writeFileSynced(path, []byte(next), info.Mode().Perm()); err != nil {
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
