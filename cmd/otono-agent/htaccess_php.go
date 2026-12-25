package main

// Files an .htaccess gives to PHP by another extension, such as cPanel's "AddHandler application/x-httpd-ea-php82
// .html". They do not run here, and without a refusal the web server would send their source. Apache refuses
// them by the handler's name (apachePHPNames); NGINX and OpenLiteSpeed by folder and extension.

import (
	"log"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// phpNames are the extensions and the names that the .htaccess of one folder gives to PHP.
type phpNames struct {
	uri        string // "/old/"
	extensions []string
	files      []string // regexps of filesRegexp: <FilesMatch> blocks with a SetHandler
}

// maxPHPNameRules: with more rules than this the whole site refuses the names of all folders.
const maxPHPNameRules = 500

var phpExtensionRE = regexp.MustCompile(`^\.?([a-z0-9_]{1,16})$`)

// htaccessPHPExtensions reads from .htaccess text which extensions it gives to PHP. The site's own .php
// is not among them.
func htaccessPHPExtensions(text string) (found []string) {
	for _, line := range strings.Split(text, "\n") {
		m := lswsHandlerRE.FindString(line)
		if m == "" {
			continue
		}
		for _, word := range strings.Fields(strings.TrimLeft(line[len(m):], "\"'")) {
			ext := phpExtensionRE.FindStringSubmatch(strings.ToLower(strings.Trim(word, "\"'")))
			if ext != nil && ext[1] != "php" && !slices.Contains(found, ext[1]) && len(found) < 100 {
				found = append(found, ext[1])
			}
		}
	}
	slices.Sort(found)
	return found
}

// htaccessPHPFiles reads which names .htaccess text gives to PHP with a SetHandler (or ForceType) in a
// <Files> or <FilesMatch> block, as regexps of filesRegexp.
// shortcut: a pattern that filesRegexp cannot translate is passed over, and so is one that also fits a plain
// word, or a SetHandler outside such a block: here a rule on names would refuse every address without
// an extension (/about) that a rewrite leads to index.php.
func htaccessPHPFiles(text string) (found []string) {
	var open []string // the regexps of the blocks around this line
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if m := htSectionRE.FindStringSubmatch(line); m != nil {
			switch name := strings.ToLower(m[2]); {
			case name != "files" && name != "filesmatch":
			case m[1] == "":
				open = append(open, filesRegexp(name, strings.Trim(m[3], `"'`)))
			case len(open) > 0:
				open = open[:len(open)-1]
			}
			continue
		}
		if len(open) == 0 || !lswsHandlerRE.MatchString(line) || !phpFilesHandlerRE.MatchString(line) {
			continue
		}
		if re := open[len(open)-1]; re != "" && !fitsPlainWord(re) && !slices.Contains(found, re) && len(found) < 100 {
			found = append(found, re)
		}
	}
	return found
}

var phpFilesHandlerRE = regexp.MustCompile(`(?i)^(SetHandler|ForceType)\s`)

// fitsPlainWord: the regexp of filesRegexp fits an address without an extension. One that Go cannot read counts.
func fitsPlainWord(re string) bool {
	plain, err := regexp.Compile(strings.NewReplacer("(?<=/)", "(?:/)", "(?=/|$)", "(?:/|$)").Replace(re))
	return err != nil || plain.MatchString("/about") || plain.MatchString("/a-page_2")
}

// mergePHPNames keeps the rules short enough for the web servers. A folder name that is very long or full of
// characters a config cannot hold (each makes the regexp slower) counts as the whole site, and so do too many folders.
func mergePHPNames(names []phpNames, whole bool) []phpNames {
	names = slices.Clone(names)
	all, files, rules := []string{}, []string{}, 0
	for i, n := range names {
		if len(n.uri) > 1000 || len(htUnsafeRE.FindAllString(n.uri, 9)) > 8 {
			names[i].uri = "/"
		}
		all, files = append(all, n.extensions...), append(files, n.files...)
		rules += 1 + len(n.files)
	}
	if !whole && rules <= maxPHPNameRules {
		return names
	}
	slices.Sort(all)
	all = slices.Compact(all)
	slices.Sort(files)
	files = slices.Compact(files)
	return []phpNames{{"/", all[:min(len(all), 100)], files[:min(len(files), 100)]}}
}

// regexps match the path of such a file in the folder or below it, up to the end of its name. A block often
// names .php beside the others: .php does run here, so an address with a .php file in it never matches.
// shortcut: nor does a file of a folder whose own name ends in .php; an address does not show the difference.
func (n phpNames) regexps() (found []string) {
	if len(n.extensions) > 0 {
		found = append(found, olsURIRegexp(n.uri)+`(?:.*/)?[^/]+\.(?i:`+strings.Join(n.extensions, "|")+")(?=/|$)")
	}
	for _, re := range n.files {
		found = append(found, olsURIRegexp(n.uri)+`(?!(?:.*/)?[^/]*\.php(?:/|$))(?:.*/)?[^/]*`+re)
	}
	return found
}

// nginxPHPNames is that refusal for a site that NGINX serves by itself; NGINX reads no .htaccess.
// shortcut: as the .htaccess files were at the last apply of the site; look again on a timer if sites
// that NGINX serves alone become common.
func nginxPHPNames(username, home, root string) string {
	out, err := userRun(username, home, 2*time.Minute, "", nil, "/bin/sh", "-c",
		`find "$1" -xdev -type f -name .htaccess -exec grep -HZaiE '^[[:space:]]*((AddHandler|AddType|SetHandler|ForceType)[[:space:]].*application/x-httpd-[^[:space:]]*php|<[[:space:]]*/?[[:space:]]*Files)' {} + 2>/dev/null; exit 0`, "find-handlers", root)
	if err != nil {
		log.Printf("nginx: PHP handler lines in .htaccess of %s: %v", root, err)
	}
	return nginxPHPNameRules(out, root)
}

// nginxPHPNameRules renders the rules from what grep found.
func nginxPHPNameRules(out, root string) string {
	names := grepPHPNames(out, root)
	if len(names) == 0 {
		return ""
	}
	b := strings.Builder{}
	for _, n := range mergePHPNames(names, len(out) >= 1<<20) { // userRun cuts there
		for _, re := range n.regexps() {
			// Inside quotes NGINX reads two backslashes as one.
			b.WriteString("    location ~ \"" + strings.ReplaceAll(re, `\\`, `\\\\`) + "\" { deny all; }\n")
		}
	}
	return b.String()
}

func htaccessPHPNames(uri, text string) phpNames {
	return phpNames{uri, htaccessPHPExtensions(text), htaccessPHPFiles(text)}
}

// grepPHPNames reads "file NUL line" pairs, as grep -HZ prints them.
func grepPHPNames(out, root string) (names []phpNames) {
	lines := map[string]string{}
	for _, entry := range strings.Split(out, "\n") {
		file, line, ok := strings.Cut(entry, "\x00")
		if ok && strings.HasPrefix(file, root+"/") {
			lines[strings.TrimPrefix(filepath.Dir(file), root)+"/"] += line + "\n"
		}
	}
	for uri, text := range lines {
		if n := htaccessPHPNames(uri, text); len(n.extensions)+len(n.files) > 0 {
			names = append(names, n)
		}
	}
	slices.SortFunc(names, func(a, b phpNames) int { return strings.Compare(a.uri, b.uri) })
	return names
}

const (
	olsPHPNamesBegin = "  # otono-htaccess-php begin (generated from .htaccess: htaccess_php.go)"
	olsPHPNamesEnd   = "  # otono-htaccess-php end"
)

// olsPHPNames renders that refusal for OpenLiteSpeed, which ignores such handler lines: a rule for each
// folder (403), and for the top folder also a handler with nobody behind it (503), as a rewrite in
// .htaccess or an index page leads to a file without asking the rules again.
// shortcut: in a sub-folder a file that only a rewrite leads to still goes out; OpenLiteSpeed has no
// handlers for a single folder.
func olsPHPNames(names []phpNames) (handler, rules string) {
	h, r := strings.Builder{}, strings.Builder{}
	h.WriteString(olsPHPNamesBegin + "\n")
	for _, n := range mergePHPNames(names, false) {
		for _, re := range n.regexps() {
			r.WriteString("RewriteCond %{REQUEST_URI} " + re + "\nRewriteRule .* - [F,L]\n")
		}
		if n.uri != "/" {
			continue
		}
		own := slices.DeleteFunc(slices.Clone(n.extensions), func(ext string) bool { return slices.Contains(strings.Split(olsRefusedExtensions, ","), ext) })
		if len(own) > 0 {
			h.WriteString("  add                     fcgi:otono-refused " + strings.Join(own, ",") + "\n")
		}
	}
	h.WriteString(olsPHPNamesEnd + "\n")
	return h.String(), r.String()
}
