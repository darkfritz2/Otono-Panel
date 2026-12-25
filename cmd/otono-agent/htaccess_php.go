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

// phpNames are the extensions that the .htaccess of one folder gives to PHP.
type phpNames struct {
	uri        string // "/old/"
	extensions []string
}

// maxPHPNameFolders: with more folders than this the whole site refuses the extensions.
const maxPHPNameFolders = 500

var phpExtensionRE = regexp.MustCompile(`^\.?([a-z0-9_]{1,16})$`)

// htaccessPHPExtensions reads from .htaccess text which extensions it gives to PHP. The site's own .php
// is not among them.
// shortcut: a SetHandler inside <FilesMatch> is not seen here (Apache does refuse it); read those blocks
// when a site has one.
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

// mergePHPNames keeps the rules short enough for the web servers. A folder name that is very long or full of
// characters a config cannot hold (each makes the regexp slower) counts as the whole site, and so do too many folders.
func mergePHPNames(names []phpNames, whole bool) []phpNames {
	names = slices.Clone(names)
	all := []string{}
	for i, n := range names {
		if len(n.uri) > 1000 || len(htUnsafeRE.FindAllString(n.uri, 9)) > 8 {
			names[i].uri = "/"
		}
		all = append(all, n.extensions...)
	}
	if !whole && len(names) <= maxPHPNameFolders {
		return names
	}
	slices.Sort(all)
	all = slices.Compact(all)
	return []phpNames{{"/", all[:min(len(all), 100)]}}
}

// regexp matches the path of such a file in the folder or below it, up to the end of its name.
func (n phpNames) regexp() string {
	return olsURIRegexp(n.uri) + `(?:.*/)?[^/]+\.(?i:` + strings.Join(n.extensions, "|") + ")"
}

// nginxPHPNames is that refusal for a site that NGINX serves by itself; NGINX reads no .htaccess.
// shortcut: as the .htaccess files were at the last apply of the site; look again on a timer if sites
// that NGINX serves alone become common.
func nginxPHPNames(username, home, root string) string {
	out, err := userRun(username, home, 2*time.Minute, "", nil, "/bin/sh", "-c",
		`find "$1" -xdev -type f -name .htaccess -exec grep -HZaiE '^[[:space:]]*(AddHandler|AddType)[[:space:]].*application/x-httpd-[^[:space:]]*php' {} + 2>/dev/null; exit 0`, "find-handlers", root)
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
		b.WriteString("    location ~ \"" + n.regexp() + "$\" { deny all; }\n")
	}
	return b.String()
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
		if extensions := htaccessPHPExtensions(text); len(extensions) > 0 {
			names = append(names, phpNames{uri, extensions})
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
		r.WriteString("RewriteCond %{REQUEST_URI} " + n.regexp() + "(?=/|$)\nRewriteRule .* - [F,L]\n")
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
