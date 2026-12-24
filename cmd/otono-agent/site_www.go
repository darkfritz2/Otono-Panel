package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Every site also answers for www.<domain>, as on cPanel, unless that name is a site of its own.

// wwwName is the www. name that belongs to domain, or "" when there is none: a name that starts with
// www. already, one that gets too long, or the server's own host name (the catch-all serves that).
func wwwName(domain string) string {
	name := "www." + domain
	if strings.HasPrefix(domain, "www.") || len(name) > 253 || !domainRE.MatchString(name) {
		return ""
	}
	if host, _ := os.Hostname(); strings.EqualFold(host, name) {
		return ""
	}
	return name
}

// siteWWW is the www. name for a site of the panel; noWww says that it is a site of its own.
func siteWWW(payload map[string]any, domain string) string {
	if boolValue(payload, "noWww") {
		return ""
	}
	return wwwName(domain)
}

// suspendedWWW is siteWWW for a suspended site, whose page is written without a site payload.
func suspendedWWW(domain string) string {
	www := wwwName(domain)
	safe := "otono-" + strings.ReplaceAll(www, ".", "_")
	if www == "" || fileExists("/etc/httpd/conf.d/"+safe+".conf") || fileExists("/etc/nginx/conf.d/"+safe+".conf") || fileExists(filepath.Join(olsVhosts, safe)) {
		return ""
	}
	return www
}

// apacheNames is what follows ServerName, nginxNames what follows server_name.
func apacheNames(domain, www string) string {
	if www == "" {
		return domain
	}
	return domain + "\n    ServerAlias " + www
}

func nginxNames(domain, www string) string { return strings.TrimSpace(domain + " " + www) }

// olsWWWHeader starts the second line of a vhost file whose site answers for its www. name: the
// listener's map is rendered from these files (olsSites).
const olsWWWHeader = "# otono www="

// olsNames is the list of names of a site in a listener's map; sites are all sites of the server.
func olsNames(site olsSite, sites []olsSite) string {
	if site.WWW == "" || slices.ContainsFunc(sites, func(other olsSite) bool { return other.Domain == site.WWW }) {
		return site.Domain
	}
	return site.Domain + ", " + site.WWW
}

var (
	certbotDomainRE = regexp.MustCompile(`(?m)^\s*Domain:\s*(\S+)\s*$`)
	// certbotIntroRE is the line that lists every name asked for, whatever fails afterwards.
	certbotIntroRE = regexp.MustCompile(`(?m)^(Requesting|Renewing|Simulating) .*$`)
)

// certNamesLeft takes the extra names (www., mail.) that certbot could not check out of the list. Its
// report names them; without a report every extra name an error mentions goes. dropped is empty when the
// failure is not about an extra name, as for the limit of certificates or a network error.
func certNamesLeft(extra []string, out string) (left, dropped []string) {
	failed := map[string]bool{}
	for _, m := range certbotDomainRE.FindAllStringSubmatch(out, -1) {
		failed[strings.ToLower(m[1])] = true
	}
	if strings.Contains(out, "too many certificates") {
		return extra, nil
	}
	out = certbotIntroRE.ReplaceAllString(out, "")
	for _, name := range extra {
		if failed[name] || len(failed) == 0 && strings.Contains(out, name) {
			dropped = append(dropped, name)
		} else {
			left = append(left, name)
		}
	}
	return left, dropped
}
