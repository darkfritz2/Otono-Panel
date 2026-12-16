package store

import (
	"net"
	"regexp"
	"strconv"
	"strings"
)

var (
	dnsHostRE = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.?$`)
	dnsCAARE  = regexp.MustCompile(`^[0-9]{1,3} [a-zA-Z0-9]{1,15} "[^"\\]*"$`)
)

// DNSContentOK checks a record's content for its type. The agent's dns.apply writes the
// content of A, AAAA, CNAME, MX, NS, SRV and CAA into the zone file as it is, and one bad line
// makes named-checkzone refuse the whole zone: every later edit of the zone then fails too.
// Host names may be "@" (the zone itself), relative or end in a dot.
func DNSContentOK(typ, content string) bool {
	if content == "" || strings.ContainsAny(content, "\r\n") {
		return false
	}
	host := func(h string) bool {
		return h == "@" || (len(h) <= 254 && dnsHostRE.MatchString(strings.ToLower(h)))
	}
	switch typ {
	case "A":
		ip := net.ParseIP(content)
		return ip != nil && ip.To4() != nil && !strings.Contains(content, ":")
	case "AAAA":
		return net.ParseIP(content) != nil && strings.Contains(content, ":")
	case "CNAME", "MX", "NS":
		return host(content)
	case "SRV":
		f := strings.Fields(content)
		if len(f) != 4 {
			return false
		}
		for _, n := range f[:3] {
			if v, err := strconv.Atoi(n); err != nil || v < 0 || v > 65535 {
				return false
			}
		}
		return f[3] == "." || host(f[3])
	case "CAA":
		return dnsCAARE.MatchString(content)
	case "TXT":
		return len(content) <= 4000
	}
	return false
}
