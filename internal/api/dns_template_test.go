package api

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"otonopanel/v3/internal/store"
)

// starterRecords is the code that made the records of a new zone before the template: the standard
// template must give the same.
func starterRecords(domain, ip string, nameservers []string) [][4]any {
	address := addressType(ip)
	records := [][4]any{}
	for _, ns := range nameservers {
		records = append(records, [4]any{"@", "NS", ns, 0})
	}
	for _, ns := range nameservers {
		if name, inside := strings.CutSuffix(ns, "."+domain); inside && name != "mail" {
			records = append(records, [4]any{name, address, ip, 0})
		}
	}
	return append(records, [][4]any{
		{"@", address, ip, 0},
		{"www", "CNAME", domain, 0},
		{"mail", address, ip, 0},
		{"@", "MX", "mail." + domain, 10},
		{"autoconfig", "CNAME", "mail." + domain, 0},
		{"autodiscover", "CNAME", "mail." + domain, 0},
		{"@", "TXT", "v=spf1 a mx ~all", 0},
	}...)
}

func TestStandardTemplateAsBefore(t *testing.T) {
	if checked, problem := checkZoneTemplate(standardZoneTemplate); problem != "" || !reflect.DeepEqual(checked, standardZoneTemplate) {
		t.Fatalf("the standard template is refused or changed: %s", problem)
	}
	const d = "example.com"
	for _, ip := range []string{"192.0.2.1", "2001:db8::1"} {
		for _, ns := range [][]string{{"ns1.host.net", "ns2.host.net"}, {"ns1." + d, "ns2." + d}, {"mail." + d}, {"ns1.notexample.com"}, {"ns1." + d, "b.host.net", "c.host.net"}} {
			want := []zoneRecord{}
			for _, r := range starterRecords(d, ip, ns) {
				want = append(want, zoneRecord{r[0].(string), r[1].(string), r[2].(string), store.DefaultDNSTTL, r[3].(int)})
			}
			got := renderZone(standardZoneTemplate, d, ip, ns, []string{ip})
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s %v:\n got %v\nwant %v", ip, ns, got, want)
			}
			if problem := zoneProblem(d, got); problem != "" {
				t.Errorf("%s %v: %s", ip, ns, problem)
			}
		}
	}
	if got := filterTemplate(standardZoneTemplate, false, false); len(got) != 5 {
		t.Errorf("SPF and autoconfig turned off: %v", got)
	}
}

func TestZoneTemplateChecks(t *testing.T) {
	ns := zoneRecord{Name: "@", Type: "NS", Content: "{nameserver}"}
	a := zoneRecord{Name: "@", Type: "A", Content: "{ip}"}
	good := map[string][]zoneRecord{
		"standard":      standardZoneTemplate,
		"spf macro":     {ns, a, {Name: "@", Type: "TXT", Content: "v=spf1 ip4:{ip} exists:%{i}._spf.{domain} -all"}},
		"srv":           {ns, a, {Name: "sip", Type: "A", Content: "{ip}"}, {Name: "_sip._tcp", Type: "SRV", Content: "0 5 5060 sip.{domain}"}},
		"wildcard mail": {ns, {Name: "*", Type: "A", Content: "{ip}"}, {Name: "@", Type: "MX", Content: "{mailhost}", Priority: 10}},
		"caa and ttl":   {ns, a, {Name: "@", Type: "CAA", Content: `0 issue "letsencrypt.org"`, TTL: 300}},
		"own ns":        {{Name: "@", Type: "NS", Content: "dns.{domain}"}, a},
	}
	for name, template := range good {
		checked, problem := checkZoneTemplate(template)
		if problem != "" {
			t.Errorf("%s refused: %s", name, problem)
			continue
		}
		for _, servers := range [][]string{{"ns1.example.com", "ns2.example.com"}, {"ns1.example.net"}} {
			bindAccepts(t, name, renderZone(checked, "example.com", "192.0.2.10", servers, []string{"192.0.2.10"}))
		}
	}
	bad := map[string][]zoneRecord{
		"empty":            {},
		"no ns":            {a},
		"unknown word":     {ns, a, {Name: "x", Type: "TXT", Content: "{server}"}},
		"nameserver in mx": {ns, a, {Name: "@", Type: "MX", Content: "{nameserver}"}},
		"apex cname":       {ns, {Name: "@", Type: "CNAME", Content: "www.{domain}"}},
		"cname and a":      {ns, a, {Name: "www", Type: "A", Content: "{ip}"}, {Name: "www", Type: "CNAME", Content: "{domain}"}},
		"mx to nothing":    {ns, a, {Name: "@", Type: "MX", Content: "{mailhost}"}},
		"mx to cname":      {ns, a, {Name: "mail", Type: "CNAME", Content: "{domain}"}, {Name: "@", Type: "MX", Content: "{mailhost}"}},
		"short host":       {ns, a, {Name: "www", Type: "CNAME", Content: "@"}},
		"twice":            {ns, a, a},
		"two spf":          {ns, a, {Name: "@", Type: "TXT", Content: "v=spf1 a -all"}, {Name: "@", Type: "TXT", Content: "v=spf1 mx -all"}},
		"newline":          {ns, a, {Name: "x", Type: "TXT", Content: "a\nb"}},
		"directive":        {ns, a, {Name: "$include", Type: "TXT", Content: "a"}},
		"empty label":      {ns, a, {Name: "a..b", Type: "TXT", Content: "a"}},
		"ttl":              {ns, a, {Name: "x", Type: "TXT", Content: "a", TTL: 5}},
		"priority":         {ns, a, {Name: "@", Type: "MX", Content: "mx.example.net", Priority: 70000}},
		"type":             {ns, a, {Name: "x", Type: "PTR", Content: "a.example.net"}},
		"caa flags":        {ns, a, {Name: "@", Type: "CAA", Content: `999 issue "x"`}},
		"aaaa with ip":     {ns, a, {Name: "x", Type: "AAAA", Content: "{ip}"}},
	}
	for name, template := range bad {
		if _, problem := checkZoneTemplate(template); problem == "" {
			t.Errorf("%s accepted", name)
		}
	}
}

// bindAccepts lets BIND's own checker confirm what zoneProblem accepts, where it is installed.
func bindAccepts(t *testing.T, name string, records []zoneRecord) {
	t.Helper()
	if _, err := exec.LookPath("named-checkzone"); err != nil {
		return
	}
	text := "$TTL 14400\n@ IN SOA ns1.example.net. hostmaster.example.com. (1 3600 900 604800 300)\n"
	for _, r := range records { // as the agent's dns.apply writes them
		switch r.Type {
		case "TXT":
			r.Content = quotedTXT(r.Content)
		case "MX":
			r.Content = fmt.Sprint(r.Priority, " ", r.Content, ".")
		case "CNAME", "NS":
			r.Content += "."
		}
		text += fmt.Sprintf("%s %d IN %s %s\n", r.Name, r.TTL, r.Type, r.Content)
	}
	file := filepath.Join(t.TempDir(), "zone")
	if err := os.WriteFile(file, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("named-checkzone", "example.com", file).CombinedOutput(); err != nil {
		t.Errorf("%s: %s\n%s", name, out, text)
	}
}

// With servers that only answer DNS, ns1 and ns2 are those servers; the site stays where it is.
func TestZoneWithSeparateNameServers(t *testing.T) {
	got := map[string]string{}
	for _, r := range renderZone(standardZoneTemplate, "example.com", "192.0.2.1", []string{"ns1.example.com", "ns2.example.com", "ns3.example.com"}, []string{"198.51.100.1", "2001:db8::2"}) {
		if r.Type == "A" || r.Type == "AAAA" {
			got[r.Name] = r.Type + " " + r.Content
		}
	}
	want := map[string]string{"@": "A 192.0.2.1", "mail": "A 192.0.2.1", "ns1": "A 198.51.100.1", "ns2": "AAAA 2001:db8::2", "ns3": "A 198.51.100.1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
}

func TestMissingZoneRecords(t *testing.T) {
	wanted := renderZone(standardZoneTemplate, "example.com", "192.0.2.1", []string{"ns1.host.net"}, nil)
	existing := []zoneRecord{
		{Name: "@", Type: "NS", Content: "ns9.other.net"},
		{Name: "@", Type: "A", Content: "198.51.100.7"}, // the site is elsewhere
		{Name: "www", Type: "A", Content: "198.51.100.7"},
		{Name: "autoconfig", Type: "CNAME", Content: "mail.other.net"},
		{Name: "@", Type: "TXT", Content: "v=spf1 include:other.net -all"},
	}
	names := func(records []zoneRecord) []string {
		out := []string{}
		for _, r := range records {
			out = append(out, r.Name+" "+r.Type)
		}
		return out
	}
	add, skipped := missingZoneRecords("example.com", existing, wanted)
	if want := []string{"mail A", "@ MX", "autodiscover CNAME"}; !slices.Equal(names(add), want) {
		t.Errorf("got %v want %v", names(add), want)
	}
	if len(skipped) != 1 || !strings.HasPrefix(skipped[0], "www CNAME") {
		t.Errorf("skipped %v", skipped)
	}
	// Mail elsewhere stays there.
	add, _ = missingZoneRecords("example.com", append(slices.Clone(existing), zoneRecord{Name: "@", Type: "MX", Content: "mx.other.net"}), wanted)
	if slices.Contains(names(add), "@ MX") {
		t.Error("a second MX was added")
	}
	// A mail name that is a CNAME cannot take the MX.
	add, skipped = missingZoneRecords("example.com", append(slices.Clone(existing), zoneRecord{Name: "mail", Type: "CNAME", Content: "ghs.other.net"}), wanted)
	if !slices.Equal(names(add), []string{"autodiscover CNAME"}) || len(skipped) != 3 {
		t.Errorf("mail is a CNAME: add %v skipped %v", add, skipped)
	}
	if add, _ := missingZoneRecords("example.com", wanted, wanted); len(add) != 0 {
		t.Errorf("a complete zone got %v", add)
	}
}

func TestTTLFilter(t *testing.T) {
	if where, args, problem := ttlFilter(300, []string{"A", "MX"}); problem != "" || where != "ttl<>? AND type IN (?,?)" || len(args) != 3 {
		t.Errorf("%q %v %q", where, args, problem)
	}
	for _, bad := range []struct {
		ttl   int
		types []string
	}{{59, nil}, {604801, nil}, {0, nil}, {300, []string{"A) OR (1=1"}}} {
		if _, _, problem := ttlFilter(bad.ttl, bad.types); problem == "" {
			t.Errorf("accepted %v", bad)
		}
	}
}
