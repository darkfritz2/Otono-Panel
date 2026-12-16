package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCPServerIP(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "cp"), 0755); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{"DNS=a.ro\nIP=198.51.100.145\n": "198.51.100.145", "IP=::1\n": "", "IP=1.2.3.4; rm\n": "", "": ""} {
		if err := os.WriteFile(filepath.Join(dir, "cp", "u"), []byte(in), 0644); err != nil {
			t.Fatal(err)
		}
		if got := cpServerIP(dir, "u"); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestParseCPanelZone(t *testing.T) {
	text := `; cPanel zone
$TTL 14400
example.ro.	86400	IN	SOA	ns3.old.ro.	admin.old.ro.	(
						2026112801 ;Serial Number
						3600 )
example.ro.	86400	IN	NS	ns4.old.ro.
example.ro.	14400	IN	A	198.51.100.145
example.ro.	14400	IN	MX	0	example.ro.
mail	14400	IN	CNAME	example.ro.
chat	14400	IN	A	198.51.100.145
default._domainkey.chat	14400	IN	TXT	"v=DKIM1\; k=rsa\; p=AB" "CD"
_caldav._tcp.chat	14400	IN	SRV	0	0	2079	example.ro.
	IN	TXT	"path=/"
other.org.	14400	IN	A	1.2.3.4
`
	recs, err := parseCPanelZone("example.ro", text)
	if err != nil {
		t.Fatal(err)
	}
	want := []cpZoneRecord{
		{"@", "NS", "ns4.old.ro", 86400, 0},
		{"@", "A", "198.51.100.145", 14400, 0},
		{"@", "MX", "example.ro", 14400, 0},
		{"mail", "CNAME", "example.ro", 14400, 0},
		{"chat", "A", "198.51.100.145", 14400, 0},
		{"default._domainkey.chat", "TXT", "v=DKIM1; k=rsa; p=ABCD", 14400, 0},
		{"_caldav._tcp.chat", "SRV", "0 0 2079 example.ro.", 14400, 0},
		{"_caldav._tcp.chat", "TXT", "path=/", 14400, 0},
	}
	if len(recs) != len(want) {
		t.Fatalf("got %d records: %+v", len(recs), recs)
	}
	for i := range want {
		if recs[i] != want[i] {
			t.Errorf("record %d: got %+v, want %+v", i, recs[i], want[i])
		}
	}
}
