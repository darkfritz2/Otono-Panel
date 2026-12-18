package api

import (
	"fmt"
	"strings"
	"testing"

	"otonopanel/v3/internal/store"
)

func TestParseZoneFile(t *testing.T) {
	records, bad := parseZoneFile("example.com", "$TTL 3600\n$ORIGIN example.com.\n"+
		"@\tIN\tSOA\tns1.example.com. admin.example.com. (\n\t2026010101 ; serial )\n\t3600\n\t900 604800 300 )\r\n"+
		"@ 1h IN NS ns1.example.com.\r\n"+
		"  IN NS ns2.example.com. ; second server\n"+
		"WWW IN 1d12h A 192.0.2.10 ; web\n"+
		"; comment\n"+
		"@ MX 10 mail.example.com.\n"+
		"@ 0 IN CAA 0 issue \"letsencrypt.org; a=b\"\n"+
		"_sip._tcp IN SRV 0 5 443 sip.example.com.\n"+
		"k1._domainkey IN TXT ( \"v=DKIM1; k=rsa; \" ; key\n  \"p=AB(C\\\"\\068\" )\n"+
		"_dmarc 14400 IN TXT v=DMARC1; p=none\n"+
		"_Dmarc.Example.com. IN TXT \"x\"\nexample.com. IN MX 5 mail\n*.sub IN CNAME @\n")
	if len(bad) > 0 {
		t.Fatalf("refused: %q", bad)
	}
	def := store.DefaultDNSTTL
	want := []zoneFileRecord{
		{"@", "NS", "ns1.example.com.", 3600, 0},
		{"@", "NS", "ns2.example.com.", def, 0},
		{"www", "A", "192.0.2.10", 129600, 0},
		{"@", "MX", "mail.example.com.", def, 10},
		{"@", "CAA", `0 issue "letsencrypt.org; a=b"`, def, 0},
		{"_sip._tcp", "SRV", "0 5 443 sip.example.com.", def, 0},
		{"k1._domainkey", "TXT", `v=DKIM1; k=rsa; p=AB(C"D`, def, 0},
		{"_dmarc", "TXT", "v=DMARC1; p=none", 14400, 0},
		{"_dmarc", "TXT", "x", def, 0},
		{"@", "MX", "mail.example.com.", def, 5},
		{"*.sub", "CNAME", "example.com.", def, 0},
	}
	if fmt.Sprint(records) != fmt.Sprint(want) {
		t.Fatalf("got  %v\nwant %v", records, want)
	}
	for _, line := range []string{
		"www -5 IN A 192.0.2.1",
		"www 99999999999999999999 IN A 192.0.2.1",
		"www 1x IN A 192.0.2.1",
		"www IN SSHFP 1 1 ABCD",
		"www IN A",
		"www",
		"  IN A 192.0.2.1", // no name before it
		"bad$name IN A 192.0.2.1",
		"www IN A 999.0.2.1",
		"@ IN TXT \"open",
		"@ IN TXT ( \"never closed\"",
		"@ IN MX 70000 mail.example.com.",
		"www.example.org. IN A 192.0.2.1",
		"$INCLUDE /etc/passwd",
		"$ORIGIN sub.example.com.",
	} {
		if records, bad := parseZoneFile("example.com", line); len(records) != 0 || len(bad) != 1 {
			t.Errorf("%q: records %v, bad %q", line, records, bad)
		}
	}
}

// What the export writes, the import reads back.
func TestQuotedTXTRoundTrip(t *testing.T) {
	for _, value := range []string{"", "a;b", `"a" "b"`, `"open`, `back\slash`, strings.Repeat("x", 254) + "ăîș" + strings.Repeat(`\"`, 300)} {
		if got, ok := joinTXT(quotedTXT(value)); !ok || got != value {
			t.Errorf("%q came back as %q", value, got)
		}
	}
}
