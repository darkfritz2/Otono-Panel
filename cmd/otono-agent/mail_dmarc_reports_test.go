package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDMARCParse(t *testing.T) {
	end := time.Now().Add(-time.Hour).Unix()
	doc := fmt.Sprintf(`<?xml version="1.0" encoding="windows-1252"?><feedback><report_metadata><org_name>Example Org</org_name><report_id>r1</report_id><date_range><begin>1</begin><end>%d</end></date_range></report_metadata>
<policy_published><domain>A.test</domain><p>none</p></policy_published>
<record><row><source_ip>192.0.2.1</source_ip><count>2</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>a.test</header_from></identifiers></record>
<record><row><source_ip>nonsense</source_ip><count>2</count></row></record>
<record><row><source_ip>2001:db8::1</source_ip><count>9</count></row></record></feedback>`, end)
	var gz, zipped bytes.Buffer
	g := gzip.NewWriter(&gz)
	_, _ = g.Write([]byte(doc))
	_ = g.Close()
	z := zip.NewWriter(&zipped)
	f, _ := z.Create("r.xml")
	_, _ = f.Write([]byte(doc))
	_ = z.Close()
	for name, raw := range map[string][]byte{"xml": []byte(doc), "gzip": gz.Bytes(), "zip": zipped.Bytes()} {
		b64 := base64.StdEncoding.EncodeToString(raw)
		for _, message := range []string{
			"Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64,
			"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b\r\nContent-Type: application/zip\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64 + "\r\n--b--\r\n",
		} {
			r, err := dmarcParse(message)
			if err != nil || r.Domain != "a.test" || r.Org != "Example Org" || len(r.Rows) != 2 || r.Rows[0].Count != 9 || r.Rows[1].SPF != "fail" {
				t.Fatalf("%s: %+v, %v", name, r, err)
			}
		}
	}
	// A small zip that unpacks to a very large document is read cheaply.
	var bomb bytes.Buffer
	z = zip.NewWriter(&bomb)
	f, _ = z.Create("r.xml")
	_, _ = f.Write([]byte("<feedback>" + strings.Repeat("<record/>", 1<<20)))
	_ = z.Close()
	start := time.Now()
	if _, err := dmarcParse("Content-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(bomb.Bytes())); err == nil || time.Since(start) > time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
	if _, err := dmarcParse("Subject: hi\r\n\r\nhello"); err == nil {
		t.Error("an ordinary mail is no report")
	}
	dir := t.TempDir()
	for range 2 { // the same report twice is kept once
		if err := dmarcStore(dir, dmarcReport{Org: "o", ID: "1", End: end}); err != nil {
			t.Fatal(err)
		}
	}
	if e, _ := os.ReadDir(dir); len(e) != 1 {
		t.Errorf("%d files", len(e))
	}
}

func TestIMAPQuote(t *testing.T) {
	if got := imapQuote(`a"b\c`); got != `"a\"b\\c"` {
		t.Fatal(got)
	}
	if _, err := mailImport(map[string]any{"email": "a@a.test", "host": "imap.a.test", "username": "a", "password": "x\r\ny LOGOUT"}); err == nil || !strings.Contains(err.Error(), "give a server") {
		t.Fatal(err)
	}
}
