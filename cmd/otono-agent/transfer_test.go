package main

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestUnpackSpool(t *testing.T) {
	pack := func(files map[string]string) *bytes.Buffer {
		buf := &bytes.Buffer{}
		tw := tar.NewWriter(buf)
		for name, text := range files {
			_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(text))})
			_, _ = tw.Write([]byte(text))
		}
		_ = tw.Close()
		return buf
	}
	mail := func(to string) string {
		raw, _ := json.Marshal(spooled("a@outside.example", to, "Subject: x\r\n\r\nhello\r\n"))
		return string(raw)
	}
	dir := t.TempDir()
	taken, err := unpackSpool(pack(map[string]string{"00001-ab.json": mail("info@zz.test"), "00002-ab.json": mail("info@other.test")}), dir, []string{"zz.test"}, nil)
	entries, _ := os.ReadDir(dir)
	if err != nil || len(taken) != 1 || len(entries) != 1 || entries[0].Name() != "00001-ab.json" {
		t.Fatalf("taken %v, files %v, %v: want only the message of the account's domain", taken, entries, err)
	}
	// A batch that comes again, because the old server was not told to drop it: only what is new.
	_ = os.Remove(filepath.Join(dir, "00001-ab.json")) // delivered
	again, err := unpackSpool(pack(map[string]string{"00001-ab.json": mail("info@zz.test"), "00003-ab.json": mail("info@zz.test")}), dir, []string{"zz.test"}, taken)
	entries, _ = os.ReadDir(dir)
	if err != nil || len(again) != 2 || len(entries) != 1 || entries[0].Name() != "00003-ab.json" {
		t.Errorf("a repeated batch: taken %v, files %v, %v", again, entries, err)
	}
	for _, name := range []string{"../evil.json", ".hidden", "a/b.json"} {
		if _, err := unpackSpool(pack(map[string]string{name: mail("info@zz.test")}), dir, []string{"zz.test"}, nil); err == nil {
			t.Errorf("%q was accepted", name)
		}
	}
}

func TestDKIMKeyFiles(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
	for _, block := range []*pem.Block{{Type: "PRIVATE KEY", Bytes: pkcs8}, {Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}} {
		private, record, err := dkimKeyFiles("junk\n" + string(pem.EncodeToMemory(block)) + "junk")
		if err != nil || strings.Contains(string(private), "junk") {
			t.Fatalf("%s: %v", block.Type, err)
		}
		// The form that mailDKIM reads.
		if !regexp.MustCompile(`^otono\._domainkey\tIN\tTXT\t\( "v=DKIM1; k=rsa; "\n\t  "p=[A-Za-z0-9+/]{248,250}"\n\t  "[A-Za-z0-9+/=]+" \)\n$`).Match(record) {
			t.Errorf("record %s", record)
		}
	}
	if _, _, err := dkimKeyFiles("no key"); err == nil {
		t.Error("text without a key was accepted")
	}
}
