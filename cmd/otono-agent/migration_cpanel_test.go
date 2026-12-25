package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A parked domain has no certificate file of its own in the archive; the main domain's wildcard covers it.
func TestCpCertificates(t *testing.T) {
	source := t.TempDir()
	if err := os.Mkdir(filepath.Join(source, "apache_tls"), 0700); err != nil {
		t.Fatal(err)
	}
	made := map[string]string{} // certificate -> file
	write := func(file string, days int, names ...string) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: time.Now().AddDate(0, 0, -90), NotAfter: time.Now().AddDate(0, 0, days)}
		der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := x509.MarshalPKCS8PrivateKey(key)
		crt := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		made[crt] = file
		if err := os.WriteFile(filepath.Join(source, "apache_tls", file), []byte(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))+crt), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("zz-main.test", 30, "zz-main.test", "*.zz-main.test", "own.zz-main.test")
	write("own.zz-main.test", 30, "own.zz-main.test")
	write("old.zz-main.test", -1, "old.zz-main.test")
	write("zz-expired.test", -1, "zz-expired.test")
	certs, skipped := cpCertificates(source, []string{"zz-main.test", "dev.zz-main.test", "own.zz-main.test", "old.zz-main.test", "zz-expired.test", "zz-other.test"})
	got := map[string]string{}
	for _, c := range certs {
		got[c["domain"].(string)] = made[c["certificate"].(string)]
	}
	want := map[string]string{"zz-main.test": "zz-main.test", "dev.zz-main.test": "zz-main.test", "own.zz-main.test": "own.zz-main.test", "old.zz-main.test": "zz-main.test"}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for domain, file := range want {
		if got[domain] != file {
			t.Errorf("%s: certificate of %q, want %q", domain, got[domain], file)
		}
	}
	if len(skipped) != 1 || skipped[0] != "certificate zz-expired.test (expired or for another name)" {
		t.Errorf("skipped: %q", skipped)
	}
}

func TestCloseSecretFiles(t *testing.T) {
	malwareTestAccount(t)
	files := map[string]os.FileMode{"sec/public/wp-config.php": 0600, "sec/public/blog/wp-config.php": 0600, "sec/public/index.php": 0644, "sec/.env": 0600, "sec/wp-config.php": 0600, ".env": 0644, "wp-config.php": 0644, "sec/public/wp-content/plugins/x/config.php": 0644}
	for f := range files {
		put(t, f, "x")
	}
	put(t, "sec/public/old/.htaccess", "AddHandler application/x-httpd-ea-php82 .html\n")
	t.Cleanup(func() { asUser(t, "rm -rf sec .env wp-config.php") })
	root := malwareTestHome + "/sec/public"
	closeSecretFiles(malwareTestUser, malwareTestHome, root)
	for f, want := range files {
		if info, err := os.Stat(filepath.Join(malwareTestHome, f)); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v, want %o", f, info.Mode().Perm(), want)
		}
	}
	closeSecretFiles(malwareTestUser, malwareTestHome, malwareTestHome+"/sec") // as public_html: its parent is the home
	if info, err := os.Stat(malwareTestHome + "/wp-config.php"); err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("wp-config.php in the home stays open: %v", err)
	}
	if rules := nginxPHPNames(malwareTestUser, malwareTestHome, root); !strings.Contains(rules, "html") {
		t.Errorf("no NGINX rule for the .htaccess: %q", rules)
	}
}
