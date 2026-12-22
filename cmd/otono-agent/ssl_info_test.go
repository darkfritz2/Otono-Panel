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
	"testing"
	"time"
)

// A certificate counts as the site's own only when an authority signed it, for that name, and it has
// not expired.
func TestSSLInfo(t *testing.T) {
	old := siteSSLDir
	siteSSLDir = t.TempDir()
	defer func() { siteSSLDir = old }()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "zz authority"}, NotAfter: time.Now().Add(time.Hour)}
	write := func(domain, name string, ends time.Duration, self bool) {
		t.Helper()
		cert := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotAfter: time.Now().Add(ends)}
		parent := ca
		if self {
			parent = cert
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, parent, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := x509.MarshalECPrivateKey(key)
		_ = os.WriteFile(filepath.Join(siteSSLDir, domain+".crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
		_ = os.WriteFile(filepath.Join(siteSSLDir, domain+".key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw}), 0600)
	}
	write("good.test", "good.test", time.Hour, false)
	write("self.test", "self.test", time.Hour, true)
	write("old.test", "old.test", -time.Hour, false)
	write("other.test", "good.test", time.Hour, false)
	for domain, want := range map[string]bool{"good.test": true, "self.test": false, "old.test": false, "other.test": false, "none.test": false} {
		res, err := sslInfo(map[string]any{"domain": domain})
		if err != nil || res["usable"] != want {
			t.Errorf("%s: %v, %v, want usable = %v", domain, res, err, want)
		}
	}
	for _, domain := range []string{"", "../good.test", "/etc/passwd"} {
		if _, err := sslInfo(map[string]any{"domain": domain}); err == nil {
			t.Errorf("%q was accepted", domain)
		}
	}
}
