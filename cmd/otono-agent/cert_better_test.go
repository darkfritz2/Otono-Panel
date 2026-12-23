package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// testAuthority signs leaves for the tests.
type testAuthority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestAuthority(t *testing.T, name string) *testAuthority {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testAuthority{cert, key}
}

// leaf is a certificate for site.test that ends in so many days; a nil authority signs it itself.
func (a *testAuthority) leaf(t *testing.T, days int) [][]byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "site.test"}, DNSNames: []string{"site.test"},
		NotBefore: time.Now().AddDate(0, 0, -400), NotAfter: time.Now().AddDate(0, 0, days), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	parent, signer := tmpl, key
	if a != nil {
		parent, signer = a.cert, a.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return [][]byte{der}
}

func TestBetterCert(t *testing.T) {
	known, own := newTestAuthority(t, "Known CA"), newTestAuthority(t, "The account's own CA")
	old := certRoots
	certRoots = x509.NewCertPool()
	certRoots.AddCert(known.cert)
	defer func() { certRoots = old }()
	var self *testAuthority
	for _, c := range []struct {
		name      string
		live, old [][]byte
		keep      bool
	}{
		{"self-signed for ten years does not replace a CA's", known.leaf(t, 30), self.leaf(t, 3650), true},
		{"a CA's that ends later does", known.leaf(t, 30), known.leaf(t, 60), false},
		{"one that ends sooner does not", known.leaf(t, 30), known.leaf(t, 10), true},
		{"an expired live one gives way", known.leaf(t, -1), self.leaf(t, 10), false},
		{"a self-signed live one gives way", self.leaf(t, 100), known.leaf(t, 10), false},
		{"nothing live", nil, self.leaf(t, 10), false},
		{"an unknown CA's for ten years does not replace a trusted one", known.leaf(t, 30), own.leaf(t, 3650), true},
		{"a trusted one replaces an unknown CA's that ends later", own.leaf(t, 300), known.leaf(t, 30), false},
		{"between two of unknown CAs the later end wins", own.leaf(t, 30), own.leaf(t, 60), false},
		{"an expired one from the backup never replaces a live CA's", own.leaf(t, 30), known.leaf(t, -1), true},
	} {
		if got := betterCert(rankCert(c.live), rankCert(c.old)); got != c.keep {
			t.Errorf("%s: keep %v", c.name, got)
		}
	}
	for name, want := range map[string]struct {
		chain [][]byte
		rank  int
	}{
		"trusted": {known.leaf(t, 30), rankTrusted}, "unknown CA": {own.leaf(t, 30), rankPrivate}, "self-signed": {self.leaf(t, 30), rankSelf},
		"expired": {known.leaf(t, -1), rankNone}, "none": {nil, rankNone}, "broken": {[][]byte{[]byte("x")}, rankNone},
	} {
		if got := rankCert(want.chain).rank; got != want.rank {
			t.Errorf("%s: rank %d, want %d", name, got, want.rank)
		}
	}
}
