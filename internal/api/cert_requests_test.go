package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func testKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// sign makes a certificate for key; parent nil signs it with itself.
func (parent *testCA) sign(t *testing.T, key *ecdsa.PrivateKey, name string, dns []string, from, to time.Time) *x509.Certificate {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: dns, NotBefore: from, NotAfter: to,
		IsCA: dns == nil, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	if dns != nil {
		tpl.KeyUsage, tpl.ExtKeyUsage = x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	signer, signerKey := tpl, key
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestCheckRequestedCertificate(t *testing.T) {
	now := time.Now()
	from, to := now.Add(-time.Hour), now.Add(90*24*time.Hour)
	root := &testCA{key: testKey(t)}
	root.cert = (*testCA)(nil).sign(t, root.key, "Root", nil, from, to)
	middle := &testCA{key: testKey(t)}
	middle.cert = root.sign(t, middle.key, "Middle", nil, from, to)
	key := testKey(t)
	names := []string{"example.com", "www.example.com"}
	leaf := middle.sign(t, key, "example.com", names, from, to)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	text := func(certs ...*x509.Certificate) (out string) {
		for _, c := range certs {
			out += string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
		}
		return out
	}
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	// Any order, the root pasted too: the answer is the certificate, then the intermediate.
	for _, pasted := range []string{text(leaf, middle.cert), text(root.cert, middle.cert, leaf, leaf)} {
		got, bundle, warnings, problem := checkRequestedCertificate(pasted, csr, "example.com", now, roots)
		if problem != "" || len(warnings) != 0 || !got.Equal(leaf) || bundle != text(leaf, middle.cert) {
			t.Errorf("good chain: %q %v", problem, warnings)
		}
	}
	// A private authority: allowed with a warning.
	if _, bundle, warnings, problem := checkRequestedCertificate(text(leaf, middle.cert, root.cert), csr, "example.com", now, x509.NewCertPool()); problem != "" || len(warnings) != 1 || bundle != text(leaf, middle.cert) {
		t.Errorf("private authority: %q %v", problem, warnings)
	}
	own := (*testCA)(nil).sign(t, key, "example.com", names, from, to)
	if _, bundle, warnings, problem := checkRequestedCertificate(text(own), csr, "example.com", now, roots); problem != "" || len(warnings) != 1 || bundle != text(own) {
		t.Errorf("self-signed: %q %v", problem, warnings)
	}
	for _, bad := range []struct{ name, pasted, want string }{
		{"empty", "hello", "No certificate found"},
		{"private key", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")})), "contains a private key"},
		{"request", csr, "not the certificate"},
		{"other key", text(middle.sign(t, testKey(t), "example.com", names, from, to), middle.cert), "another private key"},
		{"only the chain", text(middle.cert), "another private key"},
		{"no intermediate", text(leaf), "“Middle” is missing"},
		{"expired", text(middle.sign(t, key, "example.com", names, from.AddDate(-1, 0, 0), from), middle.cert), "expired on"},
		{"not yet", text(middle.sign(t, key, "example.com", names, to, to.AddDate(1, 0, 0)), middle.cert), "valid only from"},
		{"other name", text(middle.sign(t, key, "other.com", []string{"other.com"}, from, to), middle.cert), "It covers: other.com"},
		{"damaged", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "damaged"},
	} {
		if _, _, _, problem := checkRequestedCertificate(bad.pasted, csr, "example.com", now, roots); !strings.Contains(problem, bad.want) {
			t.Errorf("%s: %q", bad.name, problem)
		}
	}
}

func TestRequestNames(t *testing.T) {
	served := []string{"example.com", "other.net"}
	names, problem := requestNames("example.com", []string{" WWW.example.com ", "example.com", "*.example.com", "a.b.other.net", ""}, served)
	if problem != "" || !slices.Equal(names, []string{"example.com", "www.example.com", "*.example.com", "a.b.other.net"}) {
		t.Error(names, problem)
	}
	for _, bad := range []string{"victim.com", "notexample.com", "*.*.example.com", "a b.example.com", "*", "-x.example.com"} {
		if _, problem := requestNames("example.com", []string{bad}, served); problem == "" {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestACMEAuthorityInput(t *testing.T) {
	a := acmeAuthorityInput{Name: " ZeroSSL ", Directory: "https://acme.zerossl.com/v2/DV90", EabKid: "kid", EabHmac: "a+b/c="}
	if problem := a.problem(); problem != "" || a.Name != "ZeroSSL" || a.EabHmac != "a-b_c=" {
		t.Error(problem, a)
	}
	for _, bad := range []acmeAuthorityInput{
		{Name: "", Directory: "https://a.example.com/"}, {Name: "a", Directory: ""}, {Name: "a", Directory: "http://a.example.com/"},
		{Name: "a", Directory: "https://a.example.com/", EabHmac: "x"}, {Name: "a", Directory: "https://a.example.com/", EabKid: "x\ny"},
	} {
		if bad.problem() == "" {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// An imported certificate goes to the sites it covers, not only to the account's main domain.
func TestCertificateSites(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := (*testCA)(nil).sign(t, key, "shop.test", []string{"shop.test", "*.main.test"}, now, now.Add(time.Hour))
	text := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
	served := []string{"main.test", "shop.test", "app.main.test"}
	if got, err := certificateSites(text, served); err != nil || !slices.Equal(got, served[1:]) {
		t.Errorf("%q, %v", got, err)
	}
	for _, c := range []struct{ text, site string }{{text, "main.test"}, {"", "shop.test"}, {"-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n", "shop.test"}} {
		if got, err := certificateSites(c.text, []string{c.site}); err == nil {
			t.Errorf("%s: %q accepted for %q", c.site, c.text, got)
		}
	}
}
