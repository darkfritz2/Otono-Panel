package main

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
)

func TestMakeCSR(t *testing.T) {
	names := []string{"example.com", "www.example.com", "*.example.com"}
	for _, keyType := range []string{"rsa2048", "ecdsa"} {
		keyPEM, csrPEM, err := makeCSR(names, keyType, map[string]string{"organization": "Exemplu Ș SRL", "country": "RO"})
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(csrPEM)
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil || csr.CheckSignature() != nil {
			t.Fatalf("%s: %v", keyType, err)
		}
		if !slices.Equal(csr.DNSNames, names) || csr.Subject.CommonName != "example.com" || csr.Subject.Organization[0] != "Exemplu Ș SRL" || csr.Subject.Country[0] != "RO" || csr.Subject.Locality != nil {
			t.Errorf("%s: %v %v", keyType, csr.Subject, csr.DNSNames)
		}
		block, _ = pem.Decode(keyPEM)
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		switch k := key.(type) {
		case *rsa.PrivateKey:
			if !k.PublicKey.Equal(csr.PublicKey) || k.N.BitLen() != 2048 {
				t.Error("rsa: the request is for another key")
			}
		case *ecdsa.PrivateKey:
			if !k.PublicKey.Equal(csr.PublicKey) {
				t.Error("ecdsa: the request is for another key")
			}
		}
	}
	for _, bad := range []struct {
		names   []string
		keyType string
		subject map[string]string
	}{
		{nil, "ecdsa", nil},
		{[]string{"*.example.com"}, "ecdsa", nil},
		{[]string{"example.com", "-x/../y"}, "ecdsa", nil},
		{[]string{"example.com", "*.*.example.com"}, "ecdsa", nil},
		{[]string{"example.com"}, "dsa", nil},
		{[]string{"example.com"}, "ecdsa", map[string]string{"country": "Romania"}},
		{[]string{"example.com"}, "ecdsa", map[string]string{"organization": "a\nb"}},
		{[]string{"example.com"}, "ecdsa", map[string]string{"state": strings.Repeat("a", 65)}},
	} {
		if _, _, err := makeCSR(bad.names, bad.keyType, bad.subject); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestCSRKeyPath(t *testing.T) {
	token := strings.Repeat("0a", 16)
	if path, err := csrKeyPath("example.com_" + token); err != nil || path != csrKeyDir+"/example.com_"+token+".key" {
		t.Error(path, err)
	}
	for _, bad := range []string{"", token, "../x_" + token, "example.com_" + token + "/../a", "example.com", "a..b_" + token, "example.com_" + token + "\n"} {
		if _, err := csrKeyPath(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
