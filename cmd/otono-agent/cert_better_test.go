package main

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestBetterCert(t *testing.T) {
	cert := func(issuer string, days int) *x509.Certificate {
		return &x509.Certificate{RawSubject: []byte("site"), RawIssuer: []byte(issuer), NotAfter: time.Now().AddDate(0, 0, days)}
	}
	for _, c := range []struct {
		name      string
		live, old *x509.Certificate
		keep      bool
	}{
		{"self-signed for ten years does not replace a CA's", cert("CA", 30), cert("site", 3650), true},
		{"a CA's that ends later does", cert("CA", 30), cert("CA", 60), false},
		{"one that ends sooner does not", cert("CA", 30), cert("CA", 10), true},
		{"an expired live one gives way", cert("CA", -1), cert("site", 10), false},
		{"a self-signed live one gives way", cert("site", 100), cert("CA", 10), false},
		{"nothing live", nil, cert("site", 10), false},
	} {
		if got := betterCert(c.live, c.old); got != c.keep {
			t.Errorf("%s: keep %v", c.name, got)
		}
	}
}
