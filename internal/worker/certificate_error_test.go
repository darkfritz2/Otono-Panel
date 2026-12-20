package worker

import (
	"strings"
	"testing"
)

func TestCertificateError(t *testing.T) {
	for raw, want := range map[string]string{
		"certbot: Requesting...\n  Domain: a.ro\n  Type:   unauthorized\n  Detail: 192.0.2.7: Invalid response from https://a.ro/x: 404\n\nSome challenges have failed.\nAsk for help":                                                                                                     "a.ro points to 192.0.2.7, which is not this server",
		"certbot: Detail: Error creating new order :: too many certificates (5) already issued for this exact set of domains":                                                                                                                                                              "rate limit was reached for a.ro",
		"certbot:\n  Type:   dns\n  Detail: DNS problem: NXDOMAIN looking up A for a.ro":                                                                                                                                                                                                   "has no DNS record",
		"certbot: Requesting a certificate for a.test\nAn unexpected error occurred:\nInvalid identifiers requested :: Cannot issue for \"a.test\": Domain name does not end with a valid public suffix (TLD)\nAsk for help or search for solutions at https://community.letsencrypt.org.": "could not be issued. (Invalid identifiers requested :: Cannot issue for",
		"certificate does not cover a.ro: x509": "does not fit a.ro",
		"the certificate authority https://ca.lan/d cannot be used: the ACME directory does not answer: connection refused": "the chosen certificate authority cannot be used",
	} {
		got := certificateError("a.ro", raw)
		if !strings.Contains(got, want) {
			t.Errorf("%q: got %q, want %q", raw, got, want)
		}
		if strings.Contains(got, "Ask for help") {
			t.Errorf("certbot's footer leaked: %q", got)
		}
	}
}
