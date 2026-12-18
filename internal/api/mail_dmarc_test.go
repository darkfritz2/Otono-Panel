package api

import "testing"

func TestDMARCWithReports(t *testing.T) {
	const me = "dmarc-reports@a.test"
	for in, want := range map[string]string{
		"v=DMARC1; p=none;": "v=DMARC1; p=none; rua=mailto:" + me,
		"v=DMARC1; p=none; rua=mailto:postmaster@a.test":                "v=DMARC1; p=none; rua=mailto:" + me,
		"v=DMARC1; p=none; rua=mailto:x@b.test, mailto:y@c.test; pct=5": "v=DMARC1; p=none; rua=mailto:x@b.test,mailto:y@c.test,mailto:" + me + "; pct=5",
		"v=DMARC1; p=none; rua=mailto:" + me:                            "v=DMARC1; p=none; rua=mailto:" + me,
	} {
		if got := dmarcWithReports(in, me); got != want {
			t.Errorf("%q: got %q", in, got)
		}
	}
}
