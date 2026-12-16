package main

import (
	"strings"
	"testing"
)

func TestSMTPHardeningRender(t *testing.T) {
	base := smtpChecks{RBLs: []string{"zen.spamhaus.org"}, Greylisting: true}
	off := smtpRestrictions(base)
	if strings.Contains(off, "permit_mynetworks") || strings.Contains(off, smtpHostnameMap) {
		t.Fatalf("hostname check without the switch: %s", off)
	}
	on := base
	on.RejectHostname = true
	defer func(f func() bool) { hostnameMapPresent = f }(hostnameMapPresent)
	hostnameMapPresent = func() bool { return false }
	if got := smtpRestrictions(on); got != off {
		t.Fatalf("map missing, but named: %s", got)
	}
	hostnameMapPresent = func() bool { return true }
	got := smtpRestrictions(on)
	// The new entries come last, so relay protection, blocklists and greylisting keep their order.
	if !strings.HasPrefix(got, off+",") || !strings.HasSuffix(got, ",permit_mynetworks,check_recipient_access texthash:"+smtpHostnameMap) {
		t.Fatalf("restrictions = %s", got)
	}
	if m := hostnameMapText("host.example"); m != "postmaster@host.example OK\nabuse@host.example OK\nhost.example REJECT 5.7.1 This server does not accept mail for its own hostname\n" {
		t.Fatalf("map = %q", m)
	}
	// HELO checks exempt signed-in and local clients before any reject.
	if r := smtpHELOSettings["smtpd_helo_restrictions"]; !strings.HasPrefix(r, "permit_mynetworks,permit_sasl_authenticated,") {
		t.Fatalf("helo restrictions = %s", r)
	}
}

func TestRoundcubeStartTLSText(t *testing.T) {
	for _, in := range []string{
		"<?php\n$config['smtp_host'] = '127.0.0.1:25';\n$config['smtp_user'] = '%u';\n",
		"<?php\n$config[\"smtp_host\"] = \"127.0.0.1:25\";\n",
	} {
		out, changed := roundcubeStartTLSText(in)
		if !changed || !strings.Contains(out, "$config['smtp_host'] = 'tls://127.0.0.1:25';") || strings.Count(out, "smtp_conn_options") != 1 {
			t.Fatalf("in %q out %q", in, out)
		}
		if again, changed := roundcubeStartTLSText(out); changed || again != out {
			t.Fatal("second run changed the file")
		}
	}
	// An admin's own host, or one already on TLS, is left alone.
	for _, in := range []string{
		"<?php\n$config['smtp_host'] = 'ssl://mail.example.com:465';\n",
		"<?php\n$config['smtp_host'] = 'tls://127.0.0.1:25';\n",
	} {
		if out, changed := roundcubeStartTLSText(in); changed || out != in {
			t.Fatalf("changed %q", in)
		}
	}
	// CRLF files, and a closing ?> (the options must stay inside PHP).
	out, changed := roundcubeStartTLSText("<?php\r\n$config['smtp_host'] = '127.0.0.1:25';\r\n?>\n")
	if !changed || strings.Contains(out, "?>") || !strings.HasSuffix(out, "'verify_peer_name' => false]];\n") {
		t.Fatalf("out %q", out)
	}
	// Existing connection options are kept, not duplicated.
	in := "<?php\n$config['smtp_host'] = '127.0.0.1:25';\n$config['smtp_conn_options'] = [];\n"
	if out, _ := roundcubeStartTLSText(in); strings.Count(out, "smtp_conn_options") != 1 {
		t.Fatalf("out %q", out)
	}
}
