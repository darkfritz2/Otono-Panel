package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMSConf(t *testing.T) {
	in := "# MTA = sendmail\nMTA = sendmail\nrun as user =\nRun_As-User = old\n%org-name% = yoursite\n"
	out, err := msConfSet(in, [][2]string{{"MTA", "postfix"}, {"Run As User", "postfix"}, {"Incoming Queue Dir", "/var/spool/postfix/hold"}})
	if err != nil {
		t.Fatal(err)
	}
	want := "# MTA = sendmail\nMTA = postfix\nRun As User = postfix\n%org-name% = yoursite\nIncoming Queue Dir = /var/spool/postfix/hold\n"
	if out != want {
		t.Fatalf("got\n%s", out)
	}
	got := msConfGet(out, "mta", "RunAsUser", "%org-name%", "missing")
	if got["mta"] != "postfix" || got["RunAsUser"] != "postfix" || got["%org-name%"] != "yoursite" || got["missing"] != "" {
		t.Fatalf("%v", got)
	}
	if _, err := msConfSet(in, [][2]string{{"MTA", "postfix\nSendmail = /bin/sh"}}); err == nil {
		t.Fatal("newline accepted")
	}
}

func TestValidMSSettings(t *testing.T) {
	if err := validMSSettings(msSettings{OrgName: "host-1"}); err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{"a b", "", "x\ny", strings.Repeat("a", 31)} {
		if validMSSettings(msSettings{OrgName: org}) == nil {
			t.Fatalf("accepted %q", org)
		}
	}
	if !msInfected("From: a@b\nX-host-1-MailScanner: Found to be infected\n\nbody") {
		t.Fatal("infected not seen")
	}
	if msInfected("From: a@b\nX-host-1-MailScanner: Found to be clean\nSubject: Found to be infected\n\nbody") {
		t.Fatal("clean flagged")
	}
}

func tgz(t *testing.T, entries map[string]string) string {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range entries {
		h := &tar.Header{Name: name, Mode: 0644, Size: int64(len(body)), Typeflag: tar.TypeReg}
		if body == "->" {
			h = &tar.Header{Name: name, Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink}
		}
		_ = tw.WriteHeader(h)
		if body != "->" {
			_, _ = tw.Write([]byte(body))
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	p := filepath.Join(t.TempDir(), "a.tar.gz")
	_ = os.WriteFile(p, buf.Bytes(), 0600)
	return p
}

func TestMSExtract(t *testing.T) {
	dir := t.TempDir()
	top, err := msExtract(tgz(t, map[string]string{"Mod-1.0/Makefile.PL": "x", "Mod-1.0/lib/Mod.pm": "y"}), dir)
	if err != nil || filepath.Base(top) != "Mod-1.0" {
		t.Fatal(top, err)
	}
	for _, bad := range []map[string]string{{"../x": "x"}, {"/etc/x": "x"}, {"A/x": "x", "B/y": "y"}, {"A/link": "->"}, {"A/../../x": "x"}} {
		if _, err := msExtract(tgz(t, bad), t.TempDir()); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

func TestMSLint(t *testing.T) {
	if !msLintFailed("Can't locate Sys/Hostname/Long.pm in @INC") {
		t.Fatal("missing module not caught")
	}
	for _, line := range []string{
		"Value of queuescaninterval cannot be a ruleset, only a simple value at /usr/share/MailScanner/perl/MailScanner/Config.pm line 3298.",
		"Cannot open ruleset file /etc/MailScanner/rules/zz-nope.rules, No such file or directory at /usr/share/MailScanner/perl/MailScanner/Config.pm line 2633.",
		`Syntax error in line 2874, value "maybe" for logspeed is not one of allowed values "yes","no" at /usr/share/MailScanner/perl/MailScanner/Config.pm line 2960.`,
	} {
		if !msLintFailed("Checking version numbers...\n" + line + "\nUsing locktype = posix") {
			t.Errorf("not caught: %s", line)
		}
	}
	if msLintFailed("Configuration: Failed to find any configuration files like /etc/MailScanner/conf.d/*, skipping them. at /usr/share/MailScanner/perl/MailScanner/Config.pm line 2036.") {
		t.Error("an empty conf.d flagged")
	}
	if msLintFailed("Read 1000 hostnames\nMailScanner.conf says \"Virus Scanners = clamd\"\nSpamAssassin temporary working directory is /var/spool/MailScanner/incoming/SpamAssassin.cache.db") {
		t.Fatal("clean lint flagged")
	}
	if !strings.Contains(msHoldLine, "HOLD") {
		t.Fatal(msHoldLine)
	}
	if m := msRequeueRE.FindStringSubmatch("Requeue: 10967182443C.A2687 to 878F2187041C"); m == nil || m[1] != "10967182443C" || m[2] != "878F2187041C" {
		t.Fatal(m)
	}
	sa := "bayes_ignore_header X-YOURDOMAIN-COM-MailScanner-SpamCheck\nenvelope_sender_header X-yoursite-MailScanner-From\n# envelope_sender_header X-a-MailScanner-From\n"
	if got := msSAHeaderRE.ReplaceAllString(sa, "${1} X-host-1-MailScanner"); got != "bayes_ignore_header X-host-1-MailScanner-SpamCheck\nenvelope_sender_header X-host-1-MailScanner-From\n# envelope_sender_header X-a-MailScanner-From\n" {
		t.Fatal(got)
	}
}

func TestMSMissingRepos(t *testing.T) {
	all := "repo id          repo name\nappstream        AlmaLinux 10 - AppStream\ncrb              AlmaLinux 10 - CRB\nepel             Extra Packages\n"
	if m := msMissingRepos(all); len(m) != 0 {
		t.Fatal(m)
	}
	if m := msMissingRepos("repo id  name\nappstream x\nepel-testing y\n"); strings.Join(m, ",") != "epel,crb" {
		t.Fatal(m)
	}
}

func TestSMTPChecks(t *testing.T) {
	for in, want := range map[string]string{
		"zen.spamhaus.org":                        "zen.spamhaus.org=127.0.0.[2..11]",
		" BL.SpamCop.net ":                        "bl.spamcop.net=127.0.0.2",
		"b.barracudacentral.org":                  "b.barracudacentral.org=127.0.0.[2..254]",
		"key.zen.dq.spamhaus.net=127.0.0.[2..11]": "key.zen.dq.spamhaus.net=127.0.0.[2..11]",
	} {
		if got, err := rblEntry(in); err != nil || got != want {
			t.Errorf("rblEntry(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "zen", "a b.org", "x.org,permit", "x.org=127.0.0.2,permit", "x.org=10.0.0.1", "-x.org", "x.org=127.0.0.999", "x.org=127.0.0.[9..2]", "x.org=127.0.0.[2..300]", "x.org\nrelay"} {
		if _, err := rblEntry(bad); err == nil {
			t.Errorf("rblEntry(%q) accepted", bad)
		}
	}
	got := smtpRestrictions(smtpChecks{Greylisting: true, RBLs: []string{"zen.spamhaus.org", "bad zone"}})
	want := "permit_sasl_authenticated,reject_unauth_destination,reject_rbl_client zen.spamhaus.org=127.0.0.[2..11]," + greylistPolicy
	if got != want {
		t.Errorf("smtpRestrictions = %q", got)
	}
	if smtpRestrictions(smtpChecks{}) != "permit_sasl_authenticated,reject_unauth_destination" {
		t.Error("plain restrictions changed")
	}
}

func TestCertFor(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mk := func(cn string, names []string, days int, parent *x509.Certificate) *x509.Certificate {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 0, days), IsCA: parent == nil, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
		if parent == nil {
			parent = tpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	ca := mk("Test CA", nil, 365, nil)
	pc := func(c *x509.Certificate) panelCert {
		return panelCert{crt: c.Subject.CommonName, leaf: &tls.Certificate{Leaf: c, Certificate: [][]byte{c.Raw}}, notAfter: c.NotAfter}
	}
	self := pc(mk("self", []string{"mail.a.test"}, 300, nil))
	long := pc(mk("long", []string{"a.test", "mail.a.test"}, 90, ca))
	short := pc(mk("short", []string{"mail.a.test"}, 30, ca))
	certs := []panelCert{self, long, short} // panelCerts sorts longest-lived first
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	named := func(file string, c panelCert) panelCert { c.crt = "/etc/otono/ssl/" + file; return c }
	hosts := []panelCert{named("a.test.crt", long), named("mail.a.test.crt", long), named("_hostname.crt", short)}
	// A tenant's mail.a.test.crt never becomes the server's; only the file sslHostname writes.
	if c := hostCert(hosts, "mail.a.test", roots); c == nil || c.crt != "/etc/otono/ssl/_hostname.crt" {
		t.Errorf("host pick = %v", c)
	}
	if c := hostCert(hosts[:2], "mail.a.test", roots); c != nil {
		t.Errorf("tenant file picked: %s", c.crt)
	}
	if c := hostCert(hosts, "mail.a.test", x509.NewCertPool()); c != nil {
		t.Errorf("untrusted CA accepted: %s", c.crt)
	}
	_ = certs
	// Only the domain's own file: a.test's certificate with a SAN for mail.b.test is not b.test's.
	other := pc(mk("a", []string{"a.test", "mail.b.test"}, 90, ca))
	list := []panelCert{named("a.test.crt", other), named("c.test.crt", self)}
	if c := domainCert(list, "b.test", "mail.b.test"); c != nil {
		t.Errorf("b.test got %s", c.crt)
	}
	if c := domainCert(list, "a.test", "a.test"); c == nil {
		t.Error("a.test lost its own certificate")
	}
	if c := domainCert(list, "c.test", "mail.a.test"); c != nil {
		t.Error("self-signed used by name")
	}
}

func TestPublicHostname(t *testing.T) {
	for h, want := range map[string]bool{"mail.example.com": true, "localhost.localdomain": false, "localhost": false, "srv.local": false, "box.localdomain": false, "-x.com": false} {
		if publicHostname(h) != want {
			t.Errorf("publicHostname(%q) != %v", h, want)
		}
	}
}

func TestSendLimitAction(t *testing.T) {
	sendCounts = &sendStats{}
	c := smtpChecks{SendLimitPerHour: 2, SpamRcptPerHour: 1}
	now := time.Unix(7200*1000, 0)
	req := func(login, rcpt string) map[string]string {
		return map[string]string{"sasl_username": login, "protocol_state": "RCPT", "recipient": rcpt, "sender": "x@other.test"}
	}
	if a := sendLimitAction(map[string]string{"protocol_state": "RCPT", "recipient": "a@b"}, c, now); a != "DUNNO" {
		t.Fatalf("no login: %s", a)
	}
	if a := sendLimitAction(req("u@d.test", "a@x"), c, now); a != "DUNNO" {
		t.Fatal(a)
	}
	if a := sendLimitAction(req("v@D.test", "b@x"), c, now); a != "DUNNO" {
		t.Fatal(a)
	}
	if a := sendLimitAction(req("u@d.test", "c@x"), c, now); !strings.HasPrefix(a, "DEFER 4.7.1 d.test") {
		t.Fatalf("third: %s", a)
	}
	if a := sendLimitAction(req("w@e.test", "c@x"), c, now); a != "DUNNO" {
		t.Fatalf("other domain: %s", a)
	}
	if a := sendLimitAction(req("u@d.test", "c@x"), c, now.Add(time.Hour)); a != "DUNNO" {
		t.Fatalf("next hour: %s", a)
	}
	// Login without a domain: counted under its own name, never the (client-chosen) sender's domain.
	if a := sendLimitAction(req("bob", "c@x"), c, now.Add(time.Hour)); a != "DUNNO" || sendCounts.domains["bob"] != 1 || sendCounts.domains["other.test"] != 0 {
		t.Fatalf("bare login: %s %v", a, sendCounts.domains)
	}
}

func TestSendLimitEntryRE(t *testing.T) {
	for in, want := range map[string]string{
		"check_policy_service { inet:127.0.0.1:10031, default_action=DUNNO }, permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination": "permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination",
		"check_policy_service inet:127.0.0.1:10031, permit_mynetworks reject_unauth_destination":                                                      "permit_mynetworks reject_unauth_destination",
		"permit_mynetworks check_policy_service inet:127.0.0.1:10023 reject_unauth_destination":                                                       "permit_mynetworks check_policy_service inet:127.0.0.1:10023 reject_unauth_destination",
		"check_policy_service inet:127.0.0.1:100310, permit_mynetworks":                                                                               "check_policy_service inet:127.0.0.1:100310, permit_mynetworks",
	} {
		if got := strings.Trim(sendLimitEntryRE.ReplaceAllString(in, ""), ", 	"); got != want {
			t.Errorf("%q: got %q", in, got)
		}
	}
}

func TestMSConfOptions(t *testing.T) {
	options := msConfOptions("# Main file\n#\n# Example = not an option\n\n%org-name% = zz\n\n#\n# Limits\n# ------\n#\n\n# How many children.\n#   Second line.\n#\n# Note\n# ====\n# Third.\nMax Children = 5\n" +
		"Lock Dir = /run/x\n# Tag it\nSpam Text = {a=b}\ninclude /etc/x/*\n\nmax_children = 7\nMTA = postfix\nFile Command = \n")
	got := map[string]msOption{}
	for _, o := range options {
		got[o.Key] = o
	}
	if len(options) != 6 || got["Max Children"].Value != "7" || got["Max Children"].Section != "Limits" || got["Max Children"].Help != "How many children.\n  Second line.\n\nNote\nThird." ||
		got["Spam Text"].Value != "{a=b}" || got["Spam Text"].Help != "Tag it" || got["%org-name%"].Help != "" {
		t.Fatalf("%+v", options)
	}
	pinned := map[string]bool{}
	for _, kv := range msPinned(msSettings{}, "none") {
		pinned[msNorm(kv[0])] = true
	}
	for i := range options {
		options[i].Fixed = msFixed(options[i], pinned, map[string]string{"spamtext": "/etc/MailScanner/conf.d/zz"})
		if free := options[i].Key == "Max Children"; free != (options[i].Fixed == "") {
			t.Errorf("%s: %q", options[i].Key, options[i].Fixed)
		}
	}
	if list, err := msCheckChanges(options, map[string]any{"Max Children": " %rules-dir%/a.rules "}); err != nil || list[0][1] != "%rules-dir%/a.rules" {
		t.Errorf("%v %v", list, err)
	}
	for _, bad := range []map[string]any{nil, {"Nope": "1"}, {"MTA": "exim"}, {"Lock Dir": "x"}, {"File Command": "x"}, {"Spam Text": "x"}, {"%org-name%": "x"}, {"Max Children": 5},
		{"Max Children": "5\nMTA = exim"}, {"Max Children": "/etc/shadow"}, {"Max Children": "&Code"}, {"Max Children": "%rules-dir%/../x"}, {"Max Children": "%nosuch%/home/x"}, {"Max Children": "a@b.test /home/x"}, {"Max Children": "%rules-dir%/a.rules /x"},
		{"Max Children": "`id`"}} {
		if _, err := msCheckChanges(options, bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestMSFixedKeys(t *testing.T) {
	for _, key := range []string{"SpamAssassin Rule Actions", "Non MCP Actions", "Archive Mail", "SpamAssassin Install Prefix", "Always Looked Up Last", "Mail Header", "Scan Messages", "Spam Checks", "Debug", "Delivery Method", "Milter Bind", "Watermark Secret", "MSMail Relay Address", "Clamd Port"} {
		if msFixed(msOption{Key: key}, nil, nil) == "" {
			t.Errorf("%s can be changed", key)
		}
	}
	for value, free := range map[string]bool{"%rules-dir%/a.rules": true, "%etc-dir%/filename.rules.conf": false, "X-%org-name%-MailScanner-ID:": true, "/usr/bin/tnef": false, "": true} {
		if (msFixed(msOption{Key: "Information Header", Value: value}, nil, nil) == "") != free {
			t.Errorf("%q", value)
		}
	}
}

// Tries values MailScanner cannot use on the installed one; its configuration must come back. Run it
// as root with OTONO_MS_LIVE=1 on a test server where MailScanner is on.
func TestMSChangeLive(t *testing.T) {
	if os.Getenv("OTONO_MS_LIVE") == "" {
		t.Skip("OTONO_MS_LIVE is not set")
	}
	before, err := os.ReadFile(msConf)
	if err != nil {
		t.Fatal(err)
	}
	for option, value := range map[string]string{"Queue Scan Interval": "abc", "Maximum Message Size": "%rules-dir%/zz-nope.rules"} {
		err := msChangeOptions(map[string]any{option: value})
		if err == nil || !strings.Contains(err.Error(), "nothing was changed") {
			t.Errorf("%s = %s: %v", option, value, err)
		}
		t.Log(err)
		if after, _ := os.ReadFile(msConf); string(after) != string(before) || !unitActive(msUnit) {
			t.Fatalf("%s = %s: the old configuration is not back, or MailScanner is not running", option, value)
		}
	}
}

// MailScanner and Mail filtering are one switch: the pages work only while both are on, and an account
// is refused otherwise.
func TestMailFilterOneSwitch(t *testing.T) {
	oldState, oldConf := msStatePath, mailScanConfPath
	reset := func() { mailScanMu.Lock(); mailScanCache.mod = time.Time{}; mailScanMu.Unlock() }
	defer func() {
		msStatePath, mailScanConfPath = oldState, oldConf
		msStateCache.Lock()
		msStateCache.ok = false
		msStateCache.Unlock()
		reset()
	}()
	dir := t.TempDir()
	msStatePath, mailScanConfPath = dir+"/state.json", dir+"/config.json"
	for _, c := range []struct {
		state, conf string
		on          bool
	}{
		{`{"engine":true}`, `{"enabled":true}`, true},
		{`{"engine":true}`, `{"enabled":false}`, false},
		{`{"engine":false}`, `{"enabled":true}`, false},
		{`{"engine":false,"disabling":true}`, `{"enabled":true}`, false},
		{`{"engine":false}`, `{"enabled":false}`, false},
		{`{"engine":true}`, `damaged`, true},
	} {
		for path, text := range map[string]string{msStatePath: c.state, mailScanConfPath: c.conf} {
			if err := os.WriteFile(path, []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
		}
		reset()
		if r, err := mailScan(map[string]any{"action": "state"}); err != nil || r["on"] != c.on {
			t.Errorf("%s %s: state %v %v", c.state, c.conf, r, err)
		}
		_, err := mailScan(map[string]any{"action": "domain.get", "domains": []any{"example.com"}, "names": []any{"example.com"}})
		if (err == nil) != c.on {
			t.Errorf("%s %s: account call: %v", c.state, c.conf, err)
		}
		// An account without that domain, or without any, changes nothing for it.
		for _, own := range [][]any{{}, {"other.test"}} {
			if _, err := mailScan(map[string]any{"action": "domain.set", "domains": own, "domain": "example.com", "policy": map[string]any{}}); err == nil {
				t.Errorf("an account with %v changed example.com", own)
			}
		}
	}
}
