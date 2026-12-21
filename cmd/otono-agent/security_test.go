package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"otonopanel/v3/internal/phprt"
	"otonopanel/v3/internal/security"
)

func TestCleanManagedHomeRejectsTraversal(t *testing.T) {
	for _, value := range []string{"/home/../etc", "/home/user/../other", "/etc", "/home"} {
		if _, err := cleanManagedHome(value); err == nil {
			t.Fatalf("expected rejection for %q", value)
		}
	}
	if got, err := cleanManagedHome("/home/alice"); err != nil || got != "/home/alice" {
		t.Fatalf("valid home rejected: %q %v", got, err)
	}
	if _, err := cleanManagedHome("/home/reseller/alice"); err == nil {
		t.Fatal("nested home accepted")
	}
}

func TestHomeSplit(t *testing.T) {
	cases := map[string][3]string{
		"/home/alice":                {"/home/alice", ".", "y"},
		"/home2/bob/public_html/a.x": {"/home2/bob", "public_html/a.x", "y"},
		"/etc/otono/skeleton/x":      {"", "", ""},
		"/home":                      {"", "", ""},
	}
	for path, want := range cases {
		home, rel, ok := homeSplit(path)
		if home != want[0] || rel != want[1] || ok != (want[2] == "y") {
			t.Fatalf("%s: %q %q %v", path, home, rel, ok)
		}
	}
}

// TestOpenSafe needs root and a writable /home: it runs on a test server only.
func TestOpenSafe(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	home, err := os.MkdirTemp("/home", "nbsafe-")
	if err != nil {
		t.Skip("no writable /home")
	}
	defer os.RemoveAll(home)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	outside := t.TempDir()
	must(os.WriteFile(filepath.Join(outside, "secret"), []byte("x"), 0600))
	must(os.MkdirAll(filepath.Join(home, "app/public"), 0755))
	must(os.WriteFile(filepath.Join(home, "app/public/index.html"), []byte("ok"), 0644))
	must(os.Symlink("app/public", filepath.Join(home, "www")))                             // relative, inside
	must(os.Symlink(home+"/app/public", filepath.Join(home, "abs")))                       // absolute, inside
	must(os.Symlink(outside, filepath.Join(home, "out")))                                  // absolute, outside
	must(os.Symlink("../../"+strings.TrimPrefix(outside, "/"), filepath.Join(home, "up"))) // relative, outside
	must(os.Symlink("app/public/index.html", filepath.Join(home, "filelink")))             // final file symlink
	for _, ok := range []string{"app/public/index.html", "www/index.html", "abs/index.html"} {
		raw, err := readNoFollow(filepath.Join(home, ok))
		if err != nil || string(raw) != "ok" {
			t.Errorf("%s: %q %v", ok, raw, err)
		}
	}
	for _, bad := range []string{"out/secret", "up/secret", "filelink"} {
		if raw, err := readNoFollow(filepath.Join(home, bad)); err == nil {
			t.Errorf("%s read: %q", bad, raw)
		}
	}
	if err := writeNoFollow(filepath.Join(home, "out/new"), []byte("x"), -1, -1); err == nil {
		t.Error("write through outside symlink")
	}
	if _, err := os.Stat(filepath.Join(outside, "new")); err == nil {
		t.Error("file created outside home")
	}
	must(writeNoFollow(filepath.Join(home, "www/w.txt"), []byte("w"), -1, -1))
	if raw, _ := os.ReadFile(filepath.Join(home, "app/public/w.txt")); string(raw) != "w" {
		t.Error("write through inside symlink folder")
	}
	dir, err := openSafe(home, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	dir.Close()
}

// TestSecureHome needs root and a writable /home: it runs on a test server only.
func TestSecureHome(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	home, err := os.MkdirTemp("/home", "nbsafe-")
	if err != nil {
		t.Skip("no writable /home")
	}
	defer os.RemoveAll(home)
	if err := os.Chmod(home, 0711); err != nil {
		t.Fatal(err)
	}
	if err := secureHome(home); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(home)
	if info.Mode().Perm() != 0710 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	buf := make([]byte, 256)
	n, err := unix.Getxattr(home, "system.posix_acl_access", buf)
	// header + owner + group + mask + other, plus one entry per web user present
	if err != nil || n < 4+4*8 || (n-4)%8 != 0 {
		t.Fatalf("acl %d bytes: %v", n, err)
	}
	if err := os.Chmod(home, 0); err != nil {
		t.Fatal(err)
	}
	if err := secureHome(home); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(home); info.Mode().Perm() != 0710 {
		t.Fatalf("relock mode %o", info.Mode().Perm())
	}
}

// A closed home lets every homeWebUsers name in, so no account may take one.
func TestHomeWebUsersReserved(t *testing.T) {
	for _, name := range append([]string{"imunify360"}, homeWebUsers...) { // imunify360: docs/IMUNIFY.md
		if !reservedAccountNames[name] {
			t.Errorf("account name %s is not reserved", name)
		}
	}
}

func TestLeechQuoted(t *testing.T) {
	req, after, ok := leechQuoted(` "GET /a\"b\\ HTTP/1.1" 200 5`)
	if !ok || req != `GET /a\"b\\ HTTP/1.1` || after != " 200 5" {
		t.Fatalf("%q %q %v", req, after, ok)
	}
	if _, _, ok := leechQuoted(` "GET /open`); ok {
		t.Fatal("unterminated field accepted")
	}
}

func TestValidateSQLRejectsShellEscape(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dump.sql")
	for _, content := range []string{"CREATE TABLE x (id int);\n\\! touch /tmp/pwned\n", "source /etc/passwd\n"} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if err := validateSQLFile(path); err == nil {
			t.Fatalf("expected SQL rejection for %q", content)
		}
	}
	if err := os.WriteFile(path, []byte("CREATE TABLE x (id int);\nINSERT INTO x VALUES (1);\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateSQLFile(path); err != nil {
		t.Fatalf("valid SQL rejected: %v", err)
	}
}

func TestTransactionSections(t *testing.T) {
	plan := "Dependencies resolved.\n====\n Package Arch\n====\nRemoving:\n php-gd x86_64\nRemoving dependent packages:\n phpMyAdmin noarch\n\nTransaction Summary\n====\nRemove  3 Packages\n"
	got := transactionSections(plan)
	if len(got) != 2 || got[0] != "Removing" || got[1] != "Removing dependent packages" {
		t.Fatalf("got %v", got)
	}
	if got := transactionSections("Installing:\n php-bcmath\nInstalling weak dependencies:\n x\n"); len(got) != 2 || got[1] != "Installing weak dependencies" {
		t.Fatalf("got %v", got)
	}
	if got := transactionSections("Installing:\n php-x\n     replacing  php-y\nEnabling module streams:\n php 8.4\n"); len(got) != 3 || got[1] != "Replacing" || got[2] != "Enabling module streams" {
		t.Fatalf("got %v", got)
	}
	if !softwareListed("php-pecl-redis6") || softwareListed("php-devel") || softwareListed("php-x;rm") || softwareListed("-php") {
		t.Fatal("softwareListed")
	}
}

// Behind NGINX (the stack is given: the test host may run any stack).
func TestOLSRender(t *testing.T) {
	conf := "user nobody\nlistener Default{\n    address                  *:8088\n    secure                   0\n    map                      Example *\n}\n\nvhTemplate x {\n  listeners Default\n}\n"
	sites := []olsSite{{Domain: "a.test", User: "bob", Root: "/home/bob/public_html", Safe: "a_test"}}
	out, err := olsRenderFor(conf, sites, "nginx_apache")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "*:8088") || strings.Contains(out, "Example *") || !strings.Contains(out, "address                  127.0.0.1:8088") {
		t.Fatalf("listener not rewritten:\n%s", out)
	}
	if !strings.Contains(out, "map                      otono-a_test a.test") || !strings.Contains(out, "virtualhost otono-a_test {") {
		t.Fatalf("site missing:\n%s", out)
	}
	// Strict ownership is switched on, whatever the config held: no block, a block without the
	// line, or the line set to 0.
	for _, start := range []string{conf, "fileAccessControl{\n    followSymbolLink                            1 \n}\n" + conf, "fileAccessControl{\n    forceStrictOwnership    0\n}\n" + conf} {
		got, err := olsRenderFor(start, sites, "nginx_apache")
		if err != nil || strings.Count(got, "forceStrictOwnership") != 1 || !strings.Contains(got, "forceStrictOwnership                        1") || strings.Count(got, "fileAccessControl") != 1 {
			t.Fatalf("strict ownership: %v\n%s", err, got)
		}
	}
	again, _ := olsRenderFor(out, sites, "nginx_apache")
	if again != out {
		t.Fatalf("render is not idempotent:\n%s\n----\n%s", out, again)
	}
	empty, _ := olsRenderFor(out, nil, "nginx_apache")
	if strings.Contains(empty, "otono-a_test") {
		t.Fatalf("removed site still present:\n%s", empty)
	}
	if _, err := olsRenderFor("no listener", nil, "nginx_apache"); err == nil {
		t.Fatal("expected error without listener")
	}
}

func TestOLSRenderStack(t *testing.T) {
	conf := "useIpInProxyHeader 2\nlistener Default{\n    address                  127.0.0.1:8088\n    secure                   0\n}\n"
	sites := []olsSite{{Domain: "a.test", User: "bob", Root: "/home/bob/public_html", Safe: "a_test"}}
	saved := olsSecureCert
	olsSecureCert = func() (string, string) { return "/t/_hostname.crt", "/t/_hostname.key" }
	defer func() { olsSecureCert = saved }()
	out, err := olsRenderFor(conf, sites, "openlitespeed")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"certFile                 /t/_hostname.crt\n", "keyFile                  /t/_hostname.key\n", "address                  *:80\n", "address                  *:443\n", "address                  *:" + webmailPort + "\n    secure                   1\n    keyFile                  /t/_hostname.key\n", "map                      otonotools *", "virtualhost otonotools {", "map                      otono-a_test a.test"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	if !regexp.MustCompile(`(?m)^useIpInProxyHeader\s+0$`).MatchString(out) || strings.Contains(out, "127.0.0.1:8088") {
		t.Fatalf("proxy header or listener:\n%s", out)
	}
	if again, _ := olsRenderFor(out, sites, "openlitespeed"); again != out {
		t.Fatalf("not idempotent:\n%s\n----\n%s", out, again)
	}
	back, _ := olsRenderFor(out, sites, "nginx_apache")
	if strings.Contains(back, "*:443") || strings.Contains(back, "otonotools") || !strings.Contains(back, "127.0.0.1:8088") || !regexp.MustCompile(`(?m)^useIpInProxyHeader\s+2$`).MatchString(back) {
		t.Fatalf("behind NGINX:\n%s", back)
	}
}

func TestPHPRuntimes(t *testing.T) {
	rt, _ := phprt.Get("8.4", phprt.FPM)
	if rt.Service != "php84-php-fpm" || rt.PoolDir != "/etc/opt/remi/php84/php-fpm.d" || rt.Socket("bob-a_test") != "/run/php-fpm/otono-bob-a_test-84.sock" {
		t.Fatalf("%+v", rt)
	}
	if sys, _ := phprt.Get("8.3", ""); !sys.System || sys.Binary != "/usr/sbin/php-fpm" {
		t.Fatalf("%+v", sys)
	}
	if ls, _ := phprt.Get("8.3", phprt.LSPHP); ls.Binary != "/usr/local/lsws/lsphp83/bin/lsphp" {
		t.Fatalf("%+v", ls)
	}
	if _, err := phprt.Get("9.9", ""); err == nil {
		t.Fatal("bad version accepted")
	}
	if !softwareIsProtected("php84-php-fpm") || !softwareIsProtected("lsphp84-common") || softwareIsProtected("php84-php-gd") || softwareIsProtected("lsphp84-redis") {
		t.Fatal("protection")
	}
	if !softwareListed("php84-php-pecl-redis6") || !softwareListed("lsphp83-imagick") || softwareListed("php99-php-gd") || softwareListed("lsphp83") {
		t.Fatal("listing")
	}
	if phprt.ServiceForPoolDir("/etc/opt/remi/php81/php-fpm.d") != "php81-php-fpm" || phprt.ServiceForPoolDir("/etc/x") != "" {
		t.Fatal("service for dir")
	}
}

func TestHtaccessFingerprint(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", ".htaccess"), []byte("RewriteEngine On\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// A symlinked folder is not followed: a change behind it must not count.
	if err := os.WriteFile(filepath.Join(outside, ".htaccess"), []byte("a"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	first := htaccessFingerprint(root)
	if err := os.WriteFile(filepath.Join(outside, ".htaccess"), []byte("changed"), 0644); err != nil {
		t.Fatal(err)
	}
	if htaccessFingerprint(root) != first {
		t.Fatal("followed a symlinked folder")
	}
	if err := os.WriteFile(filepath.Join(root, "sub", ".htaccess"), []byte("RewriteEngine Off\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if htaccessFingerprint(root) == first {
		t.Fatal("edit not detected")
	}
	// The same size with the modification time set back: the change time still tells.
	file := filepath.Join(root, "sub", ".htaccess")
	info, _ := os.Stat(file)
	first = htaccessFingerprint(root)
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(file, []byte("RewriteEngine On!\n"), 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(file, info.ModTime(), info.ModTime())
	if htaccessFingerprint(root) == first {
		t.Error("a rewrite of the same size with the old time was not detected")
	}
	// vendor/ is not walked, but its own .htaccess counts.
	_ = os.MkdirAll(filepath.Join(root, "vendor", "deep"), 0755)
	first = htaccessFingerprint(root)
	if err := os.WriteFile(filepath.Join(root, "vendor", ".htaccess"), []byte("Require all denied\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if htaccessFingerprint(root) == first {
		t.Error("vendor/.htaccess was not detected")
	}

	// When a tick reloads: only for a change, with OLS running, after the pause. A change that
	// has to wait stays a change (the caller keeps the old fingerprint).
	for _, c := range []struct {
		last, now string
		running   bool
		since     time.Duration
		want      bool
	}{
		{"a", "b", true, time.Minute, true},
		{"a", "a", true, time.Minute, false},
		{"", "b", true, time.Minute, false},
		{"a", "b", false, time.Minute, false},
		{"a", "b", true, 5 * time.Second, false},
	} {
		if got := olsHtaccessDue(c.last, c.now, c.running, c.since); got != c.want {
			t.Errorf("olsHtaccessDue(%q,%q,%v,%s) = %v", c.last, c.now, c.running, c.since, got)
		}
	}
}

func TestMailHomeLine(t *testing.T) {
	o := &mailOwner{user: "u", home: "/home/u", uid: 5001, gid: 5002}
	line := mailHomeLine("a@x.test", "{SHA512-CRYPT}h", o, o.maildir("x.test", "a"), "userdb_quota_rule=*:storage=50M")
	want := "a@x.test:{SHA512-CRYPT}h:5001:5002::/home/u/mail/x.test/a::userdb_mail=maildir:~ userdb_sieve=~/sieve/dovecot.sieve userdb_quota_rule=*:storage=50M"
	if line != want {
		t.Fatalf("line\n%s\nwant\n%s", line, want)
	}
	hash, uid, home, extra, ok := mailUserFields(line)
	if !ok || hash != "{SHA512-CRYPT}h" || uid != 5001 || home != "/home/u/mail/x.test/a" || !mailInHome(home) {
		t.Fatalf("fields: %v %q %d %q", ok, hash, uid, home)
	}
	if got := mailExtraWithoutLocation(extra); got != "userdb_quota_rule=*:storage=50M" {
		t.Fatalf("extra: %q", got)
	}
	if mailInHome("/var/vmail/x.test/a") {
		t.Fatal("/var/vmail is not a home")
	}
}

func TestHomeBackupEntries(t *testing.T) {
	for in, want := range map[string]string{
		"./": "homedir/", ".": "homedir/", "./a/b": "homedir/a/b", "./../../etc/passwd": "homedir/etc/passwd",
		"./backups": "", "./backups/x.tar.gz": "", "./backupsold/x": "homedir/backupsold/x", "/etc/shadow": "homedir/etc/shadow",
	} {
		if got := homeEntryName(in); got != want {
			t.Errorf("homeEntryName(%q) = %q, want %q", in, got, want)
		}
	}
	var buf strings.Builder
	c := &cappedWriter{w: &buf, max: 5}
	if _, err := c.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("def")); err == nil || !c.exceeded {
		t.Fatal("cap not enforced")
	}
	if !homeBackupName.MatchString("backup-20261210T141703Z.tar.gz") || homeBackupName.MatchString("../backup-20261210T141703Z.tar.gz") {
		t.Fatal("backup name pattern")
	}
	for name, want := range map[string]bool{"backup-20261210T141703Z (1).tar.gz": true, "backup-x.tar.gz": true, "../backup-x.tar.gz": false, "backup-a/b.tar.gz": false, "backup-x\n.tar.gz": false, "backup-x.tar.gz.part": false} {
		if homeBackupFileName.MatchString(name) != want {
			t.Fatalf("uploaded backup name %q", name)
		}
	}
}

func TestSHA512Crypt(t *testing.T) {
	// The test vectors of Drepper's specification (5000 rounds).
	if got := security.SHA512CryptSalt([]byte("Hello world!"), []byte("saltstring")); got != "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1" {
		t.Fatalf("got %s", got)
	}
	a, _ := security.SHA512Crypt("x")
	b, _ := security.SHA512Crypt("x")
	if a == b || len(a) != 3+16+1+86 {
		t.Fatalf("salt not random or bad length: %s %s", a, b)
	}
}

func greylistOn(t *testing.T) {
	old := greylistFlag
	greylistFlag = filepath.Join(t.TempDir(), "on")
	t.Cleanup(func() { greylistFlag = old })
	if err := os.WriteFile(greylistFlag, nil, 0600); err != nil {
		t.Fatal(err)
	}
}

// smtpd reads one line "action=..."; anything after it is no part of the answer.
func TestGreylistPolicyAnswer(t *testing.T) {
	greylistOn(t)
	greylists = &greylistStore{entries: map[string]greylistEntry{}}
	got := policyAction(map[string]string{"policy_context": "greylist", "client_address": "203.0.113.9", "protocol_state": "RCPT"})
	if want := "DEFER Greylisted. Please retry in a few minutes."; got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestGreylistDecide(t *testing.T) {
	greylistOn(t)
	g := &greylistStore{entries: map[string]greylistEntry{}}
	f := map[string]string{"client_address": "203.0.113.9", "sender": "a@x.test", "recipient": "b@y.test"}
	now := time.Now().UTC()
	if !strings.Contains(greylistDecide(g, f, now), "DEFER") || !strings.Contains(greylistDecide(g, f, now.Add(6*time.Minute)), "DUNNO") {
		t.Fatal("first defer, retry pass")
	}
	g.entries["old|a|b"] = greylistEntry{FirstSeen: now.Add(-48 * time.Hour)}
	g.prune(now)
	if _, ok := g.entries["old|a|b"]; ok || len(g.entries) != 1 {
		t.Fatalf("prune: %v", g.entries)
	}
}

func TestLocalSendLimitIgnoresSMTPAndOldShims(t *testing.T) {
	msg := "Received: by h (Postfix, from userid 0)\nSubject: x\n\nb\n"
	if _, over, spam := localSendLimit(map[string]any{}, msg, "a@b.test", time.Now()); over != "" || spam {
		t.Fatal("an older shim (no client facts) is never limited")
	}
	if _, over, spam := localSendLimit(map[string]any{"client": map[string]any{"address": "203.0.113.5"}}, msg, "a@b.test", time.Now()); over != "" || spam {
		t.Fatal("SMTP mail is limited by the policy service, not here")
	}
	if m := pickupUIDRE.FindStringSubmatch("by host.test (Postfix, from userid 1001)\n\tid ABC"); m == nil || m[1] != "1001" {
		t.Fatal("pickup uid")
	}
}

func TestTrustedReceived(t *testing.T) {
	line := trustedReceived(map[string]any{"client": map[string]any{"address": "203.0.113.5", "helo": "mx.example", "hostname": "mx.example", "sasl": "u@a.test"}})
	if m := receivedFromRE.FindStringSubmatch(line); m == nil || m[3] != "203.0.113.5" || !strings.Contains(line, "ESMTPSA") {
		t.Fatalf("trusted line %q", line)
	}
	if trustedReceived(map[string]any{"client": map[string]any{"address": "x [1.2.3.4]"}}) != "" {
		t.Fatal("a bad address gives no trusted line")
	}
	f := scanFacts("", "u@a.test", "a.test", "Received: from [192.0.2.77] (forged [192.0.2.77])\n\tby here with ESMTPSA id X\n\nb\n", line, true)
	if f.ClientIP != "203.0.113.5" || !f.Auth {
		t.Fatalf("trusted facts win: %+v", f)
	}
}

func TestAccountFPMFiles(t *testing.T) {
	rt, err := phprt.Get("7.4", phprt.FPM)
	if err != nil {
		t.Fatal(err)
	}
	if got := accountFPMUnit("diaverum", rt); got != "otono-php74-diaverum.service" {
		t.Fatalf("unit %q", got)
	}
	if poolUser("diaverum-chat_example_ro") != "diaverum" {
		t.Fatal("pool user")
	}
	conf := accountFPM{user: "diaverum", rt: rt}.config()
	if timeout := strings.Index(conf, "process_control_timeout = 10s\n"); timeout < 0 || timeout > strings.Index(conf, "00-otono-global") {
		t.Errorf("process_control_timeout missing or after the admin's settings:\n%s", conf)
	}
	for _, want := range []string{"daemonize = no\n", "include = /etc/otono/php-fpm/diaverum/74/otono-*.conf\n", "error_log = syslog\n", "syslog.ident = otono-php74-diaverum\n"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("config lacks %q:\n%s", want, conf)
		}
	}
	unit := accountFPM{user: "diaverum", rt: rt}.unitFile(5001)
	for _, want := range []string{"Slice=user-5001.slice\n", "RuntimeDirectoryPreserve=yes\n", "ExecStart=/opt/remi/php74/root/usr/sbin/php-fpm --nodaemonize --fpm-config /etc/otono/php-fpm/diaverum/74/php-fpm.conf\n"} {
		if !strings.Contains(unit, want) {
			t.Fatalf("unit lacks %q", want)
		}
	}
	if strings.Contains(unit, "PHP_INI_SCAN_DIR") {
		t.Fatal("the account master uses the server's php.d")
	}
	// A site's own master: same slice, its own folder, unit and php.d.
	own := siteFPM("diaverum-chat_example_ro", rt)
	if own.unit() != "otono-php74-diaverum-chat_example_ro.service" || own.dir() != "/etc/otono/php-fpm/diaverum/74-chat_example_ro" {
		t.Fatalf("site master %q %q", own.unit(), own.dir())
	}
	unit = own.unitFile(5001)
	for _, want := range []string{"Slice=user-5001.slice\n", "Environment=PHP_INI_SCAN_DIR=/etc/otono/php-fpm/diaverum/74-chat_example_ro/php.d\n",
		"--fpm-config /etc/otono/php-fpm/diaverum/74-chat_example_ro/php-fpm.conf\n"} {
		if !strings.Contains(unit, want) {
			t.Fatalf("site unit lacks %q", want)
		}
	}
	if m := masterDirRE.FindStringSubmatch("74-chat_example_ro"); m == nil || m[1] != "74" || masterDirRE.MatchString("74-../x") {
		t.Fatal("master folder names")
	}
}

// A deleted mailbox or domain takes only its own Radicale logins.
func TestRadicaleGone(t *testing.T) {
	for _, c := range []struct {
		login, target string
		want          bool
	}{
		{"a@x.test", "a@x.test", true},
		{"a@x.test", "@x.test", true},
		{"a@sub.x.test", "@x.test", false}, // a subdomain is its own domain
		{"a@yx.test", "@x.test", false},
		{"ab@x.test", "b@x.test", false},
	} {
		if got := radicaleGone(c.login, c.target); got != c.want {
			t.Errorf("%s %s: %v", c.login, c.target, got)
		}
	}
}

// Only hashes Radicale's autodetect checks as hashes are mirrored: any other would be
// compared as a plaintext password, so the hash itself would log in.
func TestRadicaleHashFromDovecot(t *testing.T) {
	salt16, h86, h43 := "abcdefghijklmnop", strings.Repeat("a", 86), strings.Repeat("b", 43)
	for _, c := range []struct {
		field string
		want  bool
	}{
		{"{SHA512-CRYPT}$6$" + salt16 + "$" + h86, true},
		{"{CRYPT}$6$rounds=5000$" + salt16 + "$" + h86, true},
		{"{CRYPT}$5$" + salt16 + "$" + h43, true},
		{"{CRYPT}$1$abcdefgh$" + strings.Repeat("c", 22), false}, // md5-crypt: not apr1
		{"{CRYPT}$6$short$" + h86, false},                        // Radicale wants 16 salt characters
		{"{CRYPT}$6$" + salt16 + "$" + h86 + "x", false},
		{"{PLAIN}secret", false},
		{"$2y$10$" + strings.Repeat("d", 53), false}, // bcrypt never comes from otono-users
		{"", false},
	} {
		if got := radicaleHashFromDovecot(c.field) != ""; got != c.want {
			t.Errorf("%q: %v", c.field, got)
		}
	}
	if s, err := security.SHA512Crypt("a test password"); err != nil || radicaleHashFromDovecot(s) != s {
		t.Errorf("the panel's own hash must be mirrored: %q %v", s, err)
	}
}

// A delete takes only the target's plain folders and never follows a symlink out of the
// collection root, nor through a symlinked root.
func TestRadicaleDropCollections(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "collection-root")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{"a@x.test/cal", "b@x.test", "a@y.test", "c@sub.x.test", "notmail"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(outside, "keep"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "d@x.test")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "a@x.test", "cal", "link")); err != nil {
		t.Fatal(err)
	}
	if err := radicaleDropCollections(root, "@x.test"); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"a@x.test": false, "b@x.test": false, "a@y.test": true, "c@sub.x.test": true, "notmail": true, "d@x.test": true} {
		if _, err := os.Lstat(filepath.Join(root, name)); (err == nil) != want {
			t.Errorf("%s kept=%v", name, err == nil)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Fatal("a symlink was followed")
	}
	link := filepath.Join(base, "linked-root")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	if radicaleDropCollections(link, "@y.test") == nil {
		t.Fatal("a symlinked collection root must be refused")
	}
	if _, err := os.Stat(filepath.Join(root, "a@y.test")); err != nil {
		t.Fatal("removed through a symlinked root")
	}
}

// TestRedisAccountFiles: an account's Redis has no network port, a socket only its user opens,
// no data on disk and a memory limit in both its settings and the unit.
func TestRedisAccountFiles(t *testing.T) {
	args := redisArgs("zzuser", 64) + " "
	for _, want := range []string{"--port 0 ", "--unixsocket /run/otono-redis/zzuser/redis.sock ", "--unixsocketperm 600 ", "--maxmemory 64mb ", `--save "" `, "--appendonly no "} {
		if !strings.Contains(args, want) {
			t.Errorf("settings lack %q", want)
		}
	}
	if m := redisMemoryRE.FindStringSubmatch(args); m == nil || m[1] != "64" {
		t.Errorf("the limit is not read back: %v", m)
	}
	unit := redisUnitText("zzuser", "zzuser", "1234", "/usr/bin/valkey-server", 64)
	for _, want := range []string{"User=zzuser\n", "Group=zzuser\n", "Slice=user-1234.slice\n", "MemoryMax=112M\n", "ProtectHome=yes\n", "NoNewPrivileges=yes\n", "PrivateNetwork=yes\n", "RestrictAddressFamilies=AF_UNIX\n",
		"RequiresMountsFor=/run/otono-redis/zzuser\n", "ReadWritePaths=/run/otono-redis/zzuser\n", "ExecStart=/usr/bin/valkey-server --port 0 --unixsocket /run/otono-redis/zzuser/redis.sock "} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q", want)
		}
	}
	// The mount unit's name must be the escaped path, or systemd refuses the unit.
	if got := redisMountUnit("zz-us_er"); got != `run-otono\x2dredis-zz\x2dus_er.mount` {
		t.Errorf("mount unit name %q", got)
	}
	if mount := redisMountText("zzuser", "1234", "1235"); !strings.Contains(mount, "Where=/run/otono-redis/zzuser\n") ||
		!strings.Contains(mount, "size=256k,nr_inodes=32,mode=0700,uid=1234,gid=1235,nosuid,nodev,noexec,rootcontext=system_u:object_r:redis_var_run_t:s0\n") {
		t.Errorf("mount unit: %s", mount)
	}
	for _, payload := range []map[string]any{
		{"action": "enable", "username": "root", "memoryMb": 64},
		{"action": "enable", "username": "a b", "memoryMb": 64},
		{"action": "status", "username": "../x"},
	} {
		if _, err := redisAccount(payload); err == nil {
			t.Errorf("redisAccount(%v) was accepted", payload)
		}
	}
	if _, err := redisServerOp(map[string]any{"action": "remove"}); err == nil {
		t.Error("unknown server action accepted")
	}
}
