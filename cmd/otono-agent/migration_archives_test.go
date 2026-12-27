package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveRootUser(t *testing.T) {
	for name, want := range map[string]string{
		"cpmove-alice":                         "alice",
		"backup-12.10.2026_00-15-32_bob":       "bob",
		"backup-1.2.2026_3-4-5_c_d":            "c_d",
		"cpmove-../etc":                        "",
		"backup-12.10.2026_00-15-32_Bob":       "",
		"homedir":                              "",
		"cpmove-":                              "",
		"backup-12.10.2026_00-15-32_bob/extra": "",
	} {
		got, ok := archiveRootUser(name)
		if got != want || ok != (want != "") {
			t.Errorf("%q: got %q %v, want %q", name, got, ok, want)
		}
	}
}

func TestScheduledRootUser(t *testing.T) {
	files := map[string]bool{"diaverum/cp/diaverum": true, "homedir/userdata/x": true}
	has := func(rel string) bool { return files[rel] }
	if u, ok := scheduledRootUser("diaverum", has); !ok || u != "diaverum" {
		t.Errorf("scheduled backup not recognized: %q %v", u, ok)
	}
	for _, name := range []string{"homedir", "Diaverum", "../etc", "mysql"} {
		if _, ok := scheduledRootUser(name, has); ok {
			t.Errorf("%q recognized without cPanel files", name)
		}
	}
}

func TestInsideFolderRefusesEscape(t *testing.T) {
	base := t.TempDir()
	if err := os.Symlink("/etc", filepath.Join(base, "out")); err != nil {
		t.Fatal(err)
	}
	if _, err := insideFolder(base, filepath.Join(base, "out"), true); err == nil {
		t.Error("a link to /etc was accepted")
	}
	if _, err := insideFolder(base, filepath.Join(base, "ok/sub"), true); err != nil && !strings.Contains(err.Error(), "system folder") {
		t.Errorf("plain sub-folder refused: %v", err)
	}
	if err := notSystemFolder("/var/lib/mysql"); err == nil {
		t.Error("/var/lib/mysql accepted")
	}
}

func TestLocalDestPathRefusesSystemFolders(t *testing.T) {
	for _, p := range []string{"/", "/etc", "/home", "/var/lib/mysql", "relative", "/mnt/../etc"} {
		if _, err := localDestPath(p); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
}

func TestCPanelParts(t *testing.T) {
	main := "---\naddon_domains:\n  shop.com: shop.example.ro\nmain_domain: example.ro\nparked_domains: []\n\nsub_domains:\n  - chat.example.ro\n  - shop.example.ro\n"
	if got := strings.Join(cpYAMLList(main, "sub_domains"), ","); got != "chat.example.ro,shop.example.ro" {
		t.Fatalf("sub_domains %q", got)
	}
	if got := strings.Join(cpYAMLList(main, "addon_domains"), ","); got != "shop.com=shop.example.ro" {
		t.Fatalf("addon_domains %q", got)
	}
	if len(cpYAMLList(main, "parked_domains")) != 0 {
		t.Fatal("parked_domains")
	}
	for root, want := range map[string]string{"/home/old/public_html/x": "/home/new/public_html/x", "/home/old/chat.example.ro": "/home/new/chat.example.ro", "/home/old/../etc": "", "/etc": "", "/home/old": "", "/home/old/a;b": ""} {
		got, _ := cpDocRoot(filepath.Clean(root), "/home/old", "/home/new")
		if got != want {
			t.Fatalf("docroot %q: %q", root, got)
		}
	}
	grants := "GRANT USAGE ON *.* TO 'acct_u'@'localhost' IDENTIFIED BY PASSWORD '*0123456789ABCDEF0123456789ABCDEF01234567';\n" +
		"GRANT ALL PRIVILEGES ON `acct\\_db`.* TO 'acct_u'@'localhost';\n" +
		"GRANT SELECT, INSERT ON `acct\\_two`.* TO 'acct_u'@'localhost';\n" +
		"GRANT SELECT, FILE ON `acct\\_db`.* TO 'acct_x'@'localhost';\n" +
		"GRANT USAGE ON *.* TO 'acct_x'@'localhost' IDENTIFIED BY PASSWORD 'x'' OR 1';\n" +
		"GRANT USAGE ON *.* TO 'acct_u'@'10.0.0.1' IDENTIFIED BY PASSWORD '*0123456789ABCDEF0123456789ABCDEF01234567';\n"
	users, skipped := cpParseGrants(grants)
	u := users["acct_u"]
	if u == nil || u.hash == "" || u.grants["acct_db"] != "ALL PRIVILEGES" || u.grants["acct_two"] != "SELECT, INSERT" {
		t.Fatalf("parsed user %+v", u)
	}
	if x := users["acct_x"]; x != nil && (x.hash != "" || len(x.grants) != 0) {
		t.Fatalf("FILE grant or bad hash accepted: %+v", x)
	}
	if len(skipped) < 2 {
		t.Fatalf("skipped %v", skipped)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "va"), 0700); err != nil {
		t.Fatal(err)
	}
	va := "info: a@b.ro, |/bin/x\n*: acct\nsales: :fail: No Such User Here\nbad:name: c@d.ro\n"
	if err := os.WriteFile(filepath.Join(dir, "va", "example.ro"), []byte(va), 0600); err != nil {
		t.Fatal(err)
	}
	fwd, catchall, skippedFwd := cpForwarders(dir, []string{"example.ro"}, "/home/acct", nil, "acct", "")
	if len(fwd) != 1 || fwd[0]["source"] != "info@example.ro" || fwd[0]["destination"] != "a@b.ro" || len(catchall) != 0 || len(skippedFwd) < 2 {
		t.Fatalf("forwarders %v %v %v", fwd, catchall, skippedFwd)
	}
	for hash, want := range map[string]bool{"$6$salt$" + strings.Repeat("a", 86): true, "$6$salt$x:1000": false, "plain": false} {
		if cpCryptRE.MatchString(hash) != want {
			t.Fatalf("crypt %q", hash)
		}
	}
}

// TestCPanelFullForwarders reads the lines cPanel writes itself: whole addresses, some of them mailboxes.
func TestCPanelFullForwarders(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "va"), 0700); err != nil {
		t.Fatal(err)
	}
	va := "sales@example.ro: a@b.ro\nTeam@example.ro: a@b.ro, a..b@y.ro, x@-a.ro, c@d.ro\nbox@example.ro: a@b.ro\nself@example.ro: self@example.ro\n" +
		"boxpipe@example.ro: \"|/home/old/bin/x\"\ntickets@example.ro: \"|/home/old/bin/x\"\nx@other.ro: a@b.ro\n" +
		"many@example.ro: " + strings.Repeat("somebody@example.com,", 30) + "a@b.ro\n*: a@b.ro\n"
	if err := os.WriteFile(filepath.Join(dir, "va", "example.ro"), []byte(va), 0600); err != nil {
		t.Fatal(err)
	}
	boxes := []map[string]any{{"email": "box@example.ro"}, {"email": "self@example.ro"}, {"email": "boxpipe@example.ro"}}
	fwd, catchall, skipped := cpForwarders(dir, []string{"example.ro"}, "/home/acct", boxes, "acct", "")
	got := []string{}
	for _, f := range fwd {
		got = append(got, str(f, "source")+" "+str(f, "destination"))
	}
	want := "sales@example.ro a@b.ro|team@example.ro a@b.ro,c@d.ro|box@example.ro box@example.ro,a@b.ro|tickets@example.ro |/home/acct/bin/x"
	if strings.Join(got, "|") != want || catchall["example.ro"] != "a@b.ro" {
		t.Errorf("forwarders %q, catch-all %v", got, catchall)
	}
	if all := strings.Join(skipped, "\n"); len(skipped) != 5 || !strings.Contains(all, "boxpipe@example.ro to a pipe") || !strings.Contains(all, "x@other.ro@example.ro (invalid name)") || !strings.Contains(all, "many@example.ro (too many") {
		t.Errorf("skipped %q", skipped)
	}
}

// The old account's name as a destination is its own mailbox here.
func TestCPanelForwarderToAccount(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "va"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "va", "example.ro"), []byte("info@example.ro: joe, a@b.ro\n*: joe\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fwd, catchall, skipped := cpForwarders(dir, []string{"example.ro"}, "/home/new", nil, "joe", "joe@example.ro")
	if len(fwd) != 1 || str(fwd[0], "destination") != "joe@example.ro,a@b.ro" || catchall["example.ro"] != "joe@example.ro" || len(skipped) != 0 {
		t.Errorf("%v %v %q", fwd, catchall, skipped)
	}
	if !cpNamesAccount(dir, "joe", []string{"example.ro"}) || cpNamesAccount(dir, "jo", []string{"example.ro"}) {
		t.Error("cpNamesAccount")
	}
}

func TestAliasNamesItself(t *testing.T) {
	aliases := "box@a.test box@a.test,x@b.test\nfwd@a.test x@b.test,box@a.test\n"
	for address, want := range map[string]bool{"box@a.test": true, "fwd@a.test": false, "none@a.test": false, "x@a.test": false} {
		if aliasNamesItself(aliases, address) != want {
			t.Errorf("%s: want %v", address, want)
		}
	}
}

func TestCPanelPHPVersion(t *testing.T) {
	for in, want := range map[string]string{"phpversion: ea-php74\n": "7.4", "phpversion: alt-php81": "8.1", "phpversion: inherit": "", "": ""} {
		if got := cpPHPVersion(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestCPanelPHPDirectivesToINI(t *testing.T) {
	in := "#c\r\nphp_flag display_errors on\r\nPHP_Flag  log_errors Off\nphp_value error_log /home/u/e.log\n" +
		"<IfModule mod_php7.c>\nphp_value memory_limit 256M\n</IfModule>\n" +
		"<IfModule !mod_php7.c>\nphp_value max_execution_time 60\n</IfModule>\n" +
		"<IfModule mod_rewrite.c>\nphp_value upload_max_filesize \"64M\"\n</IfModule>\n" +
		"php_admin_value open_basedir /x\nphp_value auto_prepend_file /x.php\nphp_value include_path C:\\x\\\n" +
		"php_value error_log ${HOME}/e\nRewriteEngine On"
	out, ini, dropped := cpPHPDirectivesToINI(in)
	want := []string{"display_errors = On", "log_errors = Off", `error_log = "/home/u/e.log"`, `max_execution_time = "60"`, `upload_max_filesize = "64M"`}
	if strings.Join(ini, "|") != strings.Join(want, "|") {
		t.Fatalf("ini: %q", ini)
	}
	if strings.Join(dropped, ",") != "open_basedir,auto_prepend_file,include_path,error_log" {
		t.Fatalf("dropped: %q", dropped)
	}
	if !strings.Contains(out, "php_value memory_limit 256M\n</IfModule>") || !strings.HasSuffix(out, "RewriteEngine On") {
		t.Fatalf("htaccess:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if cpPHPDirectiveRE.MatchString(line) && !strings.Contains(line, "memory_limit") {
			t.Fatalf("left active: %q", line)
		}
	}
	if again, _, _ := cpPHPDirectivesToINI(out); again != out {
		t.Fatal("a second pass changed the file")
	}
}

func TestCPanelFTPAndAutoresponders(t *testing.T) {
	dir := t.TempDir()
	hash := "$6$saltsalt$" + strings.Repeat("a", 86)
	passwd := "bob:" + hash + ":1001:1001::/home/bob:/bin/bash\n" +
		"bob_logs:x:1001:1001::/usr/local/apache/domlogs/bob:/bin/false\n" +
		"up@example.ro:" + hash + ":1001:1001:bob:/home/bob/public_html/up:/bin/ftpsh\n" +
		"up@shop.ro:" + hash + ":1001:1001:bob:/home/bob/x:/bin/ftpsh\n" +
		"dev@shop.ro:!!:1001:1001:bob:/home/bob/dev:/bin/ftpsh\n" +
		"x@other.ro:" + hash + ":1001:1001:bob:/home/bob/x:/bin/ftpsh\n"
	if err := os.WriteFile(filepath.Join(dir, "proftpdpasswd"), []byte(passwd), 0600); err != nil {
		t.Fatal(err)
	}
	logins, oldHome, skipped := cpFTPLogins(dir, "bob", "example.ro", []string{"example.ro", "shop.ro"})
	if oldHome != "/home/bob" || len(logins) != 2 {
		t.Fatalf("oldHome %q logins %v skipped %v", oldHome, logins, skipped)
	}
	if logins[0]["username"] != "up@example.ro" || logins[0]["passwordHash"] != hash || logins[1]["username"] != "dev@example.ro" || logins[1]["passwordHash"] != "" {
		t.Fatalf("logins %v", logins)
	}
	if joined := strings.Join(skipped, "|"); !strings.Contains(joined, "up@shop.ro (another login") || !strings.Contains(joined, "x@other.ro") || !strings.Contains(joined, "dev@shop.ro imported as dev@example.ro") {
		t.Fatalf("skipped %v", skipped)
	}

	ar := filepath.Join(dir, "homedir", ".autorespond")
	if err := os.MkdirAll(ar, 0700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(ar, "info@example.ro"), []byte("From: \"Info\" <info@example.ro>\r\nSubject: Away\r\nCharset: utf-8\r\n\r\nBack on Monday.\r\n"), 0600)
	_ = os.WriteFile(filepath.Join(ar, "info@example.ro.json"), []byte(`{"interval":24}`), 0600)
	_ = os.WriteFile(filepath.Join(ar, "a@other.ro"), []byte("Subject: x\n\ny"), 0600)
	list, skippedAR := cpAutoresponders(dir, []string{"example.ro"})
	if len(list) != 1 || list[0]["email"] != "info@example.ro" || list[0]["subject"] != "Away" || list[0]["body"] != "Back on Monday." {
		t.Fatalf("autoresponders %v", list)
	}
	if len(skippedAR) != 1 || !strings.Contains(skippedAR[0], "a@other.ro") {
		t.Fatalf("skipped %v", skippedAR)
	}
}

// cPanel cuts the prefix of a long account name to 8 characters. Such a user is the account's
// unless an account of exactly that name lives here.
func TestDatabaseUserOf(t *testing.T) {
	defer func(f func(string) bool) { localUserExists = f }(localUserExists)
	localUserExists = func(string) bool { return false }
	for _, c := range []struct {
		account, name string
		want          bool
	}{
		{"zzaccount", "zzaccount", true}, {"zzaccount", "zzaccount_wp", true}, {"zzaccount", "zzaccoun_wp", true},
		{"zzaccount", "zzaccoun", false}, {"zzaccount", "zzaccou_wp", false}, {"zzaccount", "root", false},
		{"zzaccoun", "zzaccou_wp", false}, {"zzaccoun", "zzaccount_wp", false},
	} {
		if got := databaseUserOf(c.account, c.name); got != c.want {
			t.Errorf("%s of %s: %v", c.name, c.account, got)
		}
	}
	localUserExists = func(name string) bool { return name == "zzaccoun" }
	if databaseUserOf("zzaccount", "zzaccoun_wp") || !databaseUserOf("zzaccoun", "zzaccoun_wp") {
		t.Error("a user of the account with the short name was given to the long one")
	}
}
