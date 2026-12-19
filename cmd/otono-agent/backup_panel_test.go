package main

import (
	"strings"
	"testing"
)

func TestGrantUser(t *testing.T) {
	cases := map[string]string{
		"GRANT USAGE ON *.* TO `zz_db`@`localhost` IDENTIFIED BY PASSWORD '*AB';": "zz_db",
		"GRANT ALL PRIVILEGES ON `zz_db`.* TO 'zz_db'@'localhost';":               "zz_db",
		"grant select on x.* to `a`@`%`;":                                         "", // lower-case TO not matched: dropped
		"DROP USER `zz_db`@`localhost`;":                                          "",
		"GRANT ALL ON *.* TO `bad name`@`localhost`;":                             "",
		"GRANT ALL ON *.* TO zz@localhost;":                                       "",
	}
	for stmt, want := range cases {
		if got := grantUser(stmt); got != want {
			t.Errorf("grantUser(%q) = %q, want %q", stmt, got, want)
		}
	}
}

func TestStripCryptScheme(t *testing.T) {
	hash := "$6$abcdefgh$" + strings.Repeat("x", 86)
	if got := stripCryptScheme("{SHA512-CRYPT}" + hash); got != hash || !cpCryptRE.MatchString(got) {
		t.Fatalf("stripCryptScheme = %q", got)
	}
	if got := stripCryptScheme("{PLAIN}secret"); cpCryptRE.MatchString(got) {
		t.Fatalf("plain password passed as a crypt hash")
	}
}

func TestFilterRestoreGrants(t *testing.T) {
	script := "-- Otono Panel database grants\n" +
		"GRANT USAGE ON *.* TO `zz_a`@`localhost` IDENTIFIED BY PASSWORD '*AA';\n" +
		"GRANT ALL PRIVILEGES ON `zz_a`.* TO `zz_a`@`localhost`;\n" +
		"GRANT USAGE ON *.* TO `zz_b`@`localhost` IDENTIFIED BY PASSWORD '*BB';\n" +
		"GRANT ALL PRIVILEGES ON `other\\_db`.* TO `zz_b`@`localhost`;\n" +
		"GRANT USAGE ON *.* TO `taken`@`localhost` IDENTIFIED BY PASSWORD '*CC';\n" +
		"GRANT ALL PRIVILEGES ON `zz_a`.* TO `taken`@`localhost`;\n" +
		"GRANT ALL PRIVILEGES ON *.* TO `zz_a`@`localhost`;\n" +
		"GRANT ALL PRIVILEGES ON `zz_a`.* TO `zz_a`@`localhost`; DROP USER `x`@`localhost`;\n" +
		"FLUSH PRIVILEGES;\n"
	script += "GRANT ALL PRIVILEGES ON `zz\\\\_c`.* TO `zz_c`@`localhost`;\n"
	exists := func(u string) (bool, error) { return u == "taken", nil }
	kept, users, skipped := filterRestoreGrants(grantsScript(script), map[string]bool{"zz_a": true, "zz_c": true}, exists)
	want := "GRANT USAGE ON *.* TO `zz_a`@`localhost` IDENTIFIED BY PASSWORD '*AA';\n" +
		"GRANT ALL PRIVILEGES ON `zz\\_a`.* TO `zz_a`@`localhost`;\n" + // "_" alone is a wildcard
		"GRANT ALL PRIVILEGES ON `zz\\_c`.* TO `zz_c`@`localhost`;\nFLUSH PRIVILEGES;\n"
	if kept != want {
		t.Fatalf("kept:\n%s\nwant:\n%s", kept, want)
	}
	if len(users) != 2 || users[0] != "zz_a" || users[1] != "zz_c" {
		t.Fatalf("users = %v", users)
	}
	if len(skipped) != 3 { // other_db not restored, taken exists, zz_a server-wide
		t.Fatalf("skipped = %v", skipped)
	}
}

func TestDNSRecordName(t *testing.T) {
	for name, ok := range map[string]bool{"@": true, "*": true, "www": true, "_dmarc": true, "mail.example.com.": true, "*.sub": true, "$include /etc/x": false, "a b": false, "": false} {
		if dnsRecordNameRE.MatchString(name) != ok {
			t.Errorf("%q: want %v", name, ok)
		}
	}
}

func TestFTPLoginHome(t *testing.T) {
	for _, c := range []struct {
		home, account string
		ok            bool
	}{
		{"/home/alice", "", true},
		{"/home/alice/shop", "/home/alice", true},
		{"/home/alice/a/b", "/home/alice", true},
		{"/home/alice/../bob", "/home/alice", false},
		{"/home/bob/x", "/home/alice", false},
		{"/home/alicex", "/home/alice", false},
		{"/home/alice/a:b", "/home/alice", false},
		{"/home/alice/a\nb", "/home/alice", false},
		{"/etc", "", false},
		{"/home/alice/x", "/home/alice/x", false}, // the account home must be /home/<user>
	} {
		_, _, err := ftpLoginHome(c.home, c.account)
		if (err == nil) != c.ok {
			t.Errorf("ftpLoginHome(%q, %q) error %v, want ok=%v", c.home, c.account, err, c.ok)
		}
	}
	if validFTPHash("$2a$10$abc:def") || validFTPHash("$2a$10$"+strings.Repeat("a", 53)+"\n") {
		t.Error("a hash with : or a newline passed")
	}
}
