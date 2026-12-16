package main

import (
	"strings"
	"testing"
)

func TestFail2banConfig(t *testing.T) {
	conf, err := fail2banConfig("::ffff:203.0.113.9", []int{22, 2222})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ignoreip = 127.0.0.1/8 ::1 203.0.113.9\n", "[sshd]\nenabled = true\nbackend = auto\nlogpath = /var/log/secure\nport = 22,2222\n", "[pure-ftpd]\nenabled = true\nbackend = auto\nlogpath = /var/log/messages\nport = 21\n", "[postfix-sasl]\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("config lacks %q", want)
		}
	}
	// A hostile value must not reach the INI file.
	for _, bad := range []string{"1.2.3.4\n[sshd]\nenabled = false", "0.0.0.0/0", "example.com"} {
		if _, err := fail2banConfig(bad, []int{22}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if conf, _ := fail2banConfig("", []int{22}); !strings.Contains(conf, "ignoreip = 127.0.0.1/8 ::1\n") {
		t.Error("empty ignore address changed the default list")
	}
}

func TestFail2banParseJail(t *testing.T) {
	out := "Status for the jail: sshd\n|- Filter\n|  |- Currently failed:\t3\n|  |- Total failed:\t40\n|  `- File list:\t/var/log/secure\n`- Actions\n   |- Currently banned:\t2\n   |- Total banned:\t9\n   `- Banned IP list:\t198.51.100.7 2001:db8::1 <script>\n"
	j := fail2banParseJail("sshd", out)
	if j["failed"] != 3 || j["banned"] != 2 {
		t.Fatalf("counts: %v", j)
	}
	if ips := j["ips"].([]string); strings.Join(ips, ",") != "198.51.100.7,2001:db8::1" {
		t.Fatalf("ips: %v", ips)
	}
	empty := fail2banParseJail("dovecot", "   |- Currently banned:\t0\n   `- Banned IP list:\t\n")
	if len(empty["ips"].([]string)) != 0 {
		t.Fatalf("empty list: %v", empty)
	}
}

func TestRepoEnabled(t *testing.T) {
	list := "repo id     repo name\nappstream   AlmaLinux\nepel-testing  x\n"
	if repoEnabled(list, "epel") {
		t.Fatal("epel-testing counted as epel")
	}
	if !repoEnabled(list+"epel   Extra Packages\n", "epel") {
		t.Fatal("epel not found")
	}
}
