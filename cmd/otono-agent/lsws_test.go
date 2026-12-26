package main

import (
	"os"
	"strings"
	"testing"

	"otonopanel/v3/internal/phprt"
)

func TestLSWSHandlersXML(t *testing.T) {
	config := "<httpServerConfig>\n  <phpConfig>\n    <phpHandler>\n      <id>php74</id>\n      <command>/old</command>\n      <suffixes>php74</suffixes>\n    </phpHandler>\n    <maxConns>35</maxConns>\n  </phpConfig>\n</httpServerConfig>\n"
	out, err := lswsHandlersXML(config, []string{"8.3", "8.4"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "/old") || strings.Count(out, "<phpHandler>") != 2 {
		t.Fatalf("old handler kept or wrong count:\n%s", out)
	}
	for _, want := range []string{"<id>php83</id>", "<command>/usr/local/lsws/lsphp83/bin/lsphp</command>", "<suffixes>php84</suffixes>", "<maxConns>35</maxConns>"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	if again, _ := lswsHandlersXML(out, []string{"8.3", "8.4"}); again != out {
		t.Error("not idempotent")
	}
	if _, err := lswsHandlersXML("<x/>", nil); err == nil {
		t.Error("missing <phpConfig> accepted")
	}
}

func TestLSWSSetXML(t *testing.T) {
	out, err := lswsSetXML("<a><apachePortOffset>2000</apachePortOffset></a>", map[string]string{"apachePortOffset": "0"})
	if err != nil || out != "<a><apachePortOffset>0</apachePortOffset></a>" {
		t.Fatalf("%q %v", out, err)
	}
	if _, err := lswsSetXML("<a></a>", map[string]string{"phpSuExec": "1"}); err == nil {
		t.Error("missing tag accepted")
	}
}

func TestLSWSVhost(t *testing.T) {
	vhost := "<VirtualHost 127.0.0.1:8008>\n    <Directory /home/u/public_html>\n        Options -Indexes +SymLinksIfOwnerMatch\n        AllowOverride AuthConfig Indexes Limit Options=Indexes,SymLinksIfOwnerMatch\n        AllowOverrideList Redirect RewriteEngine\n        Require all granted\n    </Directory>\n    ProxyFCGISetEnvIf \"true\" !PHP_ADMIN_VALUE\n    ProxyFCGISetEnvIf \"true\" !PHP_VALUE\n</VirtualHost>\n"
	out := lswsVhostDirectory(vhost)
	for _, gone := range []string{"Options=", "AllowOverrideList", "ProxyFCGISetEnvIf"} {
		if strings.Contains(out, gone) {
			t.Errorf("%s kept:\n%s", gone, out)
		}
	}
	for _, want := range []string{"        AllowOverride FileInfo AuthConfig Indexes Limit\n", "Options -Indexes -ExecCGI -Includes +SymLinksIfOwnerMatch"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}

	rt, err := phprt.Get("8.3", phprt.LSPHP)
	if err != nil {
		t.Fatal(err)
	}
	opts := phpSiteOpts{Basedir: "/home/u/public_html:/home/u/tmp", SessionPath: "/home/u/tmp", Lines: []string{"php_admin_value memory_limit 256M", "php_value include_path .:/usr/share/pear", "php_admin_value mail.force_extra_parameters \"-f a@b.c\""}}
	php := lswsVhostPHP("u", &rt, opts, "/home/u/tmp")
	for _, want := range []string{"SuexecUserGroup u u", "AddHandler application/x-httpd-php83 .php", "php_admin_value open_basedir \"/home/u/public_html:/home/u/tmp\"", "php_admin_value memory_limit \"256M\"", "php_value include_path \".:/usr/share/pear\"", "mail.force_extra_parameters \"-f a@b.c\"\n"} {
		if !strings.Contains(php, want) {
			t.Errorf("missing %q:\n%s", want, php)
		}
	}
	// lswsSitesUsing finds the handler by this text.
	if m := lswsHandlerUseRE.FindStringSubmatch(php); m == nil || m[1] != "83" {
		t.Error("handler line not matched by lswsHandlerUseRE")
	}
	if none := lswsVhostPHP("u", nil, phpSiteOpts{}, "/home/u/tmp"); !strings.Contains(none, "Require all denied") || strings.Contains(none, "AddHandler") {
		t.Errorf("no-PHP block wrong:\n%s", none)
	}
	if lswsVhostSafe(out) != nil || lswsVhostSafe(vhost) == nil {
		t.Error("lswsVhostSafe")
	}
	if lswsVersionOK("8.6") || !lswsVersionOK("8.5") {
		t.Error("version range")
	}
}

// TestLSWSRealXML runs the install's XML edits on a real httpd_config.xml (LSWS_XML=path).
func TestLSWSRealXML(t *testing.T) {
	path := os.Getenv("LSWS_XML")
	if path == "" {
		t.Skip("LSWS_XML not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := lswsSetXML(string(raw), map[string]string{"phpSuExec": "1", "checkSymbolLink": "1", "autoUpdateDownloadPkg": "0", "apachePortOffset": "2000"})
	if err != nil {
		t.Fatal(err)
	}
	if c, err = lswsHandlersXML(c, []string{"8.3"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c, "<id>php83</id>") || !strings.Contains(c, "<autoUpdateDownloadPkg>0</autoUpdateDownloadPkg>") {
		t.Fatal("edits missing")
	}
}

func TestLSWSRelease(t *testing.T) {
	version, url, err := lswsRelease("LSWS=6.3.8\nLSWS_STABLE=6.3.8 BUILD 5\nPHP-LSAPI=8.6.1\n")
	if err != nil || version != "6.3.8" || url != "https://www.litespeedtech.com/packages/6.0/lsws-6.3.8-ent-x86_64-linux.tar.gz" {
		t.Fatalf("got %q %q %v", version, url, err)
	}
	for _, bad := range []string{"", "<html>LSWS=6.3.8\n", "LSWS=\n", "LSWS=6.3.8/../x\n", "LSWS=6.3.8 BUILD 5\n", "LSWS_STABLE=6.3.8\n"} {
		if _, _, err := lswsRelease(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestLSWSUseVersion(t *testing.T) {
	kept := "SetHandler none\nAddType text/plain .php\n# AddHandler application/x-httpd-ea-php81 .php\nAddHandler cgi-script .cgi\nAddType application/x-httpd-php-source .phps\n"
	in := "<IfModule mime_module>\n  AddHandler application/x-httpd-ea-php81 .php .php8 .phtml\n</IfModule>\r\nSetHandler \"application/x-httpd-alt-php74___lsphp\"\naddtype application/x-httpd-php .html\r\n" + kept
	want := "<IfModule mime_module>\n  AddHandler application/x-httpd-php83 .php .php8 .phtml\n</IfModule>\r\nSetHandler \"application/x-httpd-php83\"\naddtype application/x-httpd-php83 .html\r\n" + kept
	got := lswsUseVersion(in, "8.3")
	if got != want {
		t.Errorf("got:\n%s", got)
	}
	if lswsUseVersion(got, "8.3") != got {
		t.Error("a second run changes it again")
	}
	if !strings.Contains(lswsUseVersion(got, "8.4"), "x-httpd-php84 .html") {
		t.Error("a new version of the site is not taken over")
	}
}

// Rules that LiteSpeed Enterprise skips stop a switch; the ones it obeys do not.
func TestLSWSOpenRules(t *testing.T) {
	for text, want := range map[string]string{
		"Require ip 192.0.2.1\n":                               "Require ip 192.0.2.1",
		"<RequireAny>\r\n  require host example.com\r\n":       "require host example.com",
		"Require expr %{REMOTE_ADDR} == '192.0.2.1'\n":         "Require expr %{REMOTE_ADDR} == '192.0.2.1'",
		"Require \\\nip 192.0.2.1\n":                           "Require  ip 192.0.2.1",
		"Require 'ip' 192.0.2.1\n":                             "Require 'ip' 192.0.2.1",
		"Require all granted\nRequire not ip 192.0.2.1\n":      "",
		"Require local\nRequire valid-user\nRequire user ip\n": "",
		"# Require ip 192.0.2.1\nAllow from 192.0.2.1\n":       "",
	} {
		if got := lswsOpenRule(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}
