package main

import (
	"bytes"
	"crypto/tls"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The catch-all TLS host has the *:80 host's body and the given certificate.
func TestApacheCatchAllTLS(t *testing.T) {
	body := "    DocumentRoot /var/www/html\n    Alias /webmail /usr/share/roundcubemail\n"
	got := apacheCatchAllTLS("panel.example.com", body, "/etc/otono/ssl/_hostname.crt", "/etc/otono/ssl/_hostname.key")
	want := "<VirtualHost *:443>\n    ServerName panel.example.com\n" + body +
		"    SSLEngine on\n    SSLCertificateFile /etc/otono/ssl/_hostname.crt\n    SSLCertificateKeyFile /etc/otono/ssl/_hostname.key\n</VirtualHost>\n"
	if !strings.HasSuffix(got, want) || strings.Count(got, "<VirtualHost") != 1 {
		t.Fatalf("rendered:\n%s\nwant suffix:\n%s", got, want)
	}
}

// Configs an older build bound to an address go back to every address; other ports stay.
func TestUnbindConf(t *testing.T) {
	apache := "<VirtualHost 127.0.0.1:80>\n    ServerName a.test\n</VirtualHost>\n<VirtualHost [2001:db8::1]:443>\n</VirtualHost>\n" +
		"<VirtualHost *:80>\n</VirtualHost>\n<VirtualHost 127.0.0.1:8008>\n</VirtualHost>\n<VirtualHost 203.0.113.5:2090>\n</VirtualHost>\n"
	wantApache := "<VirtualHost *:80>\n    ServerName a.test\n</VirtualHost>\n<VirtualHost *:443>\n</VirtualHost>\n" +
		"<VirtualHost *:80>\n</VirtualHost>\n<VirtualHost 127.0.0.1:8008>\n</VirtualHost>\n<VirtualHost 203.0.113.5:2090>\n</VirtualHost>\n"
	if got := unbindApacheConf(apache); got != wantApache {
		t.Fatalf("apache:\n%s", got)
	}
	nginx := "server {\n    listen 127.0.0.1:80;\n    listen 127.0.0.1:443 ssl;\n    listen [2001:db8::1]:443 ssl;\n    listen 80;\n    listen 2090 default_server;\n    proxy_pass http://127.0.0.1:8008;\n}\n"
	wantNginx := "server {\n    listen 80;\n    listen 443 ssl;\n    listen [::]:443 ssl;\n    listen 80;\n    listen 2090 default_server;\n    proxy_pass http://127.0.0.1:8008;\n}\n"
	if got := unbindNginxConf(nginx); got != wantNginx {
		t.Fatalf("nginx:\n%s", got)
	}
}

// A certificate adds a 443 listen on the site's address family, once.
func TestNginxAddTLSListen(t *testing.T) {
	for in, want := range map[string]string{
		"server {\n    listen 80;\n}\n":                      "server {\n    listen 80;\n    listen 443 ssl;\n}\n",
		"server {\n    listen [::]:80;\n}\n":                 "server {\n    listen [::]:80;\n    listen [::]:443 ssl;\n}\n",
		"server {\n    listen 80;\n    listen 443 ssl;\n}\n": "server {\n    listen 80;\n    listen 443 ssl;\n}\n",
		"server {\n    listen 2090;\n}\n":                    "server {\n    listen 2090;\n}\n",
	} {
		if got := nginxAddTLSListen(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// unbindSites puts every file back when the config test fails.
func TestUnbindSitesRestores(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "otono-a_test.conf")
	before := "<VirtualHost 127.0.0.1:80>\n</VirtualHost>\n"
	_ = os.WriteFile(path, []byte(before), 0644)
	if changed, err := unbindSites(filepath.Join(dir, "otono-*.conf"), "", unbindApacheConf, "false"); changed || err == nil || string(mustRead(path)) != before {
		t.Fatalf("failed test kept the change: %v %v %q", changed, err, mustRead(path))
	}
	if changed, err := unbindSites(filepath.Join(dir, "otono-*.conf"), "", unbindApacheConf, "true"); !changed || err != nil || string(mustRead(path)) != "<VirtualHost *:80>\n</VirtualHost>\n" {
		t.Fatalf("passing test: %v %v %q", changed, err, mustRead(path))
	}
}

func TestCatchAllCert(t *testing.T) {
	dir := t.TempDir()
	host := "panel.example.com"
	crt, key, err := catchAllCert(dir, host)
	if err != nil || crt != filepath.Join(dir, "_fallback.crt") || key != filepath.Join(dir, "_fallback.key") {
		t.Fatalf("no hostname certificate: got %s %s %v, want the self-signed fallback", crt, key, err)
	}
	pair, err := tls.LoadX509KeyPair(crt, key)
	if err != nil || pair.Leaf.Subject.CommonName != host || pair.Leaf.VerifyHostname(host) != nil {
		t.Fatalf("fallback pair: %v", err)
	}
	if info, err := os.Stat(key); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("fallback key mode: %v %v", info.Mode(), err)
	}
	first, _ := os.ReadFile(crt)
	if crt, _, _ = catchAllCert(dir, host); !bytes.Equal(first, mustRead(crt)) {
		t.Fatal("the fallback is made once, not on every render")
	}

	// A hostname pair whose key does not match is passed over (httpd -t would fail).
	certPEM, keyPEM, err := selfSignedPEM([]string{host}, 1)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, hostCertFile+".crt"), certPEM, 0644)
	_ = os.WriteFile(filepath.Join(dir, hostCertFile+".key"), mustRead(key), 0600)
	if crt, _, _ := catchAllCert(dir, host); crt != filepath.Join(dir, "_fallback.crt") {
		t.Fatalf("mismatched hostname pair used: %s", crt)
	}

	// A good hostname pair wins over the fallback.
	_ = os.WriteFile(filepath.Join(dir, hostCertFile+".key"), keyPEM, 0600)
	if crt, key, err := catchAllCert(dir, host); err != nil || crt != filepath.Join(dir, hostCertFile+".crt") || key != filepath.Join(dir, hostCertFile+".key") {
		t.Fatalf("hostname pair not used: %s %s %v", crt, key, err)
	}
}

// NGINX's default servers hand every name no site has to Apache's catch-all on 8008.
func TestNginxStackConfig(t *testing.T) {
	got := nginxStackConfig("/etc/otono/ssl/_hostname.crt", "/etc/otono/ssl/_hostname.key", true, "")
	for _, want := range []string{
		"server {\n    listen 80 default_server;\n    listen 443 ssl default_server;\n    ssl_certificate /etc/otono/ssl/_hostname.crt;\n    ssl_certificate_key /etc/otono/ssl/_hostname.key;\n    server_name _;\n",
		"server {\n    listen 2090 ssl default_server;\n    ssl_certificate /etc/otono/ssl/_hostname.crt;\n    ssl_certificate_key /etc/otono/ssl/_hostname.key;\n" +
			"    error_page 497 =301 https://$host:2090$request_uri;\n    server_name _;\n    location = / { return 302 /webmail/; }\n",
		"        proxy_set_header Host otono-catchall.invalid;\n",
		"        proxy_set_header X-Forwarded-For $remote_addr;\n",
		"        proxy_redirect http://otono-catchall.invalid:8008/ /;\n",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	if n := strings.Count(got, "proxy_pass http://127.0.0.1:8008;"); n != 2 {
		t.Fatalf("%d proxies:\n%s", n, got)
	}
	if strings.Contains(got, "[::]") || strings.Contains(got, "$host;\n        proxy_set_header X-Real") {
		t.Fatalf("IPv6 listen or client Host to Apache:\n%s", got)
	}
	// No certificate, no labelled webmail port: port 80 only.
	got = nginxStackConfig("", "", false, "")
	if strings.Contains(got, "443") || strings.Contains(got, "2090") || !strings.Contains(got, "    listen 80 default_server;\n    server_name _;\n") {
		t.Fatalf("minimal:\n%s", got)
	}
	// No certificate: no webmail server at all, never a plain one (fail closed).
	if got = nginxStackConfig("", "", true, ""); strings.Contains(got, "2090") {
		t.Fatalf("webmail without certificate:\n%s", got)
	}
}

// The webmail host is TLS with the certificate, sends plain-HTTP requests (mod_ssl's 400)
// to its https:// address, and never redirects to "localhost".
func TestApacheWebmailHost(t *testing.T) {
	got := apacheWebmailHost("panel.example.com", "", "/c.crt", "/c.key")
	for _, want := range []string{"<VirtualHost *:2090>\n", "    ErrorDocument 400 https://panel.example.com:2090/webmail/\n", "    SSLEngine on\n    SSLCertificateFile /c.crt\n    SSLCertificateKeyFile /c.key\n</VirtualHost>\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	if got := apacheWebmailHost("localhost", "", "/c.crt", "/c.key"); strings.Contains(got, "ErrorDocument") || !strings.Contains(got, "SSLEngine on") {
		t.Fatalf("localhost:\n%s", got)
	}
	if got := apacheWebmailHost("panel.example.com", "", "", ""); strings.Contains(got, "SSL") || strings.Contains(got, "ErrorDocument") {
		t.Fatalf("no certificate:\n%s", got)
	}
}

// With NGINX in front, Apache's first host on 127.0.0.1:8008 is the catch-all with the tools
// and the certificate check folder; nothing listens on 80, 443 or 2090.
func TestApacheStackConfigNginx(t *testing.T) {
	got := apacheStackConfig("nginx_apache")
	if !strings.Contains(got, "Listen 127.0.0.1:8008\n<VirtualHost 127.0.0.1:8008>\n    ServerName otono-catchall.invalid\n") || !strings.Contains(got, apacheToolsBlock) ||
		!strings.Contains(got, apacheACMEBlock) || strings.Contains(got, "RequestHeader unset") {
		t.Fatalf("rendered:\n%s", got)
	}
	for _, l := range []string{"Listen 80", "Listen 443", "Listen 2090"} {
		if strings.Contains(got, l+"\n") {
			t.Fatalf("%s in:\n%s", l, got)
		}
	}
	if !strings.Contains(apacheStackConfig("openlitespeed"), apacheACMEBlock) {
		t.Fatal("OpenLiteSpeed's otonotools host proxies the hostname's certificate check here")
	}
	// HTTPS=on from the front server's X-Forwarded-Proto: server level (every vhost inherits
	// it), loopback peers only, and only behind a front server that controls the header.
	if i := strings.Index(got, proxyHTTPSEnv); i < 0 || i > strings.Index(got, "<VirtualHost") || !strings.Contains(proxyHTTPSEnv, "%{CONN_REMOTE_ADDR} -ipmatch '127.0.0.0/8'") {
		t.Fatalf("HTTPS env missing or inside a vhost:\n%s", got)
	}
	if !strings.Contains(apacheStackConfig("openlitespeed"), proxyHTTPSEnv) {
		t.Fatal("OpenLiteSpeed: HTTPS env missing")
	}
	for _, stack := range []string{"apache", "lsws"} {
		if strings.Contains(apacheStackConfig(stack), "HTTPS=on") {
			t.Fatalf("%s: Apache/LiteSpeed answers clients itself, HTTPS=on from a header is spoofable", stack)
		}
	}
	if !strings.Contains(apacheStackConfig("lsws"), "<Directory /var/www/html>\n        Options -Indexes\n") {
		t.Fatal("lsws: LiteSpeed lists the catch-all's folder")
	}
	ng := nginxStackConfig("/c.crt", "/c.key", true, "")
	if strings.Count(ng, "proxy_pass http://127.0.0.1:8008;") != strings.Count(ng, "proxy_set_header X-Forwarded-Proto $scheme;") {
		t.Fatalf("a proxy to 8008 without X-Forwarded-Proto $scheme:\n%s", ng)
	}
}

// phpMyAdmin's Alias is inside the tools block, beside the LiteSpeed PHP handler: from the
// package's server-level Alias alone, LiteSpeed Enterprise sent the PHP source.
func TestApacheToolsBlockAliases(t *testing.T) {
	for _, alias := range []string{"Alias /phpmyadmin /usr/share/phpMyAdmin\n", "Alias /webmail /usr/share/roundcubemail\n"} {
		if !strings.Contains(apacheToolsBlock, alias) {
			t.Errorf("tools block lacks %q", alias)
		}
	}
}

func TestProbeBroken(t *testing.T) {
	for _, c := range []struct {
		before, after int
		want          bool
	}{
		{200, 200, false}, {200, -1, true}, {404, 500, true}, {200, 403, true},
		{403, 403, false}, {404, 403, false}, {302, 403, false}, {302, 404, true}, {200, 404, true}, {403, 404, false}, {200, 302, false}, {403, 200, false},
	} {
		if got := probeBroken(c.before, c.after); got != c.want {
			t.Errorf("%d to %d: broken %v, want %v", c.before, c.after, got, c.want)
		}
	}
}

func TestNginxHTTP2(t *testing.T) {
	conf := nginxStackConfig("/c.crt", "/c.key", true, "")
	for version, want := range map[string]string{"nginx version: nginx/1.26.3\n": "\nhttp2 on;\nserver {\n", "nginx version: nginx/1.25.1\n": "\nhttp2 on;\n",
		"nginx version: nginx/1.20.1\n": "listen 443 ssl http2 default_server;"} {
		if got := nginxHTTP2(conf, version); strings.Count(got, want) != 1 || strings.Count(got, "http2") != 1 {
			t.Errorf("%s:\n%s", version, got)
		}
	}
	if nginxHTTP2(conf, "") != conf {
		t.Error("no version: changed")
	}
}

// An empty site that was refused before may answer an error after; one with a front page may not.
func TestProbeEmptySite(t *testing.T) {
	empty, full := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(full, "index.php"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		root          string
		before, after int
		want          bool
	}{{empty, 403, 500, false}, {empty, 404, 500, false}, {empty, 200, 500, true}, {empty, 401, 500, true}, {empty, 403, -1, true}, {full, 403, 500, true}, {"", 403, 500, true}} {
		if got := (stackProbe{root: c.root}).brokenBy(c.before, c.after); got != c.want {
			t.Errorf("%d to %d: broken %v, want %v", c.before, c.after, got, c.want)
		}
	}
}

// A page that redirects to itself is no answer; one that sets a cookie first, or goes elsewhere, is.
func TestProbeLoop(t *testing.T) {
	for _, c := range []struct {
		to, cookie string
		want       int
	}{{"https://a.test/", "", 508}, {"/", "", 508}, {"https://a.test/", "seen=1", 301}, {"https://www.a.test/", "", 301}, {"http://a.test/", "", 301}, {"/login", "", 301}, {"", "", 200}} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if c.cookie != "" {
				w.Header().Set("Set-Cookie", c.cookie)
			}
			if c.to != "" {
				w.Header().Set("Location", c.to)
				w.WriteHeader(301)
			}
		}))
		if got := (stackProbe{addr: server.Listener.Addr().String(), host: "a.test", path: "/", tls: true}).status(); got != c.want {
			t.Errorf("%q: %d, want %d", c.to, got, c.want)
		}
		server.Close()
	}
}

// Installed is not in use: OpenLiteSpeed stays installed on every stack (parkUnusedEngines).
func TestOLSUsedBy(t *testing.T) {
	for _, c := range []struct {
		stack string
		sites int
		want  bool
	}{
		{"openlitespeed", 0, true}, {"openlitespeed", 3, true}, {"nginx_apache", 0, false},
		{"nginx_apache", 1, true}, {"apache", 0, false}, {"apache", 2, false}, {"lsws", 2, false},
	} {
		if got := olsUsedBy(c.stack, c.sites); got != c.want {
			t.Errorf("%s with %d sites: in use %v, want %v", c.stack, c.sites, got, c.want)
		}
	}
}

func TestDNFRemovals(t *testing.T) {
	out := "Removing:\n openlitespeed x86_64 1.9.6-1.el10 @otono-litespeed 60 M\nRemoving dependent packages:\n other x86_64 1-1 @base 1 M\n\nTransaction Summary\nRemove  2 Packages\n"
	if got := dnfRemovals(out, map[string]bool{"openlitespeed": true}); len(got) != 1 || got[0] != "other" {
		t.Errorf("got %q", got)
	}
}

// TestLSWSStopLive stops a real OpenLiteSpeed that is sending a slow download. It kills every
// process named litespeed: run it only in its own process, mount and network namespace, with a
// stand-in systemctl first in PATH.
func TestLSWSStopLive(t *testing.T) {
	if os.Getenv("OTONO_TEST_LSWS_STOP") != "namespace" {
		t.Skip("needs OTONO_TEST_LSWS_STOP=namespace and a scratch OpenLiteSpeed")
	}
	if litespeedGone(0) {
		t.Fatal("no LiteSpeed runs")
	}
	start := time.Now()
	lswsStop()
	took := time.Since(start)
	t.Logf("stopped in %v", took)
	if !litespeedGone(0) || took > 7*time.Second {
		t.Errorf("gone %v after %v", litespeedGone(0), took)
	}
}

// Mail programs that ask autoconfig.<domain> are sent to the panel, on every stack.
func TestMailPanelRedirect(t *testing.T) {
	defer func(f string) { mailPanelFile = f }(mailPanelFile)
	mailPanelFile = filepath.Join(t.TempDir(), "mail-panel")
	defer func(f string) { mailSetupScript = f }(mailSetupScript)
	mailSetupScript = filepath.Join(t.TempDir(), "setup.php") // a data server has the real one
	stacks := []string{"apache", "lsws", "openlitespeed", "nginx_apache"}
	for _, stack := range stacks {
		if strings.Contains(apacheStackConfig(stack), "autodiscover") {
			t.Errorf("%s: a redirect without a panel address", stack)
		}
	}
	for _, bad := range []string{"https://panel.example.com:2083/\nInclude /x", "http://panel.example.com:2083", "https://192.0.2.1:2083", "https://a b:2083"} {
		if _, err := mailAutoconfig(map[string]any{"url": bad}); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	if err := os.WriteFile(mailPanelFile, []byte("https://panel.example.com:2083\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, stack := range stacks {
		if got := apacheStackConfig(stack); !strings.Contains(got, "RedirectMatch 302 ^/mail/config-v1\\.1\\.xml$ https://panel.example.com:2083/mail/config-v1.1.xml\n") {
			t.Errorf("%s:\n%s", stack, got)
		}
	}
	if !strings.Contains(olsMailPanel(), "context /mail/config-v1.1.xml {") {
		t.Error("OpenLiteSpeed does not hand the address on")
	}
	// With the script of a server without the panel, that server answers itself.
	if err := os.WriteFile(mailSetupScript, nil, 0644); err != nil {
		t.Fatal(err)
	}
	for _, stack := range stacks {
		if got := apacheStackConfig(stack); strings.Contains(got, "panel.example.com") || !strings.Contains(got, "AliasMatch (?i)^/autodiscover/autodiscover\\.xml$ "+mailSetupScript+"\n") {
			t.Errorf("%s:\n%s", stack, got)
		}
	}
}

// The answers of the script, from PHP's own test server.
func TestMailSetupScript(t *testing.T) {
	if _, err := exec.LookPath("php"); err != nil {
		t.Skip("no php here")
	}
	script := filepath.Join(t.TempDir(), "setup.php")
	if err := os.WriteFile(script, []byte(strings.Replace(mailSetupPHP, "{HOST}", "mx.example.com", 1)), 0644); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	srv := exec.Command("php", "-n", "-S", addr, script)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Process.Kill(); _ = srv.Wait() }()
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	ask := func(path, body string) (int, string) {
		t.Helper()
		var res *http.Response
		var err error
		if body == "" {
			res, err = http.Get("http://" + addr + path)
		} else {
			res, err = http.Post("http://"+addr+path, "text/xml", strings.NewReader(body))
		}
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		if res.StatusCode == 200 {
			if err := xml.Unmarshal(raw, new(struct{})); err != nil {
				t.Errorf("%s: %v\n%s", path, err, raw)
			}
		}
		return res.StatusCode, string(raw)
	}
	mail := func(a string) string {
		return "<Autodiscover><Request><EMailAddress>" + a + "</EMailAddress></Request></Autodiscover>"
	}
	for _, c := range []struct {
		path, body string
		code       int
		want       string
	}{
		{"/mail/config-v1.1.xml?emailaddress=Ana@example.com", "", 200, "<username>ana@example.com</username>"},
		{"/mail/config-v1.1.xml", "", 200, "<hostname>mx.example.com</hostname><port>993</port><socketType>SSL</socketType><authentication>password-cleartext</authentication><username>%EMAILADDRESS%</username>"},
		{"/mail/config-v1.1.xml?emailaddress=%3Cb%3E@example.com", "", 404, ""},
		{"/mail/config-v1.1.xml?emailaddress[]=a@example.com", "", 404, ""},
		{"/Autodiscover/Autodiscover.xml", mail("ana@example.com"), 200, "<Server>mx.example.com</Server><Port>465</Port><LoginName>ana@example.com</LoginName>"},
		{"/autodiscover/autodiscover.xml", mail("a&lt;b@example.com"), 404, ""},
		{"/autodiscover/autodiscover.xml", "", 404, ""},
	} {
		if code, got := ask(c.path, c.body); code != c.code || !strings.Contains(got, c.want) {
			t.Errorf("%s %s: %d\n%s", c.path, c.body, code, got)
		}
	}
}

func TestRefusedSection(t *testing.T) {
	if got := refusedSection("Upgrading").Error(); !strings.Contains(got, "system updates first") {
		t.Error(got)
	}
	if got := refusedSection("Removing").Error(); !strings.Contains(got, `"Removing"`) {
		t.Error(got)
	}
}

// What an .htaccess gives to PHP by cPanel's names is refused on every stack where Apache has the sites.
func TestPHPNamesRefused(t *testing.T) {
	for stack, want := range map[string]bool{"apache": true, "nginx_apache": true, "openlitespeed": false, "lsws": false} {
		got := apacheStackConfig(stack)
		if strings.Contains(got, "    Action application/x-httpd-ea-php82 /otono-php-source virtual\n") != want || strings.Contains(got, "<Location /otono-php-source>") != want {
			t.Errorf("%s: %v", stack, !want)
		}
	}
	got := htaccessPHPExtensions("AddHandler application/x-httpd-ea-php82___lsphp .php .HTML htm\n  addtype \"application/x-httpd-php\" .inc\nAddHandler cgi-script .cgi\nAddType application/x-httpd-php .a(b\n")
	if want := []string{"htm", "html", "inc"}; !slices.Equal(got, want) {
		t.Errorf("extensions %q, want %q", got, want)
	}
	names := grepPHPNames("/h/w/.htaccess\x00AddHandler application/x-httpd-php .html .phtml\n/h/w/old/.htaccess\x00AddType application/x-httpd-php .inc\n/other/.htaccess\x00AddType application/x-httpd-php .x\n", "/h/w")
	if len(names) != 2 || names[1].uri != "/old/" {
		t.Fatalf("%+v", names)
	}
	for path, refused := range map[string]bool{"/a.html": true, "/b/A.HTML": true, "/a.inc": false, "/old/a.inc": true, "/old/b/a.inc": true, "/html": false} {
		if got := refusedPHPName(t, names, path); got != refused {
			t.Errorf("%s refused = %v", path, got)
		}
	}
	if got := mergePHPNames([]phpNames{{"/" + strings.Repeat("a b", 20) + "/", []string{"x"}, nil}, {"/" + strings.Repeat("d/", 600), []string{"y"}, nil}, {"/ok/", []string{"z"}, nil}}, false); got[0].uri != "/" || got[1].uri != "/" || got[2].uri != "/ok/" {
		t.Errorf("merged: %+v", got)
	}
	handler, rules := olsPHPNames(names)
	if !strings.Contains(handler, "fcgi:otono-refused html\n") || strings.Count(rules, "RewriteRule") != 2 {
		t.Errorf("OpenLiteSpeed:\n%s%s", handler, rules)
	}
}

func refusedPHPName(t *testing.T, names []phpNames, path string) bool {
	return slices.ContainsFunc(names, func(n phpNames) bool {
		return slices.ContainsFunc(n.regexps(), func(re string) bool { return pcre(t, re, path) })
	})
}

// A SetHandler in a <Files> or <FilesMatch> block gives names to PHP as well. Its .php files go on running,
// and so do addresses without an extension, which a rewrite leads to index.php.
func TestPHPFilesMatchRefused(t *testing.T) {
	const handler = "\nSetHandler application/x-httpd-ea-php81\n"
	text := "<IfModule mime_module>\n<FilesMatch \"\\.(php4|php|html|inc)$\">" + handler + "</FilesMatch>\n</IfModule>\n" +
		"<Files \"*.tpl\">\n<IfModule x>" + handler + "</IfModule>\n</Files>\n" +
		"<FilesMatch \"\\.css$\">\nHeader set X y\n</FilesMatch>\n<FilesMatch \"^[^.]+$\">" + handler + "</FilesMatch>\n<Files *>" + handler + "</Files>\n" + handler
	names := []phpNames{htaccessPHPNames("/old/", text)}
	if len(names[0].files) != 2 {
		t.Fatalf("%q", names[0].files)
	}
	var lines strings.Builder // what grep finds for NGINX says the same
	for _, line := range strings.Split(text, "\n") {
		if !strings.Contains(line, "IfModule") && !strings.HasPrefix(line, "Header") {
			lines.WriteString("/h/w/old/.htaccess\x00" + line + "\n")
		}
	}
	if got := grepPHPNames(lines.String(), "/h/w"); !slices.EqualFunc(got, names, func(a, b phpNames) bool { return a.uri == b.uri && slices.Equal(a.files, b.files) }) {
		t.Errorf("NGINX: %q, want %q", got, names)
	}
	for path, refused := range map[string]bool{"/old/a.html": true, "/old/b/c.inc": true, "/old/a.inc/x": true, "/old/a.tpl": true, "/a.html": false, "/old/a.php": false,
		"/old/index.php/page.html": false, "/old/a.css": false, "/old/about": false, "/old/": false, "/old/a.html.txt": false} {
		if got := refusedPHPName(t, names, path); got != refused {
			t.Errorf("%s refused = %v", path, got)
		}
	}
	if _, rules := olsPHPNames(names); strings.Count(rules, "RewriteCond") != 2 {
		t.Errorf("OpenLiteSpeed:\n%s", rules)
	}
}
