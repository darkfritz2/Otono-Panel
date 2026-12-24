package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/webpages"
)

// Without a page the OpenLiteSpeed host is the one every server has now.
func TestOLSToolsRoot(t *testing.T) {
	if got := olsToolsRoot(false, ""); got != "context exp:^/$ {\n  type                    redirect\n  externalRedirect        1\n  location                /webmail/\n  statusCode              302\n}\n" {
		t.Errorf("changed for servers without a page:\n%s", got)
	}
	if got := olsToolsRoot(true, ""); !strings.Contains(got, "index.html") || !strings.Contains(got, "^2090$") {
		t.Errorf("page: %s", got)
	}
}

// "/" of the panel's own name opens the panel; the webmail port and every other name keep their answer.
func TestPanelRoot(t *testing.T) {
	const panel = "https://panel.example.com:2087/"
	const rule = "RewriteCond %{HTTP_HOST} ^panel\\.example\\.com(:(80|443))?$ [NC]\nRewriteRule ^/?$ " + panel + " [R=302,L]\n"
	for _, page := range []bool{false, true} {
		got := olsToolsRoot(page, panel)
		if webmail, own := strings.Index(got, "^2090$"), strings.Index(got, rule); webmail < 0 || own < webmail || strings.Contains(got, "context exp:^/$") == page {
			t.Errorf("OpenLiteSpeed, page %v:\n%s", page, got)
		}
	}
	if panelRootRules("", "") != "" {
		t.Error("a server without the panel got a rule")
	}
	got := nginxStackConfig("/c.crt", "/c.key", true, panel)
	first, webmail, _ := strings.Cut(got, "listen 2090 ")
	if !strings.Contains(first, `if ($otono_root = "panel.example.com/") { return 302 `+panel+`; }`) || strings.Contains(webmail, "otono_root") {
		t.Errorf("NGINX:\n%s", got)
	}
}

func TestSuspendedConfigs(t *testing.T) {
	site := suspendedSite{"zz-test.test", "zztest", "/var/www/otono-pages/suspended/zz-test.test"}
	v4, v6 := suspendedNginx(site, "server {\n    listen 80;\n"), suspendedNginx(site, "server {\n    listen [::]:80;\n")
	if !strings.Contains(v4, "    listen 80;\n") || !strings.Contains(v6, "    listen [::]:80;\n") {
		t.Errorf("listen lines:\n%s\n%s", v4, v6)
	}
	for _, text := range []string{v4, suspendedApache(site), suspendedOLS(site)} {
		if !strings.Contains(text, "/.well-known/acme-challenge/") || !strings.Contains(text, suspendedFile) || !strings.Contains(text, "403") {
			t.Errorf("missing a part:\n%s", text)
		}
	}
	if !strings.HasPrefix(suspendedOLS(site), "# otono domain=zz-test.test user=zztest root=") {
		t.Error("terminate would not find the vhost")
	}
}

func TestWebPagesPayload(t *testing.T) {
	for _, bad := range []map[string]any{
		{"catchall": "text"},
		{"catchall": map[string]any{"content": "<?php echo 1;"}},
		{"mode": "every", "sites": []any{map[string]any{}}},
		{"mode": "all", "pages": map[string]any{"0": map[string]any{"content": "x"}}, "sites": []any{map[string]any{"domain": "../etc", "account": "zzx", "page": "0"}}},
		{"mode": "all", "pages": map[string]any{"0": map[string]any{"content": "x"}}, "sites": []any{map[string]any{"domain": "zz-test.test", "account": "zzx", "page": "1"}}},
	} {
		if _, err := webPages(bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

// TestSuspendedApacheServes runs a private httpd on a spare port of 127.0.0.1 with the suspended host
// and a copy of the stock welcome.conf rule, which must not win. The system's httpd is not touched.
func TestSuspendedApacheServes(t *testing.T) {
	if _, err := exec.LookPath("httpd"); err != nil {
		t.Skip("no httpd here")
	}
	if os.Getuid() != 0 {
		t.Skip("needs root, to drop to apache")
	}
	dir, err := os.MkdirTemp("/var/tmp", "zz-otono-httpd-") // readable for the apache user, unlike t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	pages := filepath.Join(dir, "zz-test.test")
	if err := os.Mkdir(pages, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dir, 0755)
	_ = os.Chmod(pages, 0755)
	page := webpages.Render(webpages.Suspended, webpages.Page{Content: "<p>{{domain}} is resting</p>"}, "zz-test.test")
	if err := os.WriteFile(filepath.Join(pages, suspendedFile), []byte(page), 0644); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	host := strings.NewReplacer("*:80>", fmt.Sprintf("*:%d>", port), "/var/log/httpd/", dir+"/").Replace(suspendedApache(suspendedSite{"zz-test.test", "zztest", pages}))
	conf := fmt.Sprintf("ServerRoot /etc/httpd\nListen 127.0.0.1:%d\nPidFile %s/pid\nServerName localhost\nErrorLog %s/error.log\nUser apache\nGroup apache\n", port, dir, dir) +
		"Include conf.modules.d/00-base.conf\nInclude conf.modules.d/00-mpm.conf\nLogFormat \"%h\" otonocombined\nTypesConfig /etc/mime.types\n" +
		"DocumentRoot " + pages + "\n<Directory />\n  Require all denied\n</Directory>\n" +
		"<LocationMatch \"^/+$\">\n  Options -Indexes\n  ErrorDocument 403 /.noindex.html\n</LocationMatch>\n" + host
	file := filepath.Join(dir, "httpd.conf")
	if err := os.WriteFile(file, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mustRead("/etc/httpd/conf.modules.d/00-base.conf")), "mod_systemd") {
		t.Log("mod_systemd is in 00-base.conf")
	}
	cmd := exec.Command("httpd", "-X", "-f", file)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	get := func(path string) (*http.Response, string) {
		req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil)
		req.Host = "zz-test.test"
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{}}}
		for try := 0; ; try++ {
			res, err := client.Do(req)
			if err == nil {
				defer res.Body.Close()
				body, _ := io.ReadAll(res.Body)
				return res, string(body)
			}
			if try > 30 {
				t.Fatalf("httpd does not answer: %v\n%s", err, mustRead(dir+"/error.log"))
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	for _, path := range []string{"/", "//", "/wp-login.php", "/a/b?c=d", "/index.html"} {
		res, body := get(path)
		if res.StatusCode != 403 || !strings.Contains(body, "zz-test.test is resting") {
			t.Errorf("%s: %d %.200s", path, res.StatusCode, body)
		}
		if res.Header.Get("X-Robots-Tag") != "noindex, nofollow" || res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: headers %v", path, res.Header)
		}
	}
	// The first certificate request makes the folder: without it Apache refuses the path.
	if res, body := get("/.well-known/acme-challenge/zz-none"); res.StatusCode != 404 && fileExists(acmeRoot+"/.well-known/acme-challenge") {
		t.Errorf("the check folder answers %d %.100s, want 404 for a file that is not there", res.StatusCode, body)
	}
}
