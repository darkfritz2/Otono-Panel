package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSiteBelowPublicHTML(t *testing.T) {
	for root, parent := range map[string]string{
		"/home/a/public_html/shop":      "/home/a/public_html",
		"/home2/a/public_html/x/y":      "/home2/a/public_html",
		"/home/a/public_html":           "",
		"/home/a/public_html_old/x":     "",
		"/home/a/shop":                  "",
		"/home/a/shop/public_html/more": "",
	} {
		for _, lsws := range []bool{false, true} {
			host, err := apacheSiteVhost("a.test", root, "a_test", "", "", "SecRuleEngine Off", "", lsws)
			if err != nil {
				t.Fatal(err)
			}
			sections := 1
			if parent != "" {
				sections = 2
			}
			if strings.Count(host, "<Directory ") != sections || strings.Count(host, "        AllowOverride AuthConfig Indexes Limit Options=") != map[bool]int{false: 2 * sections}[lsws] {
				t.Errorf("%s (LiteSpeed %v):\n%s", root, lsws, host)
			}
			if parent != "" && !strings.Contains(host, "    <Directory "+parent+">\n        AllowOverride ") {
				t.Errorf("%s (LiteSpeed %v): no section for %s:\n%s", root, lsws, parent, host)
			}
		}
	}
}

// TestSiteBelowPublicHTMLApache asks a real Apache for a page of a site in a folder of public_html,
// next to the section of the distribution's userdir.conf.
func TestSiteBelowPublicHTMLApache(t *testing.T) {
	if _, err := exec.LookPath("httpd"); err != nil || os.Getuid() != 0 {
		t.Skip("needs httpd and root")
	}
	dir, err := os.MkdirTemp("/var/tmp", "zz-otono-httpd-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0755)
	public := filepath.Join(dir, "public_html")
	if err := os.MkdirAll(filepath.Join(public, "shop"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(public, "shop", "index.html"), []byte("shop"), 0644); err != nil {
		t.Fatal(err)
	}
	host, err := apacheSiteVhost("a.test", "/home/zztest/public_html/shop", "a_test", "", "", "SecRuleEngine Off", "", false)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	listen := fmt.Sprintf("127.0.0.1:%d", port)
	host = strings.NewReplacer("*:80>", listen+">", "127.0.0.1:8008>", listen+">", "/var/log/httpd/", dir+"/", "/home/zztest", dir).Replace(host)
	conf := "ServerRoot /etc/httpd\nListen " + listen + "\nPidFile " + dir + "/pid\nServerName localhost\nErrorLog " + dir + "/error.log\nUser apache\nGroup apache\n" +
		"Include conf.modules.d/00-base.conf\nInclude conf.modules.d/00-mpm.conf\nInclude conf.modules.d/00-proxy.conf\nLogFormat \"%h\" otonocombined\nLogFormat \"%h\" combined\nTypesConfig /etc/mime.types\n" +
		"<Directory />\n  AllowOverride None\n  Require all denied\n</Directory>\n" +
		"<Directory \"/var/tmp/*/public_html\">\n  AllowOverride FileInfo AuthConfig Limit Indexes\n  Options MultiViews Indexes SymLinksIfOwnerMatch IncludesNoExec\n  Require method GET POST OPTIONS\n</Directory>\n" + host
	file := filepath.Join(dir, "httpd.conf")
	if err := os.WriteFile(file, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("httpd", "-X", "-f", file)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	for _, c := range []struct {
		rules string
		code  int
	}{
		{"Options -Indexes\nHeader set X-Parent yes\n", 200},
		{"ProxyFCGISetEnvIf \"true\" PHP_ADMIN_VALUE \"x\"\n", 500},
	} {
		if err := os.WriteFile(filepath.Join(public, ".htaccess"), []byte(c.rules), 0644); err != nil {
			t.Fatal(err)
		}
		for try := 0; ; try++ {
			req, _ := http.NewRequest("GET", "http://"+listen+"/", nil)
			req.Host = "a.test"
			res, err := client.Do(req)
			if err != nil {
				if try > 30 {
					t.Fatalf("httpd does not answer: %v\n%s", err, mustRead(dir+"/error.log"))
				}
				time.Sleep(200 * time.Millisecond)
				continue
			}
			res.Body.Close()
			if res.StatusCode != c.code || c.code == 200 && res.Header.Get("X-Parent") != "yes" {
				t.Errorf("%q: %d %v\n%s", c.rules, res.StatusCode, res.Header, mustRead(dir+"/error.log"))
			}
			break
		}
	}
}
