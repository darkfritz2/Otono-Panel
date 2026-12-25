package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/fcgi"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestNginxSiteConfigs(t *testing.T) {
	front := nginxApacheSite("80", "zz-test.test", "        proxy_cache x;\n")
	if !strings.Contains(front, "    \"~^(\\S+) http://[^/]+\\1$\" \"-\";\n") || !strings.Contains(front, "    location / {\n        proxy_cache x;\n        proxy_pass") || strings.Contains(front, "%!") {
		t.Fatal(front)
	}
	own := nginxOwnSite("80", "zz-test.test", "/home/zztest/public_html", "    location ~ \\.php$ { }\n")
	if strings.Contains(own, "%!") || !strings.Contains(own, "disable_symlinks if_not_owner from=/home/zztest;") ||
		strings.Index(own, "$otono_wp3/wp-load.php") > strings.Index(own, "$otono_wp1/wp-load.php") {
		t.Fatal(own)
	}
	if app := appNginx(own, 31001); strings.Count(app, "location / {") != 1 || !strings.Contains(app, "location ^~ "+acmePrefix+" {\n        location ~ \""+phpSourceFiles(false)+"\" { deny all; }\n        try_files $uri $uri/ @front; }") || !strings.Contains(app, "location @front {") {
		t.Fatal(app)
	}
}

// TestNginxServesSites asks a private NGINX with both configs.
func TestNginxServesSites(t *testing.T) {
	if _, err := exec.LookPath("nginx"); err != nil {
		t.Skip("no nginx here")
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "web")
	for _, f := range []string{"index.php", "wp-load.php", "shop/index.php", "shop/wp-load.php", "shop/style.css", "shop/deep/index.php", "shop/deep/wp-load.php", "plain/index.php", "a/b/c/index.php", "a/b/c/wp-load.php", "my shop/index.php", "my shop/wp-load.php"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, f)), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, f), []byte("SOURCE "+f), 0644); err != nil {
			t.Fatal(err)
		}
	}
	// cPanel's way to run PHP under another name: NGINX must refuse it, not send its source.
	for f, text := range map[string]string{"old/.htaccess": "AddHandler application/x-httpd-ea-php82 .html .inc2\n", "old/a.html": "<?php secret", "old/deep/b.HTML": "<?php secret", "old/a.txt": "text", "a.html": "page"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, f)), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, f), []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
	}
	refuse := nginxPHPNameRules(root+"/old/.htaccess\x00"+string(mustRead(root+"/old/.htaccess")), root)
	if refuse == "" {
		t.Fatal("the .htaccess was not found")
	}
	if out, err := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=zz-test.test", "-keyout", dir+"/k", "-out", dir+"/c").CombinedOutput(); err != nil {
		t.Fatalf("openssl: %s", out)
	}
	// "Apache": the redirect to answer with is in the X-Zz header.
	apache, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer apache.Close()
	go func() {
		_ = http.Serve(apache, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", r.Header.Get("X-Zz"))
			w.WriteHeader(301)
		}))
	}()
	// "PHP-FPM": answers the script NGINX chose.
	php, err := net.Listen("unix", dir+"/php.sock")
	if err != nil {
		t.Fatal(err)
	}
	defer php.Close()
	go func() {
		_ = fcgi.Serve(php, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s ? %s", strings.TrimPrefix(fcgi.ProcessEnv(r)["SCRIPT_FILENAME"], root+"/"), fcgi.ProcessEnv(r)["ZZ_ARGS"])
		}))
	}()
	ports := map[string]int{}
	render := func(name, config string) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ports[name] = l.Addr().(*net.TCPAddr).Port
		l.Close()
		return strings.Replace(config, "    listen 80;", fmt.Sprintf("    listen 127.0.0.1:%d ssl;\n    ssl_certificate %s/c;\n    ssl_certificate_key %s/k;", ports[name], dir, dir), 1)
	}
	block := "    location ~ \\.php$ {\n        include /etc/nginx/fastcgi_params;\n        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n        fastcgi_param ZZ_ARGS $query_string;\n        fastcgi_pass unix:" + dir + "/php.sock;\n    }\n"
	conf := "daemon off;\nmaster_process off;\npid " + dir + "/pid;\nevents {}\nhttp {\naccess_log off;\n" +
		"client_body_temp_path " + dir + "/t1;\nproxy_temp_path " + dir + "/t2;\nfastcgi_temp_path " + dir + "/t3;\nuwsgi_temp_path " + dir + "/t4;\nscgi_temp_path " + dir + "/t5;\n" +
		strings.Replace(render("apache", nginxApacheSite("80", "zz-test.test", "")), "127.0.0.1:8008", apache.Addr().String(), 1) +
		nginxApacheSite("127.0.0.1:1", "zz-other.test", "") + // the same map twice
		render("own", nginxOwnSite("80", "zz-test.test", root, block+refuse)) + "}\n"
	if err := os.WriteFile(dir+"/nginx.conf", []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("nginx", "-e", dir+"/error.log", "-c", dir+"/nginx.conf")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	get := func(server, path, redirect string) (*http.Response, string) {
		for try := 0; ; try++ {
			req, err := http.NewRequest("GET", fmt.Sprintf("https://127.0.0.1:%d%s", ports[server], path), nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "zz-test.test"
			req.Header.Set("X-Zz", redirect)
			res, err := client.Do(req)
			if err == nil {
				body := make([]byte, 4096)
				n, _ := res.Body.Read(body)
				res.Body.Close()
				return res, string(body[:n])
			}
			if try > 30 {
				t.Fatalf("nginx does not answer: %v\n%s", err, mustRead(dir+"/error.log"))
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	for _, c := range [][3]string{ // asked, Apache's Location, the visitor's
		{"/shop", "http://zz-test.test/shop/", "https://zz-test.test/shop/"},
		{"/shop?a=b", "http://zz-test.test/shop/?a=b", "https://zz-test.test/shop/?a=b"},
		{"/old/page", "http://zz-test.test/new/page", "https://zz-test.test/new/page"},
		{"/same?a=b", "http://zz-test.test/same?a=b", "http://zz-test.test/same?a=b"}, // no loop
		{"/", "http://zz-test.test/", "http://zz-test.test/"},                         // no loop
		{"/", "http://zz-test.test/login", "https://zz-test.test/login"},
		{"/app/", "http://zz-test.test/app/login", "https://zz-test.test/app/login"},
		{"/page", "http://zz-test.test/page?lang=en", "https://zz-test.test/page?lang=en"},
		{"/my%20dir", "http://zz-test.test/my%20dir/", "https://zz-test.test/my%20dir/"},
		{"/x", "http://other.test/x", "http://other.test/x"},
		{"/x", "http://zz-test.test.evil.test/", "http://zz-test.test.evil.test/"},
		{"/x", "/y", "/y"},
	} {
		if res, _ := get("apache", c[0], c[1]); res.Header.Get("Location") != c[2] {
			t.Errorf("%s: %s became %q, want %s", c[0], c[1], res.Header.Get("Location"), c[2])
		}
	}
	for path, want := range map[string]string{
		"/hello/": "index.php ? ", "/hello/?a=b&c": "index.php ? a=b&c", "/plain/hello/": "index.php ? ",
		"/shop/": "shop/index.php ? ", "/shop/hello/?p=1": "shop/index.php ? p=1", "/shop/wp-json/wp/v2/posts": "shop/index.php ? ", "/shop/no.jpg": "shop/index.php ? ",
		"/shop/deep/hello/": "shop/deep/index.php ? ", "/a/b/c/hello": "a/b/c/index.php ? ", "/a/b/hello": "index.php ? ",
		"/shop/caf%C3%A9/": "shop/index.php ? ", "/my%20shop/hello/": "my shop/index.php ? ", "/shop/style.css": "SOURCE shop/style.css",
	} {
		if res, body := get("own", path, ""); res.StatusCode != 200 || body != want {
			t.Errorf("%s: %d %q, want %q", path, res.StatusCode, body, want)
		}
	}
	for path, want := range map[string]int{"/old/a.html": 403, "/old/a.html?x": 403, "/old/deep/b.HTML": 403, "/old/%61.html": 403, "/old//a.html": 403, "/x/../old/a.html": 403, "/old/a.txt": 200, "/a.html": 200} {
		if res, body := get("own", path, ""); res.StatusCode != want || strings.Contains(body, "secret") {
			t.Errorf("%s: %d %q, want %d", path, res.StatusCode, body, want)
		}
	}
	if raw := string(mustRead(dir + "/error.log")); regexp.MustCompile(`\[(emerg|alert|crit)\]`).MatchString(raw) {
		t.Error(raw)
	}
}
