package main

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/phprt"
)

// Live tests on a server that runs OpenLiteSpeed, on the site of a throwaway account:
// OTONO_OLS_LIVE=domain:user. They reload OpenLiteSpeed twice each.
func olsLiveSite(t *testing.T) olsSite {
	domain, username, ok := strings.Cut(os.Getenv("OTONO_OLS_LIVE"), ":")
	if !ok {
		t.Skip("OTONO_OLS_LIVE is not set")
	}
	for _, site := range olsSites() {
		if site.Domain == domain && site.User == username && strings.HasPrefix(username, "zz") {
			return site
		}
	}
	t.Fatalf("no OpenLiteSpeed site %s of %s", domain, username)
	return olsSite{}
}

// liveGet asks from a chosen local address, so address rules can be tested on one machine.
func liveGet(t *testing.T, from, port, host, path, login string) int {
	client := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}).DialContext}}
	req, _ := http.NewRequest("GET", "http://127.0.0.1:"+port+path, nil)
	req.Host = host
	if name, pass, ok := strings.Cut(login, ":"); ok {
		req.SetBasicAuth(name, pass)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s from %s: %v", path, from, err)
	}
	res.Body.Close()
	return res.StatusCode
}

// TestOLSAccessLikeApache gives the same folders to an Apache of its own and to OpenLiteSpeed: a
// client that Apache keeps out must not get in, and one it lets in must, but for refused rules.
func TestOLSAccessLikeApache(t *testing.T) {
	site := olsLiveSite(t)
	account, err := user.Lookup(site.User)
	if err != nil {
		t.Fatal(err)
	}
	apacheRoot, err := os.MkdirTemp("/tmp", "zz-httpd-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(apacheRoot)
	_ = os.Chmod(apacheRoot, 0755)
	hash, err := exec.Command("openssl", "passwd", "-apr1", "secret").Output()
	if err != nil {
		t.Fatal(err)
	}
	passwords := filepath.Join(account.HomeDir, "zz.htpasswd")
	if err := os.WriteFile(passwords, []byte("bob:"+string(hash)), 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(passwords, 0644)
	defer os.Remove(passwords)
	login := "AuthType Basic\nAuthName x\nAuthUserFile " + passwords + "\n"
	const everyone = "Satisfy any\nOrder allow,deny\nAllow from all\n"
	cases := []struct {
		name, parent, own string
		refused           bool // not translated: the folder is closed, or keeps its parent's password
	}{
		{"plain", "", "", false},
		{"password", "", login + "Require valid-user\n", false},
		{"blocker", "", "<IfModule mod_authz_core.c>\n<RequireAll>\nRequire all granted\nRequire not ip 127.0.0.1\n</RequireAll>\n</IfModule>\n", false},
		{"all-pw-ip", "", login + "<RequireAll>\nRequire valid-user\nRequire ip 127.0.0.1\n</RequireAll>\n", false},
		{"all-pw-notip", "", login + "<RequireAll>\nRequire user bob\nRequire not ip 127.0.0.1\n</RequireAll>\n", false},
		{"all-other-user", "", login + "<RequireAll>\nRequire user eve\n</RequireAll>\n", false},
		{"all-denied", "", "<RequireAll>\nRequire all granted\nRequire all denied\n</RequireAll>\n", false},
		{"all-ip-notip", "", "<RequireAll>\nRequire ip 127.0.0\nRequire not ip 127.0.0.2\n</RequireAll>\n", true},
		{"all-beside", "", "Require ip 127.0.0.2\n<RequireAll>\nRequire ip 127.0.0.1\n</RequireAll>\n", true},
		{"any-pw", "", login + "Require valid-user\nSatisfy any\nOrder allow,deny\nDeny from all\n", false},
		{"any-ip", "", "Require ip 127.0.0.1\nSatisfy any\nOrder deny,allow\nDeny from all\n", false},
		{"any-pw-or-ip", "", login + "Require valid-user\nSatisfy any\nOrder deny,allow\nDeny from all\nAllow from 127.0.0.1\n", true},
		{"any-everyone", "", login + "Require valid-user\n" + everyone, false},
		{"any-everyone-denied", "", "Require all denied\n" + everyone, false},
		{"below-pw", login + "Require valid-user\n", everyone, true},
		{"below-ip", "Require ip 127.0.0.1\n", everyone, false},
		{"below-denied", "Require all denied\n", everyone, false},
		{"below-deny-from", "Order allow,deny\nDeny from all\n", everyone, false},
		{"below-any", everyone, login + "Require valid-user\n", true},
		{"below-any-closed", login + "Require valid-user\nSatisfy any\nOrder allow,deny\nDeny from all\n", "Require all granted\n", true},
		{"below-inherits", login + "Require valid-user\n" + everyone, "", false},
		{"host", "", "Require host localhost\n", true},
		{"local", "", "Require local\n", false},
		{"local-below", "Require all denied\n", "Require local\n", false},
		{"all-not-local", "", "<RequireAll>\nRequire all granted\nRequire not local\n</RequireAll>\n", true},
		{"anyof", "", "<RequireAny>\nRequire ip 192.0.2.1\nRequire local\n</RequireAny>\n", false},
		{"anyof-other", "", "<RequireAny>\nRequire ip 192.0.2.1\n</RequireAny>\n", false},
		{"anyof-all", "", login + "<RequireAny>\n<RequireAll>\nRequire valid-user\nRequire local\n</RequireAll>\n</RequireAny>\n", false},
		{"anyof-pw-or-ip", "", login + "<RequireAny>\nRequire valid-user\nRequire local\n</RequireAny>\n", true},
		{"anyof-empty", "", "<RequireAny>\n</RequireAny>\n", true},
		{"all-unclosed", "", "<RequireAll>\nRequire all denied\n", true},
		{"all-unclosed-pw", "", login + "<RequireAll>\nRequire valid-user\n</RequireAll\n", true},
		{"version-denied", "", "<IfVersion < 2.4>\norder allow,deny\ndeny from all\n</IfVersion>\n<IfVersion >= 2.4>\nRequire all denied\n</IfVersion>\n", false},
		{"version-open", "Require all denied\n", "<IfVersion < 2.4>\nDeny from all\n</IfVersion>\n<IfVersion >= 2.4>\nRequire all granted\n</IfVersion>\n", false},
		{"version-equal", "", "<IfVersion = 2.4>\nRequire all denied\n</IfVersion>\n", false},
		{"version-less-equal", "", "<IfVersion <= 2.4>\nRequire all denied\n</IfVersion>\n", false},
		{"files-lookahead", "", "<FilesMatch \"^(?!x).*$|^y{2}$\">\nRequire all denied\n</FilesMatch>\n", false},
		{"files-repeat", "", "<FilesMatch \"^[a-z]{1}\\.html$\">\nRequire all denied\n</FilesMatch>\n", false},
		{"files-range", "", "<FilesMatch \"^[a-z]{1,30}\\.html$\">\nRequire all denied\n</FilesMatch>\n", false},
		{"files-lookback", "", "<FilesMatch \"(?<!y)\\.html$\">\nRequire all denied\n</FilesMatch>\n", false},
		{"files-unclosed", "", "<Files x.html>\nRequire all denied\n", true},
	}
	base := filepath.Join(site.Root, "zz-access")
	defer os.RemoveAll(base)
	defer os.RemoveAll(filepath.Join(apacheRoot, "zz-access"))
	var htaccess []string
	for _, root := range []string{site.Root, apacheRoot} {
		for _, c := range cases {
			dir := filepath.Join(root, "zz-access", c.name, "own")
			if err := os.MkdirAll(dir, 0755); err != nil {
				t.Fatal(err)
			}
			for file, text := range map[string]string{filepath.Join(dir, "x.html"): "ok", filepath.Join(dir, ".htaccess"): c.own,
				filepath.Join(dir, "..", ".htaccess"): c.parent} {
				if text == "" {
					continue
				}
				if err := os.WriteFile(file, []byte(text), 0644); err != nil {
					t.Fatal(err)
				}
				if root == site.Root && filepath.Base(file) == ".htaccess" {
					htaccess = append(htaccess, file)
				}
			}
		}
	}
	for _, dir := range []string{base, filepath.Join(apacheRoot, "zz-access")} {
		if out, err := exec.Command("chmod", "-R", "a+rX", dir).CombinedOutput(); err != nil {
			t.Fatalf("%s", out)
		}
	}
	folders, _ := olsAccessScan(site.Root, account.HomeDir)
	contexts, rewrites := olsAccessBlocks(site, folders, true)
	// The installed agent watches these files and would render its own, older blocks for them.
	for _, file := range htaccess {
		_ = os.Remove(file)
	}
	undo := olsRefreshAccess(map[string][3]string{site.Safe: {contexts, rewrites}})
	if undo == nil {
		t.Fatal("the vhost did not change")
	}
	defer func() {
		undo()
		_, _ = olsReload()
	}()
	if out, err := olsReload(); err != nil {
		t.Fatal(out, err)
	}

	const port = "18099"
	conf := "ServerRoot /etc/httpd\nListen 127.0.0.1:" + port + "\nServerName zz\nPidFile " + apacheRoot + "/pid\nErrorLog " + apacheRoot + "/log\nUser nobody\nGroup nobody\n"
	for _, m := range []string{"mpm_event", "unixd", "authn_core", "authn_file", "authz_core", "authz_host", "authz_user", "auth_basic", "access_compat", "version", "mime"} {
		conf += "LoadModule " + m + "_module modules/mod_" + m + ".so\n"
	}
	conf += "TypesConfig /etc/mime.types\nDocumentRoot " + apacheRoot + "\n<Directory />\nAllowOverride None\n</Directory>\n<Directory " + apacheRoot + ">\nAllowOverride All\nRequire all granted\n</Directory>\n"
	if err := os.WriteFile(filepath.Join(apacheRoot, "conf"), []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	httpd := exec.Command("/usr/sbin/httpd", "-X", "-f", filepath.Join(apacheRoot, "conf"))
	if err := httpd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = httpd.Process.Kill(); _ = httpd.Wait() }()
	for range 40 {
		if c, err := net.Dial("tcp", "127.0.0.1:"+port); err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	// A graceful reload hands over to new workers a little later.
	for i := 0; liveGet(t, "127.0.0.2", "80", site.Domain, "/zz-access/all-denied/own/x.html", "") == 200; i++ {
		if i == 30 {
			t.Fatal("the rules are not live after 15 s")
		}
		time.Sleep(500 * time.Millisecond)
	}
	defer func() {
		if raw, _ := os.ReadFile(filepath.Join(olsVhosts, "otono-"+site.Safe, "vhconf.conf")); !strings.Contains(string(raw), contexts) {
			t.Error("the installed agent rendered the site during the test: run it again")
		}
	}()

	for _, c := range cases {
		path := "/zz-access/" + c.name + "/own/x.html"
		line, bad := "", false
		for _, from := range []string{"127.0.0.1", "127.0.0.2"} {
			for _, login := range []string{"", "bob:secret", "bob:wrong"} {
				apache := liveGet(t, from, port, "zz", path, login)
				ols := liveGet(t, from, "80", site.Domain, path, login)
				line += fmt.Sprintf(" %d/%d", apache, ols)
				switch {
				case apache != 200 && ols == 200:
					bad = true
					t.Errorf("%s: OPEN on OpenLiteSpeed from %s with %q (Apache %d)", c.name, from, login, apache)
				case (apache == 200) != (ols == 200) && !c.refused:
					bad = true
					t.Errorf("%s: closed on OpenLiteSpeed from %s with %q (%d)", c.name, from, login, ols)
				}
			}
		}
		t.Logf("%-22s Apache/OLS%s bad=%v", c.name, line, bad)
	}
}

// TestOLSPreviewLive changes nothing: with OTONO_OLS_PREVIEW=1 it shows what this build's access rules
// would change in the sites of the server, to look at before a deploy.
func TestOLSPreviewLive(t *testing.T) {
	if os.Getenv("OTONO_OLS_PREVIEW") == "" {
		t.Skip("OTONO_OLS_PREVIEW is not set")
	}
	started := time.Now()
	blocks := olsAccessRender()
	t.Logf("%d sites read in %s", len(blocks), time.Since(started).Round(time.Millisecond))
	for safe, b := range blocks {
		raw, err := os.ReadFile(filepath.Join(olsVhosts, "otono-"+safe, "vhconf.conf"))
		if err != nil || !strings.Contains(string(raw), olsAccessBegin) {
			t.Logf("%s: has no access block now (%v)", safe, err)
			continue
		}
		next := olsWithAccess(string(raw), b)
		if next == string(raw) {
			t.Logf("%s: unchanged", safe)
			continue
		}
		was, will := strings.Split(string(raw), "\n"), strings.Split(next, "\n")
		for _, line := range will {
			if !slices.Contains(was, line) {
				t.Logf("%s: + %s", safe, line)
			}
		}
		for _, line := range was {
			if !slices.Contains(will, line) {
				t.Logf("%s: - %s", safe, line)
			}
		}
		t.Logf("%s: CHANGED", safe)
	}
}

// TestOLSPHPOptionsLive renders the site with every per-site option and asks PHP what it runs with.
func TestOLSPHPOptionsLive(t *testing.T) {
	site := olsLiveSite(t)
	account, err := user.Lookup(site.User)
	if err != nil {
		t.Fatal(err)
	}
	home := account.HomeDir
	rt, err := phprt.Get("8.3", phprt.LSPHP)
	if err != nil || !fileExists(rt.Binary) {
		t.Skip("no lsphp 8.3 here")
	}
	settings := map[string]any{"allow_url_fopen": "Off", "file_uploads": "Off", "include_path": ".:" + home + "/lib",
		"open_basedir": home + "/lib", "session.save_path": home + "/sessions", "mail.force_extra_parameters": "-f info@" + site.Domain}
	opts, on, off, err := phpSitePool(map[string]any{"phpSettings": settings, "phpDomains": []any{site.Domain}}, rt, site.User, site.Domain, home, site.Root, filepath.Join(home, "tmp"), "")
	if err != nil || len(on)+len(off) > 0 || len(opts.Lines) != 4 {
		t.Fatal(opts, err)
	}
	probe := filepath.Join(site.Root, "zz-probe.php")
	code := `<?php foreach (['allow_url_fopen','file_uploads','include_path','open_basedir','session.save_path','mail.force_extra_parameters','upload_tmp_dir'] as $k) echo $k,'=',ini_get($k),"\n"; @ini_set('allow_url_fopen','1'); echo 'after=',ini_get('allow_url_fopen'),"\n",'files=',count($_FILES),"\n"; session_start(); echo 'session=',session_status()===PHP_SESSION_ACTIVE?'yes':'no',"\n";`
	if err := os.WriteFile(probe, []byte(code), 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(probe, 0644)
	defer os.Remove(probe)
	ask := func() string {
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		part, _ := form.CreateFormFile("f", "a.txt")
		_, _ = part.Write([]byte("x"))
		_ = form.Close()
		req, _ := http.NewRequest("POST", "http://127.0.0.1/zz-probe.php", &body)
		req.Host = site.Domain
		req.Header.Set("Content-Type", form.FormDataContentType())
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		return string(raw)
	}
	site.Children = 5
	t.Logf("before:\n%s", ask())
	site.PHP = opts
	undo, err := olsApplySite(site, &rt)
	if err != nil {
		t.Fatal(err)
	}
	defer undo()
	got := ask()
	t.Logf("with options:\n%s", got)
	tmp := filepath.Join(home, "tmp")
	for _, want := range []string{"allow_url_fopen=Off\n", "file_uploads=Off\n", "include_path=.:" + home + "/lib\n", "open_basedir=" + site.Root + ":" + tmp + ":" + home + "/lib\n",
		"session.save_path=" + home + "/sessions\n", "mail.force_extra_parameters=-f info@" + site.Domain + "\n", "upload_tmp_dir=" + tmp + "\n", "after=Off\n", "files=0\n", "session=yes\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
}
