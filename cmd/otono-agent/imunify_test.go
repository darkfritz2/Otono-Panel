package main

// The vendor's product is never installed here: a stand-in plays its command, and the lists
// are compared with the fields its public documentation names.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

func imunifyTestPaths(t *testing.T) imunifyPaths {
	t.Helper()
	dir, err := os.MkdirTemp("", "zzimunify") // t.TempDir is closed to other users
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	_ = os.Chmod(dir, 0755)
	return imunifyPaths{conf: dir + "/vendor/integration.conf", own: dir + "/own", ui: dir + "/www/otono-imunify", httpd: dir + "/httpd.conf", pool: dir + "/pool.conf",
		pam: dir + "/otono-imunify", av: dir + "/imunify-antivirus", i3: dir + "/imunify360-agent"}
}

func keysOf(v any) string {
	list := []string{}
	m, _ := v.(map[string]any)
	for k := range m {
		list = append(list, k)
	}
	sort.Strings(list)
	return strings.Join(list, " ")
}

func TestImunifyLists(t *testing.T) {
	p := imunifyTestPaths(t)
	if err := imunifyWrite(p); err != nil {
		t.Fatal(err)
	}
	read := func(name string) (map[string]any, error) {
		out, err := exec.Command(filepath.Join(p.own, name)).Output()
		var answer map[string]any
		if json.Unmarshal(out, &answer) != nil {
			t.Fatalf("%s printed no JSON: %s", name, out)
		}
		return answer, err
	}
	if answer, err := read("users"); err == nil || answer["metadata"].(map[string]any)["result"] != "InternalAPIError" {
		t.Errorf("without lists: %v %v", answer, err)
	}

	var accounts []imunifySites
	_ = json.Unmarshal([]byte(`[{"username":"zza","package":"Big \"one\"","sites":[
		{"domain":"zz-a.test","root":"/home/zza/public_html","main":true},{"domain":"sub.zz-a.test","root":"/home/zza/sub"},
		{"domain":"outside.test","root":"/home/zzb/public_html"},{"domain":"dots.test","root":"/home/zza/../zzb"},{"domain":"bad name","root":"/home/zza/x"}]},
		{"username":"zzb","sites":[{"domain":"zz-a.test","root":"/home/zzb/public_html","main":true}]},{"username":"root","sites":[]}]`), &accounts)
	files := imunifyData("3.0.0", accounts, func(name string) (int, string, error) {
		if uid, ok := map[string]int{"zza": 1501, "zzb": 1502}[name]; ok {
			return uid, "/home/" + name, nil
		}
		return 0, "", errors.New("not a panel account")
	})
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(p.own, name+".json"), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	data := map[string]any{}
	for _, name := range imunifyScripts {
		answer, err := read(name)
		if err != nil || keysOf(answer) != "data metadata" || answer["metadata"].(map[string]any)["result"] != "ok" {
			t.Fatalf("%s: %v %v", name, answer, err)
		}
		data[name] = answer["data"]
	}
	if keysOf(data["panel_info"]) != "name version" {
		t.Errorf("panel_info: %v", data["panel_info"])
	}
	// An administrator of the product has every right: only root, whatever the panel sends.
	admins := data["admins"].([]any)
	if len(admins) != 1 || keysOf(admins[0]) != "email is_main locale_code name unix_user" || admins[0].(map[string]any)["unix_user"] != "root" {
		t.Errorf("admins: %v", admins)
	}
	users := data["users"].([]any)
	if len(users) != 2 || keysOf(users[0]) != "domain email id locale_code owner package username" || keysOf(users[0].(map[string]any)["package"]) != "name owner" {
		t.Fatalf("users: %v", users)
	}
	if a, b := users[0].(map[string]any), users[1].(map[string]any); a["id"] != float64(1501) || a["domain"] != "zz-a.test" || a["owner"] != "root" || b["domain"] != nil || b["package"] != nil {
		t.Errorf("users: %v", users)
	}
	domains := data["domains"].(map[string]any)
	if keysOf(domains) != "sub.zz-a.test zz-a.test" || keysOf(domains["zz-a.test"]) != "document_root is_main owner" || domains["zz-a.test"].(map[string]any)["owner"] != "zza" {
		t.Errorf("domains: %v", domains)
	}
	if len(data["packages"].([]any)) != 1 || len(data["resellers"].([]any)) != 0 {
		t.Errorf("packages %v, resellers %v", data["packages"], data["resellers"])
	}

	// integration.conf: the documented names, and every script is there and can run.
	if imunifyStackErr(p, "openlitespeed") == nil || imunifyStackErr(p, "nginx_apache") != nil || imunifyStackErr(imunifyTestPaths(t), "lsws") != nil {
		t.Error("wrong web stacks refused")
	}
	raw, _ := os.ReadFile(p.conf)
	section, got := "", map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "[") {
			section = line
		} else if k, v, ok := strings.Cut(line, " = "); ok {
			got[section+k] = v
		}
	}
	for _, name := range []string{"panel_info", "admins", "users", "domains"} {
		info, err := os.Stat(got["[integration_scripts]"+name])
		if err != nil || info.Mode().Perm() != 0755 {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got["[paths]ui_path"] != p.ui || got["[PAM]service_name"] != "otono-imunify" || !strings.HasPrefix(got["[malware]basedir"], "/home") || got["[web_server]server_type"] != "apache" {
		t.Errorf("integration.conf: %v", got)
	}
}

func fakeToken(claims string) string {
	e := base64.RawURLEncoding.EncodeToString
	return e([]byte(`{"typ":"JWT","alg":"HS256"}`)) + "." + e([]byte(claims)) + "." + e([]byte("signature"))
}

func TestImunifyToken(t *testing.T) {
	for _, c := range []struct {
		claims, username string
		ok               bool
	}{
		{`{"exp":1,"user_type":"client","username":"zza"}`, "zza", true},
		{`{"exp":1,"user_type":"client","username":"zzb"}`, "zza", false},
		{`{"exp":1,"user_type":"admin","username":"zza"}`, "zza", false},
		{`{"exp":1,"username":"zza"}`, "zza", false},
		{`{"exp":1,"user_type":"admin","username":"root"}`, "root", true},
		{`{"exp":1,"user_type":"admin","username":"root"}`, "zza", false},
		{`{"exp":1,"user_type":"client","username":"root"}`, "root", false},
	} {
		token := fakeToken(c.claims)
		if got, err := imunifyToken("a warning\n"+token+"\n", c.username); (err == nil) != c.ok || c.ok && got != token {
			t.Errorf("%s for %s: %v", c.claims, c.username, err)
		}
	}
	if _, err := imunifyToken("no token here", "zza"); err == nil {
		t.Error("no token was accepted")
	}
}

func TestImunifyLogin(t *testing.T) {
	old := imunify
	defer func() { imunify = old }()
	imunify = imunifyTestPaths(t)
	if _, err := imunifyLogin(map[string]any{"admin": true}); err == nil {
		t.Error("signed in without the product")
	}
	if err := imunifyWrite(imunify); err != nil {
		t.Fatal(err)
	}
	// The stand-in lets in whom it is asked for; "register" repeats the key in its error.
	script := "#!/bin/sh\n[ \"$1\" = register ] && { echo \"bad key $2\"; exit 1; }\n[ \"$1 $2 $3\" = 'login get --username' ] || exit 2\ncase $4 in root) echo '" +
		fakeToken(`{"user_type":"admin","username":"root"}`) + "';; *) echo '" + fakeToken(`{"user_type":"client","username":"`+malwareTestUser+`"}`) + "';; esac\n"
	if err := os.WriteFile(imunify.av, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if product, command := imunifyTool(imunify); product != "imunifyav" || command != imunify.av {
		t.Errorf("found %s %s", product, command)
	}
	for _, payload := range []map[string]any{{}, {"username": "root"}, {"username": "--help"}, {"username": "apache"}, {"admin": true, "username": malwareTestUser}, {"admin": "true"}} {
		if _, err := imunifyLogin(payload); err == nil {
			t.Errorf("accepted %v", payload)
		}
	}
	host, _ := os.Hostname()
	open := func(payload map[string]any) {
		got, err := imunifyLogin(payload)
		if err != nil || !strings.HasPrefix(str(got, "url"), "https://"+host+"/otono-imunify/#/login?token=") {
			t.Errorf("%v: %v", payload, err)
		}
	}
	if domainRE.MatchString(host) {
		open(map[string]any{"admin": true})
		if _, err := user.Lookup(malwareTestUser); err == nil {
			open(map[string]any{"username": malwareTestUser})
		}
	}
	if _, err := imunifyRegister(map[string]any{"key": "zz-not-a-key"}); err == nil || strings.Contains(err.Error(), "zz-not-a-key") {
		t.Errorf("the key is in the answer: %v", err)
	}
	for _, key := range []string{"", "--help", "a b", "a\nb"} {
		if _, err := imunifyRegister(map[string]any{"key": key}); err == nil || err.Error() != "invalid licence key" {
			t.Errorf("key %q: %v", key, err)
		}
	}
	if _, err := imunifySetup(map[string]any{"action": "disconnect"}); err == nil {
		t.Error("disconnected while the product is installed")
	}
}

func TestImunifyStatusParts(t *testing.T) {
	l := imunifyLicense(`{"license":{"status":true,"license_type":"imunify360","expiration":1900000000,"id":"SECRET","user_count":2,"user_limit":30},"version":"8.1"}`)
	if raw, _ := json.Marshal(l); l["valid"] != true || l["version"] != "8.1" || strings.Contains(string(raw), "SECRET") {
		t.Errorf("licence: %v", l)
	}
	if imunifyLicense("not running")["known"] != false {
		t.Error("an error was read as a licence")
	}
	for release, want := range map[string][2]bool{
		"ID=\"almalinux\"\nVERSION_ID=\"10.2\"": {true, true}, "ID=\"rocky\"\nVERSION_ID=\"10.0\"": {false, true}, "ID=\"almalinux\"\nVERSION_ID=\"1\"": {}, "ID=fedora\nVERSION_ID=10": {}, "": {}} {
		if c := imunifyOSCheck(release); c.AV != want[0] || c.Full != want[1] {
			t.Errorf("%q: %v", release, c)
		}
	}
}

// TestImunifyPage runs the rendered Apache and PHP-FPM configs in processes of its own, on a
// free local port, as the server's services would: the page answers over https only, and its
// PHP runs as the pool's user.
func TestImunifyPage(t *testing.T) {
	account, err := user.Lookup(malwareTestUser)
	if err != nil || !fileExists("/usr/sbin/httpd") || !fileExists("/usr/sbin/php-fpm") {
		t.Skip("needs the test user, Apache and PHP-FPM")
	}
	p := imunifyTestPaths(t)
	dir := filepath.Dir(p.httpd)
	if err := imunifyWrite(p); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(filepath.Dir(p.ui), 0755) // /var/www/html exists on a server; here the umask closed it
	socket := dir + "/fpm.sock"
	write := func(path, content string) {
		t.Helper()
		if err := writeFileAtomic(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write(p.pool, "[global]\nerror_log = "+dir+"/fpm.log\ndaemonize = no\n"+strings.NewReplacer(imunifySocket, socket, imunifyUser, malwareTestUser).Replace(imunifyPool()))
	const port = "38471"
	write(p.httpd, "ServerRoot /etc/httpd\nInclude conf.modules.d/*.conf\nUser apache\nGroup apache\nServerName zz.test\nPidFile "+dir+"/httpd.pid\nErrorLog "+dir+"/error.log\nMutex file:"+dir+"\nTypesConfig /etc/mime.types\n"+
		"Listen 127.0.0.1:"+port+"\nDocumentRoot "+filepath.Dir(p.ui)+"\n<Directory />\n    Require all denied\n</Directory>\n<Directory "+filepath.Dir(p.ui)+">\n    Require all granted\n</Directory>\n"+
		// The distribution's php.conf sends every PHP file to the shared pool; ours must win.
		"<FilesMatch \\.(php|phar)$>\n    SetHandler \"proxy:unix:"+dir+"/shared.sock|fcgi://localhost\"\n</FilesMatch>\n"+
		proxyHTTPSEnv+strings.ReplaceAll(imunifyHTTPD(p), imunifySocket, socket))
	write(p.ui+"/index.html", "the page")
	write(p.ui+"/a.php", "<?php echo posix_geteuid(), function_exists('proc_open') ? ' proc_open' : '';")
	// Copies, so that SELinux does not move them into the domains of the real services.
	for name, args := range map[string][]string{"httpd": {"-DFOREGROUND", "-f", p.httpd}, "php-fpm": {"-F", "-R", "-y", p.pool}} {
		if out, err := exec.Command("cp", "--no-preserve=all", "/usr/sbin/"+name, dir+"/"+name).CombinedOutput(); err != nil {
			t.Fatal(string(out))
		}
		_ = os.Chmod(dir+"/"+name, 0700)
		cmd := exec.Command(dir+"/"+name, args...)
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Signal(os.Interrupt); _ = cmd.Wait() })
	}
	for i := 0; i < 50 && !fileExists(socket); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if !fileExists(socket) {
		log, _ := os.ReadFile(dir + "/fpm.log")
		t.Fatalf("PHP-FPM did not start: %s", log)
	}
	get := func(path, proto string) string {
		req, _ := http.NewRequest("GET", "http://127.0.0.1:"+port+path, nil)
		req.Header.Set("X-Forwarded-Proto", proto)
		for i := 0; ; i++ {
			res, err := http.DefaultClient.Do(req)
			if err == nil {
				defer res.Body.Close()
				body, _ := io.ReadAll(res.Body)
				if res.StatusCode != 200 {
					return fmt.Sprint(res.StatusCode)
				}
				return string(body)
			}
			if i == 50 {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	got := []string{get("/otono-imunify/", "http"), get("/otono-imunify/", "https"), get("/otono-imunify/a.php", "http"), get("/otono-imunify/a.php", "https")}
	if want := []string{"403", "the page", "403", account.Uid + " proc_open"}; !reflect.DeepEqual(got, want) {
		log, _ := os.ReadFile(dir + "/error.log")
		t.Errorf("got %q, want %q\n%s", got, want, log)
	}
}

// Only a group of the system may read the lists, never the one of an account with that name.
func TestImunifyGroup(t *testing.T) {
	for _, c := range []struct {
		groups map[string]string
		want   int
	}{
		{nil, 0},
		{map[string]string{"imunify360": "1001"}, 0},
		{map[string]string{"imunify360": "1001", "_imunify": "987"}, 987},
		{map[string]string{"imunify360": "0"}, 0},
		{map[string]string{"imunify360": "986", "_imunify": "987"}, 986},
	} {
		got := imunifyGroup(func(name string) (*user.Group, error) {
			if gid := c.groups[name]; gid != "" {
				return &user.Group{Gid: gid, Name: name}, nil
			}
			return nil, user.UnknownGroupError(name)
		})
		if got != c.want {
			t.Errorf("%v: group %d, want %d", c.groups, got, c.want)
		}
	}
}
