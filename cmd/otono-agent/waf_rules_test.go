package main

import (
	"encoding/json"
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

// wafEntry is one made-up entry in the shape ModSecurity 2.9 writes.
func wafEntry(mark, ip, request, headers, body, status, h string) string {
	return "--" + mark + "-A--\n[20/Dec/2026:19:12:25.123456 +0200] aUbVmAbCdEfGh " + ip + " 51514 203.0.113.9 443\n" +
		"--" + mark + "-B--\n" + request + "\n" + headers + "\n" +
		"--" + mark + "-C--\n" + body + "\n" +
		"--" + mark + "-F--\nHTTP/1.1 " + status + "\nContent-Type: text/html\n\n" +
		"--" + mark + "-H--\n" + h + "Stopwatch: 1 2 (- - -)\nProducer: ModSecurity for Apache/2.9.14.\n\n" +
		"--" + mark + "-Z--\n\n"
}

const wafTestMeta = ` [file "/etc/httpd/modsecurity.d/x.conf"] [line "46"] [id "%s"] [msg "m secretmsg"] [data "Matched Data: secretdata [file \"a\"] [line \"1\"] [id \"1\"] found within ARGS:q"] [severity "%s"] [tag "t"]` + "\n"

func wafAll(*wafHit) bool { return true }

func TestWafParseLog(t *testing.T) {
	secret := "Host: Shop.Example.com:443\nCookie: sid=secretcookie\nAuthorization: Basic secretauth\nX-Forwarded-For: 198.51.100.7\n"
	blocked := `Message: Warning. Pattern match "x" at ARGS:secretarg [file "a"] [line "1"] [id "911100"].` + fmt.Sprintf(wafTestMeta, "942100", "CRITICAL") +
		"Message: Warning. Same rule again." + fmt.Sprintf(wafTestMeta, "942100", "CRITICAL") +
		"Message: Access denied with code 403 (phase 2)." + fmt.Sprintf(wafTestMeta, "949110", "CRITICAL") +
		"Message: Rule 55d [id \"942200\"][file \"x\"][line \"1\"] - Execution error - PCRE limits exceeded (-8): (null).\n" +
		"Action: Intercepted (phase 2)\n"
	// A body full of log lines must not become an entry, whole or cut.
	fake := wafEntry("deadbeef", "192.0.2.66", "GET /fake HTTP/1.1", "Host: fake.example\n", "", "403 Forbidden", "Message: x"+fmt.Sprintf(wafTestMeta, "941100", "CRITICAL"))
	log := wafEntry("0a1b2c3d", "192.0.2.1", "POST /old.php?token=secretquery HTTP/1.1", secret, "pwd=secretbody\n"+fake, "200 OK", "Message: Warning."+fmt.Sprintf(wafTestMeta, "920350", "WARNING")) +
		wafEntry("11112222", "192.0.2.1", "GET /missing HTTP/1.1", secret, "", "403 Forbidden", "Apache-Error: [file \"core.c\"] denied\n") +
		wafEntry("33334444", "127.0.0.1", "POST /login;jsessionid=secretpath?pwd=secretquery HTTP/1.1", secret, "pwd=secretbody\n"+fake, "403 Forbidden", blocked)

	hits, oldest := wafParseLog([]byte(log), false, 10, wafAll)
	if len(hits) != 2 || oldest != "2026-12-20T19:12:25+02:00" {
		t.Fatalf("hits %+v, oldest %q", hits, oldest)
	}
	h := hits[0]
	if h.IP != "127.0.0.1" || h.Host != "shop.example.com" || h.Method != "POST" || h.Path != "/login" || h.Status != 403 || !h.Blocked {
		t.Errorf("newest: %+v", h)
	}
	if len(h.Rules) != 2 || h.Rules[0].ID != 942100 || h.Rules[0].Locked != "" || h.Rules[0].Severity != "CRITICAL" || h.Rules[1].ID != 949110 || h.Rules[1].Locked == "" {
		t.Errorf("rules: %+v", h.Rules)
	}
	if hits[1].Blocked || hits[1].Path != "/old.php" || hits[1].Status != 200 || hits[1].Rules[0].ID != 920350 {
		t.Errorf("logged only: %+v", hits[1])
	}
	out, _ := json.Marshal(hits)
	if strings.Contains(string(out), "secret") || strings.Contains(string(out), "fake") {
		t.Errorf("private data left the parser: %s", out)
	}
	if proxied, _ := wafParseLog([]byte(log), true, 10, wafAll); proxied[0].IP != "198.51.100.7" || proxied[1].IP != "192.0.2.1" {
		t.Errorf("behind NGINX: %s, %s", proxied[0].IP, proxied[1].IP)
	}
	if one, _ := wafParseLog([]byte(log), false, 1, wafAll); len(one) != 1 {
		t.Errorf("limit: %d", len(one))
	}
	// The part read starts inside the only entry, right at the fake one in its body.
	last := log[strings.LastIndex(log, "--deadbeef-A--"):]
	if cut, _ := wafParseLog([]byte(last), false, 10, wafAll); len(cut) != 0 {
		t.Errorf("an entry from a body: %+v", cut)
	}
	for _, junk := range []string{"", "\n", "-Z--\n", "--zz-Z--\n", "--0a1b2c3d-A--\n--0a1b2c3d-Z--\n"} {
		if got, _ := wafParseLog([]byte(junk), false, 10, wafAll); len(got) != 0 {
			t.Errorf("%q gave %+v", junk, got)
		}
	}
}

func TestWafPath(t *testing.T) {
	for in, want := range map[string]string{
		"/a/b?x=1": "/a/b", "/?": "/", "http://u:p@h.example/x?y": "/x", "http://u:p@h.example": "", "*": "", "/a#b": "/a", "h.example:443": "",
	} {
		if got := wafPath(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestWafRuleTexts(t *testing.T) {
	texts := map[int]string{}
	wafRuleTexts(`SecRule ARGS "@rx id:5" \
    "id:920450,\
    phase:1,\
    msg:'HTTP header is restricted by policy (%{MATCHED_VAR})',\
    severity:'CRITICAL',\
    chain"
    SecRule TX:a "@eq 1"
SecRule X "!@eq 0" "id:'200001', phase:2,msg:'Failed to parse request body.'"
#SecRule X "y" "id:7,msg:'comment'"
SecAction "id:900990,pass"
`, texts)
	if len(texts) != 2 || texts[920450] != "HTTP header is restricted by policy (...)" || texts[200001] != "Failed to parse request body." {
		t.Errorf("%v", texts)
	}
}

func TestWafOffChange(t *testing.T) {
	for _, id := range []int{-1, 0, 1 << 31, 900990, 901001, 905100, 949110, 949999, 959100, 980170, 942011, 913018, 90010} {
		if _, err := wafOffChange(nil, "off", wafOff{Rule: id}); err == nil {
			t.Errorf("rule %d was switched off", id)
		}
	}
	list := []wafOff{}
	var err error
	for _, e := range []wafOff{{Rule: 942100}, {Rule: 942100, Site: "a.example"}, {Rule: 90001, Site: "a.example"}, {Rule: 920350, Site: "b.example"}} {
		if list, err = wafOffChange(list, "off", e); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := wafOffChange(list, "off", wafOff{Rule: 942100}); err == nil {
		t.Error("switched off twice")
	}
	if _, err := wafOffChange(list, "on", wafOff{Rule: 942100, Site: "b.example"}); err == nil {
		t.Error("switched on what was not off")
	}
	if _, err := wafOffChange(list, "drop", wafOff{Rule: 942100}); err == nil {
		t.Error("unknown action")
	}
	if got := wafOffServerConf(list); strings.Count(got, "SecRuleRemoveById") != 1 || !strings.Contains(got, "\n        SecRuleRemoveById 942100\n</IfModule>") {
		t.Errorf("server file: %s", got)
	}

	// The site's config as site.apply renders it, with a copy for port 443.
	host, err := apacheSiteVhost("a.example", "/home/a/public_html", "a_example", "", "", "SecRuleEngine On", "", false)
	if err != nil {
		t.Fatal(err)
	}
	conf := host + host
	text, ok := wafOffSiteConf(conf, list, "a.example")
	if !ok || strings.Count(text, "SecRuleRemoveById 942100\n") != 2 || strings.Count(text, "SecRuleRemoveById 90001\n") != 2 || strings.Contains(text, "920350") {
		t.Errorf("site config (%v): %s", ok, text)
	}
	again, err := apacheSiteVhost("a.example", "/home/a/public_html", "a_example", "", "", "SecRuleEngine On"+wafOffLines(list, "a.example"), "", false)
	if err != nil || again+again != text {
		t.Error("site.apply writes other lines than the switch")
	}
	if back, _ := wafOffSiteConf(text, nil, "a.example"); back != conf {
		t.Error("switching on again does not give the old config")
	}
	if _, ok := wafOffSiteConf("<VirtualHost *:80>\n    RedirectMatch 301 ^ https://x.example/\n</VirtualHost>\n", list, "a.example"); ok {
		t.Error("a redirect has no rules")
	}
	if list, err = wafOffChange(list, "on", wafOff{Rule: 942100}); err != nil || len(list) != 3 || list[0].Site != "a.example" {
		t.Errorf("%v %+v", err, list)
	}

	for _, bad := range []string{"", "{", `[{"rule":949110}]`, `[{"rule":942100,"site":"a\nSecRuleEngine Off"}]`} {
		if _, err := wafOffParse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if got := wafLine("a\nb" + strings.Repeat("ș", 300)); strings.ContainsAny(got, "\n") || len([]rune(got)) != 200 {
		t.Errorf("reason: %q", got)
	}
}

// TestWafPrivateApache runs the installed rule set in an Apache of its own on a local port, and
// needs OTONO_WAF_APACHE=1 and root. It changes nothing outside its temporary folder.
func TestWafPrivateApache(t *testing.T) {
	if os.Getenv("OTONO_WAF_APACHE") == "" {
		t.Skip("OTONO_WAF_APACHE is not set")
	}
	version := crsReadState().Version
	if version == "" || !fileExists(modSecurityModule) {
		t.Skip("no rule set installed")
	}
	work, err := os.MkdirTemp(".", "waf-try-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(work)
	if work, err = filepath.Abs(work); err != nil {
		t.Fatal(err)
	}
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := free.Addr().String()
	free.Close()
	// A copy without SELinux's label of the real program, as crsTry does.
	if out, err := runFor(time.Minute, "cp", "--no-preserve=all", "/usr/sbin/httpd", work+"/httpd"); err != nil {
		t.Fatal(out)
	}
	if err := os.Chmod(work+"/httpd", 0700); err != nil {
		t.Fatal(err)
	}
	const attack = "/search?q=1%27%20UNION%20SELECT%20user_login,user_pass%20FROM%20wp_users--%20-secretquery"

	// run starts Apache with the list switched off and sends the attack to both sites.
	run := func(list []wafOff) map[string]wafHit {
		t.Helper()
		auditLog := work + "/audit.log"
		_ = os.Remove(auditLog)
		if err := os.WriteFile(work+"/off.conf", []byte(wafOffServerConf(list)), 0600); err != nil {
			t.Fatal(err)
		}
		conf := "ServerRoot /etc/httpd\nInclude conf.modules.d/*.conf\nUser apache\nGroup apache\nServerName localhost\nListen " + address +
			"\nPidFile " + work + "/httpd.pid\nErrorLog " + work + "/error.log\nMutex sem default\nTypesConfig /etc/mime.types\nDocumentRoot /var/www/html\n" +
			"StartServers 1\n<IfModule !mpm_prefork_module>\nServerLimit 1\nThreadsPerChild 8\nMinSpareThreads 8\nMaxSpareThreads 8\nMaxRequestWorkers 8\n</IfModule>\n" +
			"<Location />\nRequire all granted\nSetHandler server-status\n</Location>\n" +
			strings.Replace(remoteIPConf, "LogFormat", "#LogFormat", 1) +
			"SecRequestBodyAccess On\nSecAuditEngine RelevantOnly\nSecAuditLogRelevantStatus \"^(?:5|4(?!04))\"\nSecAuditLogParts ABIJDEFHZ\nSecAuditLogType Serial\nSecAuditLog " + auditLog +
			"\nSecTmpDir " + work + "\nSecDataDir " + work + "\nSecRuleEngine Off\n" + crsLimits +
			"Include " + crsBase + "/" + version + "/crs-setup.conf.example\nInclude " + crsBase + "/" + version + "/rules/*.conf\nInclude " + work + "/off.conf\n"
		for _, site := range []string{"a.example", "b.example"} {
			block, ok := wafOffSiteConf("<IfModule security2_module>\n        SecRuleEngine On\n    </IfModule>", list, site)
			if !ok {
				t.Fatal("no block")
			}
			conf += "<VirtualHost *>\n    ServerName " + site + "\n    " + block + "\n</VirtualHost>\n"
		}
		if err := os.WriteFile(work+"/httpd.conf", []byte(conf), 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := runFor(time.Minute, work+"/httpd", "-t", "-f", work+"/httpd.conf"); err != nil {
			t.Fatalf("httpd -t: %s", lastLines(out, 3))
		}
		server := exec.Command(work+"/httpd", "-DFOREGROUND", "-f", work+"/httpd.conf")
		if err := server.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = server.Process.Signal(os.Interrupt); _ = server.Wait() }()
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		for _, site := range []string{"a.example", "b.example"} {
			var res *http.Response
			for i := 0; i < 100; i++ {
				req, _ := http.NewRequest("GET", "http://"+address+attack, nil)
				req.Host = site
				for k, v := range map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "*/*", "Cookie": "sid=secretcookie", "X-Forwarded-For": "198.51.100.7"} {
					req.Header.Set(k, v)
				}
				if res, err = client.Do(req); err == nil {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if err != nil {
				text, _ := os.ReadFile(work + "/error.log")
				t.Fatalf("%v: %s", err, lastLines(string(text), 3))
			}
			res.Body.Close()
		}
		time.Sleep(200 * time.Millisecond) // the log is written after the answer
		raw, err := tailFile(auditLog, wafReadMax)
		if err != nil {
			t.Fatal(err)
		}
		hits, _ := wafParseLog(raw, true, 100, wafAll)
		if out, _ := json.Marshal(hits); strings.Contains(string(out), "secret") {
			t.Errorf("private data in %s", out)
		}
		byHost := map[string]wafHit{}
		for _, h := range hits {
			byHost[h.Host] = h
			ids := []int{}
			for _, r := range h.Rules {
				ids = append(ids, r.ID)
			}
			t.Logf("%s %s from %s: status %d, blocked %v, rules %v", h.Host, h.Path, h.IP, h.Status, h.Blocked, ids)
		}
		return byHost
	}
	has := func(h wafHit, id int) bool {
		for _, r := range h.Rules {
			if r.ID == id {
				return true
			}
		}
		return false
	}

	first := run(nil)
	for _, site := range []string{"a.example", "b.example"} {
		if h := first[site]; !h.Blocked || h.Status != 403 || !has(h, 942100) || !has(h, 949110) || h.Path != "/search" || h.IP != "198.51.100.7" {
			t.Errorf("%s with every rule: %+v", site, h)
		}
	}
	one := run([]wafOff{{Rule: 942100, Site: "a.example"}})
	if has(one["a.example"], 942100) || !has(one["b.example"], 942100) {
		t.Errorf("rule off for a.example: %+v", one)
	}
	if all := run([]wafOff{{Rule: 942100}}); has(all["a.example"], 942100) || has(all["b.example"], 942100) {
		t.Errorf("rule off for the server: %+v", all)
	}
	// Every rule that gave points off for one site: the request passes there and only there.
	list := []wafOff{}
	for _, r := range first["a.example"].Rules {
		if r.Locked == "" {
			list = append(list, wafOff{Rule: r.ID, Site: "a.example"})
		}
	}
	if pass := run(list); pass["a.example"].Blocked || !pass["b.example"].Blocked {
		t.Errorf("every cause off for a.example: %+v", pass)
	}
}
