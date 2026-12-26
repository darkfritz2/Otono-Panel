package main

import (
	"os"
	"strings"
	"testing"
)

func TestOLSWAFSite(t *testing.T) {
	list := []wafOff{{Rule: 942100, Site: "a.test"}, {Rule: 941100}, {Rule: 942200, Site: "b.test"}}
	for directives, want := range map[string]string{
		"SecRuleEngine On":  "",
		"SecRuleEngine Off": "module mod_security {\n  modsecurity             off\n}\n",
		"SecRuleEngine Off" + wafOffLines(list, "a.test"):    "module mod_security {\n  modsecurity             off\n}\n",
		"SecRuleEngine Sometimes":                            "module mod_security {\n  modsecurity             off\n}\n",
		"SecRuleEngine On" + wafOffLines(list, "a.test"):     "module mod_security {\n  modsecurity             on\n  modsecurity_rules       `\nSecRuleRemoveById 942100\n`\n}\n",
		"SecRuleEngine DetectionOnly" + wafOffLines(nil, ""): "module mod_security {\n  modsecurity             on\n  modsecurity_rules       `\nSecAction \"id:90020,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly\"\n`\n}\n",
	} {
		if got := olsWAFSite(directives); got != olsWAFBegin+want+olsWAFEnd {
			t.Errorf("%q gave\n%s", directives, got)
		}
	}
	// A rule switched off and on again leaves the site as it was, whatever its mode.
	for _, engine := range []string{"SecRuleEngine On", "SecRuleEngine DetectionOnly"} {
		conf := "docRoot /x\n" + olsWAFSite(engine) + "phpIniOverride  {\n}\n"
		off, ok := olsWAFSiteOff(conf, list, "a.test")
		if !ok || !strings.Contains(off, "SecRuleRemoveById 942100\n") || strings.Contains(off, "942200") || strings.Contains(off, "DetectionOnly") != strings.Contains(engine, "DetectionOnly") {
			t.Errorf("%s, rule off:\n%s", engine, off)
		}
		if on, ok := olsWAFSiteOff(off, nil, "a.test"); !ok || on != conf {
			t.Errorf("%s, rule on again:\n%s", engine, on)
		}
	}
	for _, conf := range []string{"docRoot /x\n", "docRoot /x\n" + olsWAFSite("SecRuleEngine Off")} {
		if text, ok := olsWAFSiteOff(conf, list, "a.test"); ok || text != conf {
			t.Errorf("a site without a firewall took a rule:\n%s", text)
		}
	}
}

func TestOLSWAFServer(t *testing.T) {
	own := wafOwnRender([]wafOwn{{ID: 1001, Text: `SecRule ARGS:x "@streq y" "id:1001,phase:2,deny"`}})
	text := olsWAFText("4.25.3", own, wafOffServerConf([]wafOff{{Rule: 942100}}))
	if strings.Contains(text, "IfModule") || strings.Contains(text, "IfFile") {
		t.Errorf("OpenLiteSpeed does not know these blocks:\n%s", text)
	}
	last := 0 // removals after the rules they remove, the check after everything it vouches for
	for _, part := range []string{"SecRuleEngine On\n", "crs-setup.conf.example\n", "custom/before.conf\n", "/4.25.3/rules/*.conf\n", "id:1001,", "\nSecRuleRemoveById 942100\n", olsWAFHost, "ARGS_GET:check"} {
		at := strings.Index(text, part)
		if strings.HasPrefix(strings.TrimSpace(part), "SecRuleRemoveById") {
			text = strings.TrimSpace(strings.ReplaceAll(text, "        SecRuleRemoveById", "SecRuleRemoveById"))
			at = strings.Index(text, part)
		}
		if at < last {
			t.Errorf("%q is missing or too early in\n%s", part, text)
		}
		last = at
	}
	if other := olsWAFText("4.25.3", "", ""); string(olsWAFWordRE.Find([]byte(other))) == string(olsWAFWordRE.Find([]byte(text))) || !olsWAFWordRE.MatchString(other) {
		t.Error("two rule files answer the same check")
	}
	// To try the generated text on a real server.
	if path := os.Getenv("OTONO_OLS_WAF_TEXT"); path != "" {
		if err := os.WriteFile(path, []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if block, listener := olsWAFServer(false); block+listener != "" {
		t.Errorf("without rules: %s%s", block, listener)
	}
	if vhost := olsVhostConf(olsSite{Domain: "a.test", User: "nobody", Root: "/x", Safe: "a_test", AppPort: 31001, WAF: olsWAFSite("SecRuleEngine Off")}, nil); !strings.Contains(vhost, "modsecurity             off") {
		t.Errorf("an app site lost its firewall setting:\n%s", vhost)
	}
}

func TestWafParseOtherServers(t *testing.T) {
	// LiteSpeed Enterprise 6.3.8: an entry for each rule, \r\n inside, "denied" also where it only logs.
	entry := func(mark, id, message string) string {
		return "--" + mark + "-A--\n[26/Dec/2026:01:43:03 +0000] " + id + " 192.0.2.7 47336 * 0\n--" + mark + "-B--\nGET /x.php?id=1 HTTP/1.1\r\nHost: a.test\r\n\r\n--" + mark +
			"-F--\nHTTP/1.1 200 OK\r\n\r\n--" + mark + "-H--\nMessage: " + message + "\r\n\r\n--" + mark + "-Z--\n\n"
	}
	const file = ` [file "/etc/httpd/modsecurity.d/otono-crs/4.25.3/rules/x.conf"] [line "66"] `
	log := entry("54749deb20cf0183", "iTnn-7Jr@fkEl", `Detected 200 (phase 2). Test 'ARGS' against '@detectSQLi' is true.`+file+`[id "942100"] [msg "SQL"] [severity "CRITICAL"]`) +
		entry("b729fd44be9b908b", "iTnn-7Jr@fkEl", `Access denied with code 403 (phase 2). Test 'TX'.`+file+`[id "949110"] [msg "Score"]`) +
		entry("c332714e750cc54b", "Other", `Detected 200 (phase 1). Test 'REQUEST_HEADERS:Host'.`+file+`[id "920350"] [msg "Host"] [severity "WARNING"]`)
	hits, _ := wafParseLog([]byte(log), false, 10, wafAll)
	if len(hits) != 2 {
		t.Fatalf("got %d requests, want 2: %+v", len(hits), hits)
	}
	if h := hits[1]; !h.Blocked || h.Status != 403 || len(h.Rules) != 2 || h.Rules[0].ID != 942100 || h.Host != "a.test" || h.IP != "192.0.2.7" || h.Path != "/x.php" {
		t.Errorf("LiteSpeed, blocked: %+v", h)
	}
	if h := hits[0]; h.Blocked || h.Status != 200 {
		t.Errorf("LiteSpeed, logged only: %+v", h)
	}
	if one, _ := wafParseLog([]byte(log), false, 10, func(h *wafHit) bool { return h.Blocked }); len(one) != 1 || len(one[0].Rules) != 2 {
		t.Errorf("a filter splits a request: %+v", one)
	}
	// OpenLiteSpeed 1.9.6, libmodsecurity 3.0.17.
	log = "---WE4xun9z---A--\n[26/Dec/2026:01:55:16 +0000] 179825011693.519656 192.0.2.8 39892 a.test 80\n---WE4xun9z---B--\nGET /?id=1 HTTP/1.1\nhost: a.test\n\n" +
		"---WE4xun9z---F--\nHTTP/1.1 403\ncontent-type: text/html\n\n---WE4xun9z---H--\nModSecurity: Warning. detected SQLi." + file + `[id "942100"] [rev ""] [msg "SQL"] [data "x"] [severity "2"]` +
		"\nModSecurity: Access denied with code 403 (phase 2). Matched." + file + `[id "949110"] [rev ""] [msg "Score"] [severity "0"]` + "\n\n---WE4xun9z---Z--\n\n"
	hits, _ = wafParseLog([]byte(log), false, 10, wafAll)
	if len(hits) != 1 || !hits[0].Blocked || hits[0].Status != 403 || hits[0].IP != "192.0.2.8" || len(hits[0].Rules) != 2 || hits[0].Rules[0].Severity != "CRITICAL" {
		t.Errorf("OpenLiteSpeed: %+v", hits)
	}
}
