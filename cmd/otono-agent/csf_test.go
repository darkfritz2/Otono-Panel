package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCSFPick(t *testing.T) {
	got := csfPick([]crsRelease{{Tag: "16.02"}, {Tag: "16.10"}, {Tag: "16.9"}, {Tag: "17.00", Prerelease: true}, {Tag: "18.00", Draft: true}, {Tag: "nightly"}, {Tag: "15.99"}})
	if got != "16.10" {
		t.Errorf("newest = %q", got)
	}
	if csfNewer("16.01", "16.01") || csfNewer("15.10", "16.01") || !csfNewer("16.03", "16.01") || !csfNewer("16.03", "") || csfNewer("x", "16.01") {
		t.Error("csfNewer")
	}
}

func TestCSFSignedSums(t *testing.T) {
	signed, err := os.ReadFile(filepath.Join("testdata", "csf-sha256sum.txt.asc"))
	if err != nil {
		t.Fatal(err)
	}
	// Lines before the signed part are not signed, so they must not come back.
	text, err := csfSignedSums(append([]byte("0000 csf-firewall-v99.99.tgz\n"), signed...))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "b84da3bc765c011407aed8d5d9833c8236565e5ab2529908e821c37fc041691e") || strings.Contains(text, "99.99") {
		t.Errorf("signed text: %q", text)
	}
	if sum, err := csfSumOf(signed, "csf-firewall-v16.03.tgz"); sum != "b84da3bc765c011407aed8d5d9833c8236565e5ab2529908e821c37fc041691e" {
		t.Errorf("checksum = %q, %v", sum, err)
	}
	if _, err := csfSumOf(signed, "csf-firewall-v16.04.tgz"); err == nil {
		t.Error("another version was accepted")
	}
	if _, err := csfSignedSums([]byte(strings.Replace(string(signed), "b84da3bc", "b84da3bd", 1))); err == nil {
		t.Error("a changed checksum was accepted")
	}
	if _, err := csfSignedSums([]byte(text)); err == nil {
		t.Error("an unsigned list was accepted")
	}
}

const csfTestConf = `###
#   SECTION: Initial Settings
###
#   <b>Testing</b> flag
TESTING = "0"
#   Where iptables is
IPTABLES = "/usr/sbin/iptables"
#   SECTION:IPv4 Port Settings
#   Allow incoming TCP ports
TCP_IN = "22,80,2080:2090"
UI_PASS = "secret"
NEW_PROGRAM = "/bin/x"
`

func TestCSFSettings(t *testing.T) {
	locked := map[string]string{"IPTABLES": "no", "UI_PASS": "no"}
	sections := csfParseConf(csfTestConf, locked)
	if len(sections) != 2 || sections[0].Name != "Initial Settings" || len(sections[0].Settings) != 2 || sections[1].Settings[0].Key != "TCP_IN" {
		t.Fatalf("sections: %+v", sections)
	}
	if h := sections[0].Settings[0].Help; h != "Testing flag" {
		t.Errorf("help = %q", h)
	}
	if v := sections[1].Settings[1]; v.Value != "(hidden)" || sections[1].Settings[2].Locked == "" {
		t.Errorf("a password is shown or a path is open: %+v", sections[1])
	}
	set := func(key string, value any) (string, error) {
		return csfApplySettings(csfTestConf, map[string]any{key: value}, locked, []int{22, 2087})
	}
	if out, err := set("TCP_IN", "22,443,2087"); err != nil || !strings.Contains(out, "\nTCP_IN = \"22,443,2087\"\n") || !strings.Contains(out, `UI_PASS = "secret"`) {
		t.Errorf("%v\n%s", err, out)
	}
	// Values csf would hand to root's shell or to iptables as an option.
	for _, value := range []string{"1;id", "a|b", "$(id)", "`id`", "a b", "a&b", "a>b", "--modprobe=/tmp/x", "-x", "a'b", `a\b`} {
		if _, err := set("TESTING", value); err == nil {
			t.Errorf("%q was accepted", value)
		}
	}
	other := `DROP_OUT = "REJECT"` + "\n" + `ETH_DEVICE = ""` + "\n" + `PORTFLOOD = ""` + "\n" + `UI_IP = ""` + "\n"
	for key, value := range map[string]string{"DROP_OUT": "ACCEPT", "ETH_DEVICE": "eth99", "PORTFLOOD": "22;tcp;5 -x", "UI_IP": "1"} {
		if _, err := csfApplySettings(other, map[string]any{key: value}, locked, nil); err == nil {
			t.Errorf("%s = %s was accepted", key, value)
		}
	}
	if _, err := csfApplySettings(other, map[string]any{"PORTFLOOD": "22;tcp;5;300", "DROP_OUT": "DROP"}, locked, nil); err != nil {
		t.Error(err)
	}
	for key, value := range map[string]any{"TCP_IN": "22,80", "IPTABLES": "/tmp/x", "NEW_PROGRAM": "/tmp/x", "TESTING": "0\"\nX = \"1", "NOPE": "1"} {
		if _, err := set(key, value); err == nil {
			t.Errorf("%s = %v was accepted", key, value)
		}
	}
	if _, err := set("TESTING", "/bin/sh"); err == nil {
		t.Error("a path was accepted")
	}
}

func TestCSFAddresses(t *testing.T) {
	for in, want := range map[string]string{"203.0.113.7": "203.0.113.7", "203.0.113.7/24": "203.0.113.0/24", "::ffff:203.0.113.7": "203.0.113.7", "2001:db8::1": "2001:db8::1"} {
		if _, got, err := csfAddress(in); err != nil || got != want {
			t.Errorf("%s = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "0.0.0.0/0", "10.0.0.0/7", "::/0", "fe80::1%eth0", "-x", "1.2.3.4 -p"} {
		if _, _, err := csfAddress(in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
	if !csfHits(netip.MustParsePrefix("203.0.113.0/24"), "::ffff:203.0.113.9") || csfHits(netip.MustParsePrefix("203.0.113.0/24"), "") {
		t.Error("csfHits")
	}
	if got := csfComment("a -p 22 #x | y\n\"z\""); got != "a p 22 x y z" {
		t.Errorf("comment = %q", got)
	}
	if csfCheckList("csf.deny", "198.51.100.1 # x\n203.0.113.0/24\n", "203.0.113.9") == nil || csfCheckList("csf.allow", "Include /etc/shadow\n", "") == nil {
		t.Error("a bad list was accepted")
	}
	for name, lines := range map[string][]string{
		"csf.dirwatch": {"Include/etc/shadow", "# x\vInclude /etc/shadow", "# x\rInclude /etc/shadow", "# x\u0085Include /etc/shadow", "# x\x85Include /etc/shadow", "Include /etc/csf/csf.conf"},
		"csf.allow":    {"tcp|in|d=22;id|s=1.2.3.4", "tcp|in|d=22|s=$(id)", "tcp|in|u=`id`", "tcp|in|d=22#;id|s=1.2.3.4", "tcp |in|d=22;id", "tcp|in|d=22|s=1.2.3.4;id", "Include /etc/csf/csf.ignore"},
		"csf.redirect": {"*|22;id${IFS}x;#|*|25|tcp", "1.2.3.4|22|5.6.7.8|x|tcp"},
	} {
		for _, line := range lines {
			if csfCheckList(name, line+"\n", "") == nil {
				t.Errorf("%s: %q was accepted", name, line)
			}
		}
	}
	if err := csfCheckList("csf.redirect", "# x\n*|666|*|25|tcp\n192.0.2.60|25|10.0.0.1|25|tcp # y\n", ""); err != nil {
		t.Error(err)
	}
	for _, line := range []string{"tcp|in|d=22,80|s=192.0.2.60 # a; b|c", "tcp|out|d=80||u=99", "icmp|in|d=ping|s=2001:db8::/32", "d=2000_3000|s=host.example.com", "192.0.2.62 # lfd: (sshd) x|y"} {
		if err := csfCheckList("csf.deny", line+"\n", "203.0.113.9"); err != nil {
			t.Errorf("%q: %v", line, err)
		}
	}
	if err := csfCheckList("csf.allow", "Include /etc/csf/csf.more\n203.0.113.9\n", "203.0.113.9"); err != nil {
		t.Error(err)
	}
}

func TestCSFLogs(t *testing.T) {
	raw := []byte("Dec  9 18:57:06 localhost kernel: Firewall: *TCP_IN Blocked* IN=eth0 OUT= MAC=02:00 SRC=198.51.100.211 DST=192.0.2.114 LEN=60 PROTO=TCP SPT=49906 DPT=3389 WINDOW=1\nother\n" +
		"2026-12-20T18:57:06+02:00 host kernel: Firewall: *ICMP_IN Blocked* IN=eth0 OUT= SRC=1.2.3.4 DST=5.6.7.8 PROTO=ICMP TYPE=8\n")
	got := csfBlocked(raw, "", 10)
	if len(got) != 2 || got[1]["ip"] != "198.51.100.211" || got[1]["port"] != "3389" || got[1]["reason"] != "TCP_IN Blocked" || got[1]["time"] != "Dec  9 18:57:06" || got[0]["protocol"] != "ICMP" {
		t.Errorf("%v", got)
	}
	file := filepath.Join(t.TempDir(), "tempban")
	if err := os.WriteFile(file, []byte("1000|1.2.3.4|22,80|in|3600|lfd: (sshd) failed | x\nbroken\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if temp := csfTemporary(file, "block"); len(temp) != 1 || temp[0]["until"] != "1970-01-01T01:16:40Z" || temp[0]["comment"] != "lfd: (sshd) failed | x" {
		t.Errorf("%v", temp)
	}
}

// TestCSFLatestLive asks GitHub; it keeps nothing.
func TestCSFLatestLive(t *testing.T) {
	if os.Getenv("OTONO_CSF_LIVE") == "" {
		t.Skip("OTONO_CSF_LIVE is not set")
	}
	version, err := csfLatest()
	if err != nil || csfNewer("16.03", version) {
		t.Fatalf("latest = %q, %v", version, err)
	}
	signed, err := crsGet(fmt.Sprintf(csfDownload, version, "sha256sum.txt.asc"), 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	want, err := csfSumOf(signed, "csf-firewall-v"+version+".tgz")
	if err != nil {
		t.Fatal(err)
	}
	archive, err := crsGet(fmt.Sprintf(csfDownload, version, "csf-firewall-v"+version+".tgz"), 64<<20)
	if err != nil || csfHash(archive) != want {
		t.Fatalf("archive: %v", err)
	}
	t.Log(version, len(archive))
}

// TestCSFReplace changes the installed CSF. deploy/csf_update_test.sh runs it on a copy of a
// server's files in its own network namespace.
func TestCSFReplace(t *testing.T) {
	dir := os.Getenv("OTONO_CSF_TEST_DIR")
	if dir == "" {
		t.Skip("OTONO_CSF_TEST_DIR is not set")
	}
	have := csfInstalledVersion()
	raw, _ := os.ReadFile(dir + "/version.txt")
	version := strings.TrimSpace(string(raw))
	conf, _ := os.ReadFile(csfConf)
	// A release whose csf does not load any rules: the old one must come back.
	good, err := os.ReadFile(dir + "/csf.pl")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/csf.pl", []byte("#!/usr/bin/perl\nexit 1;\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := csfReplace(dir, have, version); err == nil || !strings.Contains(err.Error(), have+" is back") {
		t.Errorf("a broken release: %v", err)
	}
	if now, _ := os.ReadFile(csfConf); csfInstalledVersion() != have || !csfRulesLoaded() || string(now) != string(conf) {
		t.Errorf("after the undo: version %s, rules %v", csfInstalledVersion(), csfRulesLoaded())
	}
	if err := os.WriteFile(dir+"/csf.pl", good, 0700); err != nil {
		t.Fatal(err)
	}
	notes, err := csfReplace(dir, have, version)
	if err != nil || csfInstalledVersion() != version || !csfRulesLoaded() {
		t.Fatalf("update: %v %v, version %s, rules %v", notes, err, csfInstalledVersion(), csfRulesLoaded())
	}
	before, after := csfParseConf(string(conf), nil), map[string]string{}
	now, _ := os.ReadFile(csfConf)
	for _, s := range csfParseConf(string(now), nil) {
		for _, x := range s.Settings {
			after[x.Key] = x.Value
		}
	}
	for _, s := range before {
		for _, x := range s.Settings {
			if v, ok := after[x.Key]; ok && v != x.Value {
				t.Errorf("%s changed from %q to %q", x.Key, x.Value, v)
			}
		}
	}
	t.Log(notes)
	// The page: settings and lists that do not load come back.
	if _, err := csfManage(map[string]any{"action": "deny", "ip": "198.51.100.7", "comment": "-x test", "adminIp": "203.0.113.9"}); err != nil {
		t.Error(err)
	}
	if raw, _ := os.ReadFile("/etc/csf/csf.deny"); !strings.Contains(string(raw), "198.51.100.7 # x test") {
		t.Error("198.51.100.7 is not in csf.deny")
	}
	found, err := csfManage(map[string]any{"view": "search", "q": "198.51.100.7"})
	t.Log(found["text"], err)
	if _, err := csfManage(map[string]any{"action": "unblock", "ip": "198.51.100.7"}); err != nil {
		t.Error(err)
	}
	if _, err := csfManage(map[string]any{"action": "temp-deny", "ip": "198.51.100.8", "seconds": 600.0, "ports": "22,80"}); err != nil {
		t.Error(err)
	}
	over, err := csfManage(map[string]any{"view": "overview"})
	if err != nil || len(over["temporary"].([]map[string]any)) == 0 {
		t.Errorf("temporary rules: %v %v", over["temporary"], err)
	}
	settings, err := csfManage(map[string]any{"view": "settings"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := csfManage(map[string]any{"action": "settings", "hash": settings["hash"], "values": map[string]any{"DENY_IP_LIMIT": "321"}, "adminIp": "203.0.113.9"}); err != nil {
		t.Fatal(err)
	}
	ended := func() map[string]any {
		for i := 0; i < 180; i++ {
			time.Sleep(time.Second)
			if task := csfStatus()["task"].(map[string]any); task["busy"] == false {
				t.Log(task)
				return task
			}
		}
		t.Fatal("saving did not end")
		return nil
	}
	if task := ended(); task["error"] != "" {
		t.Error(task["error"])
	}
	// A setting csf stops at: it drops all rules, and the old ones must come back.
	good, _ = os.ReadFile(csfConf)
	if _, err := csfManage(map[string]any{"action": "settings", "hash": csfHash(good), "values": map[string]any{"TCP_OUT": "80,abc"}, "adminIp": "203.0.113.9"}); err != nil {
		t.Fatal(err)
	}
	task := ended()
	if now, _ := os.ReadFile(csfConf); task["error"] == "" || string(now) != string(good) || !csfRulesLoaded() || fileExists("/etc/csf/csf.error") {
		t.Errorf("after a bad setting: %v, rules %v", task, csfRulesLoaded())
	}
	// An update that stopped in the middle is undone when the agent starts.
	if err := os.WriteFile(csfVersionFile, []byte("15.00"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runFor(time.Minute, "tar", "-cpf", csfUndoFile, "-C", "/", "etc/csf"); err != nil {
		t.Fatal(out)
	}
	if err := os.WriteFile(csfVersionFile, []byte("99.00"), 0600); err != nil {
		t.Fatal(err)
	}
	csfRecover()
	if csfInstalledVersion() != "15.00" || !csfRulesLoaded() || fileExists(csfUndoFile) {
		t.Errorf("recover: version %s", csfInstalledVersion())
	}
}

func TestCSFRuleOpen(t *testing.T) {
	rules := "-A INPUT -s 8.8.8.8/32 ! -i lo -p tcp -m tcp --dport 53 -j ACCEPT\n-A INPUT ! -i lo -p tcp -m conntrack --ctstate NEW -m tcp --dport 22 -j ACCEPT\n-A INPUT ! -i lo -p tcp -m conntrack --ctstate NEW -m tcp --dport 2080:2090 -j ACCEPT\n-A OUTPUT ! -o lo -p tcp -m tcp --dport 80 -j ACCEPT"
	for port, want := range map[int]bool{22: true, 2087: true, 53: false, 80: false} {
		if csfRuleOpen(rules, port) != want {
			t.Errorf("port %d", port)
		}
	}
}
