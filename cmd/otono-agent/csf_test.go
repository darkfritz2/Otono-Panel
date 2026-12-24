package main

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
	// Every setting keeps its value.
	values := func(raw []byte) map[string]string {
		got := map[string]string{}
		for _, m := range regexp.MustCompile(`(?m)^([A-Za-z0-9_]+)\s*=\s*"(.*)"\s*$`).FindAllStringSubmatch(string(raw), -1) {
			got[m[1]] = m[2]
		}
		return got
	}
	now, _ := os.ReadFile(csfConf)
	after := values(now)
	for key, value := range values(conf) {
		if v, ok := after[key]; ok && v != value {
			t.Errorf("%s changed from %q to %q", key, value, v)
		}
	}
	t.Log(notes)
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

func TestCSFAddPorts(t *testing.T) {
	for list, want := range map[string]string{"22, 80,30000:35000": "22,25,80,30000:35000", "": "25", "25": "25"} {
		if got := csfAddPorts(list, "25"); got != want {
			t.Errorf("%q: %q, want %q", list, got, want)
		}
	}
	if got := csfAddPorts("22,443", "21", "30000:30100", "443"); got != "21,22,443,30000:30100" {
		t.Error(got)
	}
}

func TestCSFLacksSMTP(t *testing.T) {
	for conf, want := range map[string]bool{
		"TCP_IN = \"22,25,80\"\nTCP6_IN = \"22,25,80\"\n": false,
		"TCP_IN = \"20:30\"\nTCP6_IN = \"25\"\n":          false,
		"TCP_IN = \"22,80\"\nTCP6_IN = \"22,25,80\"\n":    true,
		"TCP_IN = \"22,25,80\"\nTCP6_IN = \"22,2525\"\n":  true,
		"TCP_IN = \"\"\nTCP6_IN = \"\"\n":                 true,
	} {
		if csfLacksSMTP(conf) != want {
			t.Errorf("%q: want %v", conf, want)
		}
	}
}

// TestCSFKeepSMTPLive takes port 25 out of the real csf.conf and expects it back, in the file and in the
// live rules. Run it as root on a server where CSF is the firewall.
func TestCSFKeepSMTPLive(t *testing.T) {
	if os.Getenv("OTONO_CSF_SMTP_LIVE") == "" || !csfActive() {
		t.Skip("needs OTONO_CSF_SMTP_LIVE=1 and CSF as the firewall")
	}
	before, err := os.ReadFile(csfConf)
	if err != nil || csfLacksSMTP(string(before)) {
		t.Fatalf("port 25 must be open before the test: %v", err)
	}
	t.Cleanup(func() {
		if err := writeKeepingOwner(csfConf, before); err != nil {
			t.Errorf("csf.conf was not put back: %v", err)
		}
		if err := csfReload(); err != nil {
			t.Errorf("the rules were not put back: %v", err)
		}
	})
	if err := csfSetValues(map[string]string{"TCP_IN": without25(t, before, "TCP_IN"), "TCP6_IN": without25(t, before, "TCP6_IN")}); err != nil {
		t.Fatal(err)
	}
	if err := csfReload(); err != nil {
		t.Fatal(err)
	}
	if rules, _ := exec.Command("iptables", "-S").Output(); csfRuleOpen(string(rules), 25) {
		t.Fatal("port 25 is still open before the check runs")
	}
	csfKeepSMTP()
	after, _ := os.ReadFile(csfConf)
	rules, _ := exec.Command("iptables", "-S").Output()
	if csfLacksSMTP(string(after)) || !csfRuleOpen(string(rules), 25) {
		t.Error("port 25 did not come back")
	}
	if err := firewallOpen("25/tcp", false); err == nil {
		t.Error("closing port 25 was accepted")
	}
}

// without25 is a list of csf.conf without port 25.
func without25(t *testing.T, conf []byte, key string) string {
	t.Helper()
	m := csfListRE(key).FindStringSubmatch(string(conf))
	if m == nil {
		t.Fatalf("csf.conf has no %s line", key)
	}
	kept := []string{}
	for _, p := range strings.Split(m[2], ",") {
		if p != "25" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, ",")
}

// TestCSFUIAssetPaths: csf.ui.asset reads as root, so a path outside CSF's pictures and charts is
// refused before any file is opened.
func TestCSFUIAssetPaths(t *testing.T) {
	for _, p := range []string{"", "/etc/shadow", "../etc/shadow", "images/../x", "images/a/../../b", "images/.htaccess",
		"images//x", "images/", "x.pl", "sub/x.gif", ".x.gif", "images/a\x00b"} {
		if _, err := csfUIAsset(map[string]any{"path": p}); err == nil || err.Error() != "invalid path" {
			t.Errorf("%q: %v", p, err)
		}
	}
	if _, err := csfUIAsset(map[string]any{"path": "images/bootstrap/css/bootstrap.min.css"}); err != nil && err.Error() == "invalid path" {
		t.Error("a CSF file was refused")
	}
}

// TestCSFUILive shows CSF's start page and one of its files; it changes nothing.
func TestCSFUILive(t *testing.T) {
	if !fileExists(csfUIModule) {
		t.Skip("CSF is not installed")
	}
	page, err := csfUI(map[string]any{"query": "", "body": "", "remoteAddr": "192.0.2.1"})
	if out, _ := page["output"].(string); err != nil || !strings.Contains(out, "ConfigServer Security") || !strings.HasPrefix(out, "Content-type: text/html\r\n\r\n") {
		t.Fatalf("%v: %.300s", err, page["output"])
	}
	if file, err := csfUIAsset(map[string]any{"path": "images/csf_small.png"}); err != nil || file["data"] == "" {
		t.Error(err)
	}
	if _, err := csfUI(map[string]any{"remoteAddr": "x;id"}); err == nil {
		t.Error("a bad address was accepted")
	}
}

// The panel keeps its way into a server that runs CSF.
func TestCSFPanelLines(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}
	allow := "tcp|in|d=7443|s=%s"
	first := csfPanelLines("# list\n198.51.100.7 # mine", allow, ips)
	want := "# list\n198.51.100.7 # mine\ntcp|in|d=7443|s=192.0.2.1" + csfPanelMark + "\ntcp|in|d=7443|s=2001:db8::1" + csfPanelMark + "\n"
	if first != want || csfPanelLines(first, allow, ips) != first {
		t.Errorf("got %q", first)
	}
	if got := csfPanelLines(first, allow, ips[:1]); strings.Contains(got, "2001:db8") || !strings.Contains(got, "192.0.2.1") {
		t.Errorf("an old address of the panel stays: %q", got)
	}
	rules := "-N ALLOWIN\n-A ALLOWIN -s 192.0.2.1/32 ! -i lo -p tcp -m tcp --dport 7443 -j ACCEPT\n-A ALLOWIN -s 192.0.2.10/32 ! -i lo -p tcp -m tcp --dport 22 -j ACCEPT"
	if !csfPanelAllowed(rules, ips[0]) || csfPanelAllowed(rules, netip.MustParseAddr("192.0.2.10")) || csfPanelAllowed(rules, netip.MustParseAddr("192.0.2.11")) {
		t.Error("the live rules are read wrong")
	}

	dir := t.TempDir()
	oldRole, oldFile := roleFile, csfPanelFile
	t.Cleanup(func() { roleFile, csfPanelFile = oldRole, oldFile })
	roleFile, csfPanelFile = filepath.Join(dir, "role"), filepath.Join(dir, "panel")
	_ = os.WriteFile(csfPanelFile, []byte("192.0.2.1\nnonsense|x\n"), 0o600)
	if len(csfPanelAddresses()) != 0 || csfPanelCheck() != nil {
		t.Error("the panel's own server has no panel elsewhere")
	}
	_ = os.WriteFile(roleFile, []byte("node\n"), 0o600)
	if got := csfPanelAddresses(); len(got) != 1 || got[0] != ips[0] || csfPanelCheck() != nil {
		t.Errorf("addresses: %v", got)
	}
	if !csfPanelLive(rules) || csfPanelLive("-N ALLOWIN") {
		t.Error("the panel's way in, in the live rules")
	}
	rule := `rule family="ipv4" source address="%s" port port="7443" protocol="tcp" accept`
	for source, want := range map[string]bool{"192.0.2.1": true, "192.0.2.1/32": true, "192.0.2.0/24": false, "198.51.100.9": false} {
		if csfIsPanelRule(fmt.Sprintf(rule, source)) != want {
			t.Errorf("a rule for %s: not %v", source, want)
		}
	}
	_ = os.Remove(csfPanelFile)
	if csfPanelCheck() == nil {
		t.Error("CSF is allowed without a way in for the panel")
	}
}

func TestCSFIgnoreServices(t *testing.T) {
	once := csfIgnoreServices("# a comment\nexe:/usr/sbin/httpd\nexe:/opt/mine")
	if strings.Count(once, "exe:/usr/sbin/httpd\n") != 1 || !strings.Contains(once, "exe:/opt/mine\nexe:/usr/libexec/mariadbd\n") {
		t.Errorf("csf.pignore: %q", once)
	}
	if csfIgnoreServices(once) != once {
		t.Error("a second switch adds the lines again")
	}
}
