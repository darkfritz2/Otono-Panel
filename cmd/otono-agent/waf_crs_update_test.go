package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCRSPick(t *testing.T) {
	list := []crsRelease{
		{Tag: "v5.0.0", Name: "v5.0.0 (LTS)"}, {Tag: "nightly", Name: "nightly"},
		{Tag: "v4.40.0", Name: "v4.40.0", Draft: true}, {Tag: "v4.39.0-rc1", Name: "v4.39.0-rc1"}, {Tag: "v4.38.0", Name: "v4.38.0", Prerelease: true},
		{Tag: "v4.31.0", Name: "v4.31.0"}, {Tag: "v4.9.0", Name: "v4.9.0"},
		{Tag: "v4.25.2", Name: "v4.25.2 (LTS)"}, {Tag: "v4.25.10", Name: "v4.25.10 (LTS)"}, {Tag: "v3.3.10", Name: "v3.3.10 (LTS)"},
	}
	second := append([]crsRelease{{Tag: "v4.35.1", Name: "v4.35.1 (LTS)"}}, list...)
	for _, c := range []struct {
		name               string
		list               []crsRelease
		channel, installed string
		version, newLine   string
	}{
		{"latest", list, "latest", "4.25.2", "4.31.0", ""},
		{"first LTS", list, "lts", "", "4.25.10", ""},
		{"LTS from latest", list, "lts", "4.31.0", "4.25.10", ""},
		{"stay on the line", second, "lts", "4.25.2", "4.25.10", "4.35.1"},
		{"on the new line", second, "lts", "4.35.0", "4.35.1", ""},
		{"nothing installed, two lines", second, "lts", "", "4.35.1", ""},
		{"nothing usable", list[:5], "latest", "4.25.2", "", ""},
	} {
		if v, n := crsPick(c.list, c.channel, c.installed); v != c.version || n != c.newLine {
			t.Errorf("%s: got %q and %q, want %q and %q", c.name, v, n, c.version, c.newLine)
		}
	}
}

func TestCRSParseState(t *testing.T) {
	for _, c := range []struct{ name, state, include, want string }{
		{"as written", `{"version":"4.25.2"}`, crsIncludeText("4.25.2"), "4.25.2"},
		{"stopped before state.json", `{"version":"4.25.2"}`, crsIncludeText("4.25.3"), "4.25.3"},
		{"stopped at the first install", "", crsIncludeText("4.25.3"), "4.25.3"},
		{"switched off", `{"version":"4.25.2"}`, "", "4.25.2"},
		{"broken state", `{"version":"../x"}`, "", ""},
	} {
		if got := crsParseState([]byte(c.state), c.include); got.Version != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got.Version, c.want)
		}
	}
}

func TestCRSHost(t *testing.T) {
	for address, want := range map[string]bool{
		"https://github.com/x": true, "https://release-assets.githubusercontent.com/x": true,
		"http://github.com/x": false, "https://github.com.example.com/x": false, "https://evilgithubusercontent.com/x": false,
	} {
		u, err := url.Parse(address)
		if err != nil || crsHostOK(u) != want {
			t.Errorf("%s: want %v (%v)", address, want, err)
		}
	}
}

// crsTestRelease is the project's signed 4.25.2: OTONO_CRS_RELEASE names a local copy of
// coreruleset-4.25.2-minimal.tar.gz, with its .asc beside it.
func crsTestRelease(t *testing.T) (data, signature []byte) {
	t.Helper()
	path := os.Getenv("OTONO_CRS_RELEASE")
	if path == "" {
		t.Skip("set OTONO_CRS_RELEASE")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if signature, err = os.ReadFile(path + ".asc"); err != nil {
		t.Fatal(err)
	}
	return data, signature
}

func TestCRSVerify(t *testing.T) {
	data, signature := crsTestRelease(t)
	if err := crsVerify(data, signature); err != nil {
		t.Fatal(err)
	}
	if err := crsUnpack(data, "4.25.2", filepath.Join(t.TempDir(), "new")); err != nil {
		t.Error(err)
	}
	if err := crsUnpack(data, "4.31.0", filepath.Join(t.TempDir(), "new")); err == nil {
		t.Error("an old signed release under a new version number was accepted")
	}
	changed := bytes.Clone(data)
	changed[len(changed)/2] ^= 1
	if crsVerify(changed, signature) == nil {
		t.Error("a changed file was accepted")
	}
	if crsVerify(data, nil) == nil || crsVerify(data, []byte("no signature")) == nil {
		t.Error("a file without a signature was accepted")
	}
	// A good signature of another key must not count, even when that key is in the keyring.
	home := t.TempDir()
	if out, err := runFor(120e9, "gpg", "--homedir", home, "--batch", "--passphrase", "", "--quick-gen-key", "zz-test", "ed25519", "sign", "never"); err != nil {
		t.Skip("gpg cannot make a key here: " + out)
	}
	t.Cleanup(func() { _, _ = runFor(60e9, "gpgconf", "--homedir", home, "--kill", "all") })
	file := filepath.Join(home, "data")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runFor(60e9, "gpg", "--homedir", home, "--batch", "--armor", "--detach-sign", "--output", file+".asc", file); err != nil {
		t.Fatal(out)
	}
	if out, err := runFor(60e9, "gpg", "--homedir", home, "--batch", "--export", "--output", file+".key", "zz-test"); err != nil {
		t.Fatal(out)
	}
	foreign, _ := os.ReadFile(file + ".asc")
	if crsVerify(data, foreign) == nil {
		t.Error("a foreign signature was accepted")
	}
	key, _ := os.ReadFile(file + ".key")
	ours := crsReleaseKey
	defer func() { crsReleaseKey = ours }()
	crsReleaseKey = append(bytes.Clone(ours), key...)
	if crsVerify(data, foreign) == nil {
		t.Error("the fingerprint is not checked")
	}
}

func TestCRSUnpack(t *testing.T) {
	var raw bytes.Buffer
	zipped := gzip.NewWriter(&raw)
	archive := tar.NewWriter(zipped)
	add := func(name, content string, kind byte) {
		t.Helper()
		h := &tar.Header{Name: name, Mode: 0644, Size: int64(len(content)), Typeflag: kind}
		if kind == tar.TypeSymlink {
			h.Linkname = "/etc/passwd"
		}
		if err := archive.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	const top = "coreruleset-4.25.2/"
	add(top+"crs-setup.conf.example", "ver:'OWASP_CRS/4.25.2'", tar.TypeReg)
	for c := 'a'; c < 'a'+16; c++ {
		add(top+"rules/"+string(c)+".conf", "x", tar.TypeReg)
	}
	add(top+"rules/link.conf", "", tar.TypeSymlink)
	add(top+"rules/../../../escaped.conf", "x", tar.TypeReg)
	add(top+"rules/900.conf.example", "x", tar.TypeReg)
	add("coreruleset-4.0.0/rules/old.conf", "x", tar.TypeReg)
	archive.Close()
	zipped.Close()
	dir := filepath.Join(t.TempDir(), "new")
	if err := crsUnpack(raw.Bytes(), "4.25.2", dir); err != nil {
		t.Fatal(err)
	}
	if files, _ := filepath.Glob(dir + "/rules/*"); len(files) != 16 {
		t.Errorf("unexpected files: %v", files)
	}
}

func TestCRSCustom(t *testing.T) {
	live, custom := t.TempDir(), filepath.Join(t.TempDir(), "custom")
	if err := os.Mkdir(live+"/activated_rules", 0755); err != nil {
		t.Fatal(err)
	}
	const head = "# OWASP CRS ver.4.22.0\n"
	for name, content := range map[string]string{
		"crs-setup.conf": head + "SecAction \\\n    \"id:900000,\\\n    phase:1,\\\n    setvar:tx.blocking_paranoia_level=2\"\nSecAction \\\n    \"id:900990,\\\n    phase:1,\\\n    setvar:tx.crs_setup_version=4220\"\n",
		"activated_rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf": "# OWASP CRS ver.3.3.7\nOLD",
	} {
		if err := os.WriteFile(filepath.Join(live, name), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := crsCustom(live, custom); err != nil {
		t.Fatal(err)
	}
	setup, _ := os.ReadFile(custom + "/setup.conf")
	if !strings.Contains(string(setup), "blocking_paranoia_level=2") || strings.Contains(string(setup), "900990") {
		t.Errorf("setup.conf:\n%s", setup)
	}
	if before, _ := os.ReadFile(custom + "/before.conf"); strings.Contains(string(before), "OLD") {
		t.Error("version 3 exceptions were taken over")
	}
	if !fileExists(custom + "/after.conf") {
		t.Error("after.conf is missing")
	}
	// A second run leaves the administrator's file alone.
	if err := os.WriteFile(custom+"/setup.conf", []byte("mine"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := crsCustom(live, custom); err != nil {
		t.Fatal(err)
	}
	if setup, _ := os.ReadFile(custom + "/setup.conf"); string(setup) != "mine" {
		t.Errorf("overwritten: %s", setup)
	}
}

// TestCRSTry runs the real rules in an Apache of its own; it needs ModSecurity on the server.
func TestCRSTry(t *testing.T) {
	data, _ := crsTestRelease(t)
	if !fileExists(modSecurityModule) || os.Getuid() != 0 {
		t.Skip("needs ModSecurity and root")
	}
	dir := filepath.Join(t.TempDir(), "new")
	if err := crsUnpack(data, "4.25.2", dir); err != nil {
		t.Fatal(err)
	}
	if err := crsTry(dir); err != nil {
		t.Fatal(err)
	}
	// Rules that stopped protecting, and rules that refuse everyone, must both be caught.
	sqli, _ := filepath.Glob(dir + "/rules/REQUEST-942-*.conf")
	for _, f := range sqli {
		_ = os.Remove(f)
	}
	if err := crsTry(dir); err == nil || !strings.Contains(err.Error(), "SQL injection") {
		t.Errorf("missing SQL rules: %v", err)
	}
	for rule, want := range map[string]string{
		"SecRule REQUEST_URI \"@contains shop\" \"id:1,phase:1,deny,status:403\"\n": "shop filter",
		"SecRule broken\n": "does not accept",
	} {
		if err := os.WriteFile(dir+"/rules/zz.conf", []byte(rule), 0644); err != nil {
			t.Fatal(err)
		}
		if err := crsTry(dir); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q: %v", want, err)
		}
	}
}
