package main

// Tests for the 2026-12-18 fixes of the security audit.

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A grant on a raw name ("_" is a wildcard there) opens other accounts' databases.
func TestGrantsAreEscaped(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(file, "_test.go") && strings.Contains(string(raw), "PRIVILEGES ON `%s`") {
			t.Errorf("%s grants on an unescaped database name: use grantDB", file)
		}
	}
}

func TestParseAuthLine(t *testing.T) {
	const ssh = "Dec 18 15:40:06 panel sshd-session[2514117]: "
	cases := []struct{ line, service, user, ip string }{
		{ssh + "Invalid user ucsd from 198.51.100.181 port 47590", "ssh", "ucsd", "198.51.100.181"},
		{ssh + "Failed password for invalid user foo from 9.9.9.9 port 1 ssh2 from 192.0.2.7 port 22 ssh2", "ssh", "foo from 9.9.9.9 port 1 ssh2", "192.0.2.7"},
		{ssh + "message repeated 2 times: [ Failed password for root from 2001:db8::1 port 5 ssh2]", "ssh", "root", "2001:db8::1"},
		{"2026-12-18T15:40:06.1+00:00 panel sshd[1]: Failed password for root from 192.0.2.7 port 5 ssh2", "ssh", "root", "192.0.2.7"},
		{"Dec 18 15:40:06 panel myapp[1]: Failed password for root from 192.0.2.7 port 5 ssh2", "ssh", "", ""},
		{"Dec  8 15:40:06 panel dovecot[9]: imap-login: Disconnected: Connection closed (auth failed, 1 attempts in 2 secs): user=<a@b.test>, method=PLAIN, rip=192.0.2.7, lip=192.0.2.1, TLS, session=<x>", "mail", "a@b.test", "192.0.2.7"},
		{"Dec 15 12:25:48 panel postfix/smtps/smtpd[1839388]: warning: unknown[198.51.100.132]: SASL LOGIN authentication failed: UGFzc3dvcmQ6, sasl_username=amari", "mail", "amari", "198.51.100.132"},
		{"Dec 15 12:25:48 panel pure-ftpd[7]: (?@192.0.2.7) [WARNING] Authentication failed for user [bob]", "ftp", "bob", ""},
	}
	for _, c := range cases {
		event, ok := parseAuthLine(c.line, c.service)
		if ok != (c.user != "") || event.Username != c.user || event.IP != c.ip {
			t.Errorf("%s\n got %v %+v", c.line, ok, event)
		}
	}
}

func TestLogSince(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	write := func(text string) {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(offset, max int64, want string, wantNext int64) int64 {
		t.Helper()
		raw, next, err := logSince(path, offset, max)
		if err != nil || string(raw) != want || next != wantNext {
			t.Fatalf("offset %d: %q next %d err %v", offset, raw, next, err)
		}
		return next
	}
	write("one\ntwo\nhal")
	next := check(0, 100, "one\ntwo\n", 8)
	write("one\ntwo\nhalf\n")
	check(next, 100, "half\n", 13)
	check(0, 5, "half\n", 13)
	write("new\n") // rotated
	check(13, 100, "new\n", 4)
}

func TestDestinationChecks(t *testing.T) {
	for _, c := range []struct {
		host, user, port string
		ok               bool
	}{
		{"backup.example.com", "", "22", true},
		{"192.0.2.1", "backup_1", "2222", true},
		{"-oProxyCommand=id", "", "22", false},
		{"a b", "", "22", false},
		{"host", "-l", "22", false},
		{"host", "u", "22 -oProxyCommand=id", false},
		{"host", "u", "70000", false},
		{"", "u", "22", false},
	} {
		if err := sshDestValid(c.host, c.user, c.port); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
	for stored, ok := range map[string]bool{
		"dest:bucket/a.enc": true, "dest:bucket": false, "dest:bucket/": false, "dest:bucket//": false,
		"dest:bucket/../x": false, "dest:other/a": false, "/etc": false,
	} {
		if insideRemote(stored, "dest:bucket") != ok {
			t.Errorf("insideRemote(%q) is not %v", stored, ok)
		}
	}
	if !insideRemote("dest:/a.enc", "dest:") || insideRemote("dest:", "dest:") || insideRemote("dest:/", "dest:") {
		t.Error("a destination without a folder")
	}
	if destText(nil) != "" || destText(float64(2222)) != "2222" {
		t.Error("destText")
	}
	_, _, _, err := destinationConfig(map[string]any{"type": "s3", "config": map[string]any{"region": []any{"a\nb"}}})
	if err == nil {
		t.Error("a list passed as a config value")
	}
	if backupStoragePath("/var/backups/otono/../../etc") || !backupStoragePath("/var/backups/otono/a/b") {
		t.Error("backupStoragePath")
	}
}

func TestBackupMAC(t *testing.T) {
	dir := t.TempDir()
	archive, key := filepath.Join(dir, "a.enc"), filepath.Join(dir, "key")
	for path, text := range map[string]string{archive: "data", key: "secret"} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if note, err := verifyBackupMAC(archive, key); err != nil || !strings.HasPrefix(note, "no a.enc.hmac") {
		t.Fatalf("an older archive: %q %v", note, err)
	}
	if err := writeBackupMAC(archive, key); err != nil {
		t.Fatal(err)
	}
	if note, err := verifyBackupMAC(archive, key); err != nil || note != "the archive is unchanged" {
		t.Fatalf("%q %v", note, err)
	}
	if err := os.WriteFile(archive, []byte("dat4"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyBackupMAC(archive, key); err == nil {
		t.Fatal("a changed archive passed")
	}
}

// A map that cannot be read (here: a folder) is not an empty one.
func TestMailMapReadError(t *testing.T) {
	dir := t.TempDir()
	if text, err := readMailMap(filepath.Join(dir, "missing")); err != nil || text != "" {
		t.Fatalf("missing: %q %v", text, err)
	}
	if _, err := readMailMap(dir); err == nil {
		t.Fatal("no error")
	}
	if err := appendMailLine(dir, "a@b.test x"); err == nil {
		t.Fatal("appendMailLine wrote over an unreadable map")
	}
	path := filepath.Join(dir, "map")
	for _, line := range []string{"b x", "a x", "a x"} {
		if err := appendMailLine(path, line); err != nil {
			t.Fatal(err)
		}
	}
	if raw, _ := os.ReadFile(path); string(raw) != "a x\nb x\n" {
		t.Fatalf("%q", raw)
	}
}

func TestBoxtrapperPrune(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	hold := func(token string, age time.Duration) string {
		path := filepath.Join(dir, token)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "meta.json"), []byte(`{"domain":"a.test"}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
		return path
	}
	old, fresh := hold("0123456789abcdef", 15*24*time.Hour), hold("0123456789abcde0", 13*24*time.Hour)
	if held := boxtrapperPrune(dir, now); held["a.test"] != 1 {
		t.Fatalf("held %v", held)
	}
	if fileExists(old) || !fileExists(fresh) {
		t.Fatal("wrong message removed")
	}
}

func TestOLSAnswerOK(t *testing.T) {
	for _, c := range []struct {
		before, after int
		index, ok     bool
	}{
		{200, 200, true, true}, {200, 500, true, false}, {500, 500, true, true}, {-1, 503, false, false},
		{500, -1, false, false}, {200, 404, true, false}, {200, 404, false, true},
	} {
		if olsAnswerOK(c.before, c.after, c.index) != c.ok {
			t.Errorf("%+v", c)
		}
	}
}

func TestAccountFolder(t *testing.T) {
	home := t.TempDir()
	if err := accountFolder(home, "logs", 0750); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(home, "logs")); err != nil || info.Mode().Perm() != 0750 {
		t.Fatalf("%v %v", info, err)
	}
	target := t.TempDir()
	if err := os.Chmod(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(home, "tmp")); err != nil {
		t.Fatal(err)
	}
	if err := accountFolder(home, "tmp", 0777); err == nil {
		t.Fatal("followed a link")
	}
	if info, _ := os.Stat(target); info.Mode().Perm() != 0700 {
		t.Fatal("changed the link's target")
	}
}

func TestRunTerminal(t *testing.T) {
	run := func(text string, err error) map[string]any {
		t.Helper()
		result, rerr := runTerminal(map[string]any{"command": "x"}, "/root", func(_ time.Duration, out io.Writer) error {
			_, _ = io.WriteString(out, text)
			return err
		})
		if rerr != nil {
			t.Fatal(rerr)
		}
		return result
	}
	long := run(strings.Repeat("y", terminalOutputMax+5), nil)["output"].(string)
	if !strings.HasSuffix(long, "\n[output truncated]\n") || len(long) > terminalOutputMax+30 {
		t.Errorf("long output: %d bytes", len(long))
	}
	if r := run("a", errRunTimeout); r["exit"] != 124 {
		t.Errorf("timeout: %v", r)
	}
	if _, err := runTerminal(map[string]any{"command": ""}, "/root", nil); err == nil {
		t.Error("empty command")
	}
	if _, err := runTerminal(map[string]any{"command": "x"}, "/", func(time.Duration, io.Writer) error { return errors.New("no systemd") }); err == nil {
		t.Error("a command that did not start")
	}
}
