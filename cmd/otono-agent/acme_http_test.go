package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestACMEHTTPAccount(t *testing.T) {
	if account, home, err := acmeHTTPAccount("/home/client/public_html"); err != nil || account != "client" || home != "/home/client" {
		t.Fatalf("%s %s %v", account, home, err)
	}
	for _, root := range []string{"/home/client", "/home/../etc/x", "/etc/client/public_html", "/home/client/../../etc", "home/client/x", "/home/client/a\nb"} {
		if _, _, err := acmeHTTPAccount(root); err == nil {
			t.Errorf("%q accepted", root)
		}
	}
}

// The mail.<domain> branch runs without runuser; the account branch is tested on a server.
func TestACMEHTTPHook(t *testing.T) {
	dir, mail := t.TempDir(), t.TempDir()
	script := filepath.Join(t.TempDir(), "hook")
	if err := os.WriteFile(script, []byte(acmeHTTPHook(dir, mail, `mkdir -p -- "$1" && printf %s "$3" >"$1/$2"`)), 0700); err != nil {
		t.Fatal(err)
	}
	run := func(domain, token, value string) error {
		cmd := exec.Command("/bin/sh", script)
		cmd.Env = append(os.Environ(), "CERTBOT_DOMAIN="+domain, "CERTBOT_TOKEN="+token, "CERTBOT_VALIDATION="+value)
		return cmd.Run()
	}
	if err := run("mail.a.test", "tok_EN-1", "tok_EN-1.thumb"); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(mail, ".well-known/acme-challenge/tok_EN-1")); string(raw) != "tok_EN-1.thumb" {
		t.Fatalf("%q", raw)
	}
	// www.<domain> takes the note of <domain>: the account named there does not exist, so runuser fails
	// for it by name instead of the script ending with "no document root".
	if err := os.WriteFile(filepath.Join(dir, "b.test"), []byte("zz-nobody\n/home/zz-nobody/public_html\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", script)
	cmd.Env = append(os.Environ(), "CERTBOT_DOMAIN=www.b.test", "CERTBOT_TOKEN=tok", "CERTBOT_VALIDATION=v")
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "zz-nobody") {
		t.Errorf("www. of a noted domain: %v %s", err, out)
	}
	for _, c := range [][3]string{{"a.test", "tok", "v"}, {"mail.a.test", "../../x", "v"}, {"mail.a.test", "tok", "v'$(id)"}, {"mail.../x", "tok", "v"}} {
		if run(c[0], c[1], c[2]) == nil {
			t.Errorf("%v accepted", c)
		}
	}
}

func TestWithoutManagedBlock(t *testing.T) {
	if got, err := withoutManagedBlock("a\n# B\nx\n# E\nb", "# B", "# E"); err != nil || got != "a\nb" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := withoutManagedBlock("a\n# B\nx\nmine", "# B", "# E"); err == nil {
		t.Fatal("a block without its end line must not be cut")
	}
	if got := htaccessQuote(`/home/u/a "b"\c`); got != `"/home/u/a \"b\"\\c"` {
		t.Fatal(got)
	}
}

func TestMoveACMENotes(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{"a.test": "alice\n/home/alice/public_html\n", "b.test": "bob\n/home/bob/public_html\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	moveACMENotes(dir, "alice", "/home/alice", "/home2/alice")
	a, _ := os.ReadFile(filepath.Join(dir, "a.test"))
	b, _ := os.ReadFile(filepath.Join(dir, "b.test"))
	if string(a) != "alice\n/home2/alice/public_html\n" || string(b) != "bob\n/home/bob/public_html\n" {
		t.Fatalf("%q %q", a, b)
	}
}
