package main

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

func TestCPPHPFolder(t *testing.T) {
	const home = "/home/joe"
	for _, c := range []struct{ root, code, want string }{
		{"public_html", `require __DIR__.'/../laravel/vendor/autoload.php';`, "laravel"},
		{"public_html", `$app = require_once __DIR__ . "/../laravel/bootstrap/app.php";`, "laravel"},
		{"public_html", `require dirname(__DIR__).'/app/a.php'; require dirname(__FILE__).'/../lib/b.php';`, "lib,app"},
		{"public_html", `require dirname(dirname(__FILE__)) . '/app/a.php';`, "app"},
		{"public_html", `require('../core/x.php'); include "/home/joe/other/y.php";`, "core,other"},
		{"public_html", `require __DIR__ . '/wp-blog-header.php'; require '/home/ann/x.php'; require __DIR__.'/../tmp/x';`, ""},
		{"public_html", `require __DIR__.'/../../../etc/passwd';`, ""},
		{"shop/public", `require __DIR__.'/../vendor/autoload.php';`, "shop"},
		{"public_html/shop/public", `require __DIR__.'/../vendor/autoload.php';`, "public_html/shop"},
		{"public_html/shop/public", `require dirname(__DIR__, 3).'/core/x.php';`, "core"},
	} {
		root, got := home+"/"+c.root, []string{}
		for _, path := range cpPathsInPHP(c.code, root) {
			if folder := cpPHPFolder(path, home, root); folder != "" {
				got = append(got, strings.TrimPrefix(folder, home+"/"))
			}
		}
		if strings.Join(got, ",") != c.want {
			t.Errorf("%s: %s: got %q, want %q", c.root, c.code, got, c.want)
		}
	}
}

// A real user's home, as a restore leaves it: the account's own mail becomes a mailbox and the app beside
// public_html is found.
func TestCPanelHomeParts(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		t.Skip("needs systemd: a user's programs run in a unit")
	}
	const name = "zzcphome"
	if _, err := user.Lookup(name); err == nil {
		t.Fatalf("user %s exists already", name)
	}
	if out, err := exec.Command("useradd", "-m", name).CombinedOutput(); err != nil {
		t.Skipf("useradd: %s", out)
	}
	t.Cleanup(func() { _ = exec.Command("userdel", "-r", name).Run() })
	home := "/home/" + name
	script := `umask 077; cd && mkdir -p mail/cur mail/new mail/tmp mail/.Sent/cur mail/.Sent/new mail/zz.test/box/cur mail/.mailbox_format.cpanel/cur etc/zz.test public_html laravel ssl bin/x
ln -s zz.test/box mail/.box@zz_test; ln -s /etc mail/.evil
echo a >mail/cur/1; echo b >mail/new/2; echo c >mail/.Sent/cur/3; echo d >mail/zz.test/box/cur/4; echo Sent >mail/subscriptions
echo "<?php require __DIR__.'/../laravel/a.php'; require __DIR__.'/../ssl/b.php'; require __DIR__.'/../bin/x/b.php'; require __DIR__.'/../gone/c.php'; require __DIR__.'/../conf.php';" >public_html/index.php; echo >conf.php`
	if out, err := userRun(name, home, 20e9, "", nil, "/bin/sh", "-c", script); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	source := t.TempDir()
	hash := "$6$abcdefgh$" + strings.Repeat("a", 86)
	for file, text := range map[string]string{"cp/joe": "DNS=zz.test\n", "va/zz.test": "*: joe\n", "shadow": hash + "\n"} {
		_ = os.MkdirAll(filepath.Join(source, filepath.Dir(file)), 0700)
		if err := os.WriteFile(filepath.Join(source, file), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// The address is a mailbox already: nothing moves, and it is said.
	box, skipped := cpAccountMailbox(source, name, home, "zz.test", []string{"zz.test"}, []map[string]any{{"email": "joe@zz.test"}})
	if box != nil || len(skipped) != 1 || !strings.Contains(skipped[0], "3 messages") {
		t.Fatalf("existing mailbox: %v %q", box["email"], skipped)
	}
	box, skipped = cpAccountMailbox(source, name, home, "zz.test", []string{"zz.test"}, nil)
	if str(box, "email") != "joe@zz.test" || str(box, "passwordHash") != hash || len(skipped) != 0 {
		t.Fatalf("mailbox %v %q", box["email"], skipped)
	}
	for _, file := range []string{"joe/cur/1", "joe/new/2", "joe/.Sent/cur/3", "joe/subscriptions", "box/cur/4"} {
		if !fileExists(filepath.Join(home, "mail/zz.test", file)) {
			t.Errorf("%s is missing", file)
		}
	}
	if out, _ := exec.Command("find", home+"/mail/zz.test/joe", "!", "-user", name).Output(); len(out) != 0 {
		t.Errorf("not the user's: %s", out)
	}
	if fileExists(home + "/mail/zz.test/joe/.evil") {
		t.Error("a link was followed")
	}
	folders, skipped := cpPHPFolders(name, home, "zz.test", home+"/public_html")
	if strings.Join(folders, ",") != home+"/laravel" || len(skipped) != 3 {
		t.Errorf("folders %q, skipped %q", folders, skipped)
	}
	// No such mail and nothing that names the account: no mailbox.
	if err := os.WriteFile(filepath.Join(source, "va/zz.test"), []byte("*: :fail: no\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if box, skipped = cpAccountMailbox(source, name, home, "zz.test", []string{"zz.test"}, nil); box != nil || len(skipped) != 0 {
		t.Errorf("an account without mail: %v %q", box["email"], skipped)
	}
}
