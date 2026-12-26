package main

import (
	"os"
	"os/exec"
	"testing"
)

func TestWebLabelFind(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	for _, dir := range []string{root + "/moved/below", root + "/own/moved", root + "/own/a/b/moved", outside + "/secret"} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, root+"/link"); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", args, out)
		}
	}
	if out, err := exec.Command("chcon", "-R", "-t", webFileType, root).CombinedOutput(); err != nil {
		t.Skipf("no SELinux here: %s", out)
	}
	run("chcon", "-R", "-t", "user_home_t", root+"/moved", root+"/own/moved", root+"/own/a/b/moved", outside)
	run("chcon", "-h", "-t", "user_home_t", root+"/link")
	run(webLabelFind([]string{root}, "3")...)
	for path, want := range map[string]string{
		root + "/moved/below": webFileType, root + "/own/moved": webFileType, root + "/link": webFileType,
		root + "/own/a/b/moved": "user_home_t", outside: "user_home_t", outside + "/secret": "user_home_t",
	} {
		if got := selinuxType(path); got != want {
			t.Errorf("%s has %s, want %s", path, got, want)
		}
	}
	// A document root that is itself a link is not followed.
	run(webLabelFind([]string{root + "/link"}, "3")...)
	if got := selinuxType(outside + "/secret"); got != "user_home_t" {
		t.Errorf("behind a linked document root: %s", got)
	}
}

func TestPHPPackageModule(t *testing.T) {
	for pkg, want := range map[string]string{"intl": "intl", "pecl-redis": "redis", "ioncube": "ioncube loader", "zip": "zip"} {
		if got := phpPackageModule(pkg); got != want {
			t.Errorf("%s: %q, want %q", pkg, got, want)
		}
	}
}
