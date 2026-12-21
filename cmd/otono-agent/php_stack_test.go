package main

import (
	"slices"
	"strings"
	"testing"

	"otonopanel/v3/internal/phprt"
)

func TestPHPExtraPackages(t *testing.T) {
	rt, err := phprt.Get("8.4", phprt.FPM)
	if err != nil {
		t.Fatal(err)
	}
	available := map[string]bool{}
	for _, ext := range []string{"bcmath", "pecl-redis6", "pecl-redis5", "zip", "pecl-imap", "imap", "pecl-mongodb", "pecl-imagick-im7", "pecl-xdebug3", "ast"} {
		available[rt.PkgPrefix+ext] = true
	}
	got := strings.Join(phpExtraPackages(rt, available), " ")
	want := strings.Join([]string{rt.PkgPrefix + "bcmath", rt.PkgPrefix + "pecl-redis6", rt.PkgPrefix + "zip", rt.PkgPrefix + "pecl-mongodb", rt.PkgPrefix + "pecl-imap", rt.PkgPrefix + "ast"}, " ")
	if got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
	ls, err := phprt.Get("8.4", phprt.LSPHP)
	if err != nil {
		t.Fatal(err)
	}
	if got := phpExtraPackages(ls, map[string]bool{"lsphp84-imap": true, "lsphp84-zip": true}); strings.Join(got, " ") != "lsphp84-zip lsphp84-imap" {
		t.Fatalf("lsphp: %v", got)
	}
}

// LiteSpeed builds no opcache package from 8.5 on, and dnf refuses a list with an unknown name.
func TestPHPStackPackagesOpcache(t *testing.T) {
	for _, c := range []struct {
		version, handler, name string
		want                   bool
	}{{"8.4", phprt.LSPHP, "lsphp84-opcache", true}, {"8.5", phprt.LSPHP, "lsphp85-opcache", false},
		{"8.6", phprt.LSPHP, "lsphp86-opcache", false}, {"8.6", phprt.FPM, "php86-php-opcache", true}} {
		rt, err := phprt.Get(c.version, c.handler)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(phpStackPackages(rt), c.name); got != c.want {
			t.Errorf("%s asked for: %v, want %v", c.name, got, c.want)
		}
	}
}

// removeRuntime deletes only a runtime's own folders, never the system PHP's.
func TestRemiRuntimeDirs(t *testing.T) {
	for _, c := range []struct {
		version, handler string
		want             bool
	}{{"8.4", phprt.FPM, true}, {"7.4", phprt.FPM, true}, {"8.3", phprt.FPM, false}, {"8.4", phprt.LSPHP, true}} {
		rt, err := phprt.Get(c.version, c.handler)
		if err != nil {
			t.Fatal(err)
		}
		for _, dir := range runtimeLeftoverDirs(rt) {
			if got := runtimeDirRE.MatchString(dir); got != c.want {
				t.Errorf("%s %s: %q matched %v", c.version, c.handler, dir, got)
			}
		}
	}
	for _, dir := range []string{"/etc", "/etc/opt/remi", "/etc/opt/remi/php84/php.d", "/var/opt/remi/php84/../x", "/etc/php.d", "/usr/local/lsws", "/usr/local/lsws/conf", "/usr/local/lsws/lsphp84/etc"} {
		if runtimeDirRE.MatchString(dir) {
			t.Errorf("%q must not match", dir)
		}
	}
}

func TestUnusedDependencies(t *testing.T) {
	plan := "Dependencies resolved.\n=====\n Package    Arch   Version  Repository  Size\n=====\nRemoving:\n" +
		" php84-php-cli  x86_64  8.4.28-1.el10.remi  @otono-remi-safe  5 M\n" +
		"Removing unused dependencies:\n" +
		" ImageMagick-libs  x86_64  7.1.2  @appstream  9 M\n" +
		" libzip5           x86_64  1.11   @otono-remi-safe  200 k\n\n" +
		"Transaction Summary\n=====\nRemove  3 Packages\n"
	if got := strings.Join(unusedDependencies(plan), " "); got != "ImageMagick-libs libzip5" {
		t.Fatalf("got %q", got)
	}
	for name, keep := range map[string]bool{"ImageMagick-libs": false, "libzip5": false, "ImageMagick": false,
		"httpd-filesystem": true, "nginx-filesystem": true, "php-common": true, "postfix": true, "mariadb-connector-c": true} {
		if got := removeKeepRE.MatchString(name) || softwareIsProtected(name); got != keep {
			t.Errorf("%s: kept %v, want %v", name, got, keep)
		}
	}
}
