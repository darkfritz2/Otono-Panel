package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"otonopanel/v3/internal/phprt"
)

func TestPHPSiteOptions(t *testing.T) {
	home, root, tmp := "/home/u1", "/home/u1/public_html", "/home/u1/tmp"
	doms := []string{"u1.test"}
	bad := [][2]string{
		{"open_basedir", "/home/u2"}, {"open_basedir", "/home/u1/mail/x"}, {"open_basedir", "/home/u1/etc"},
		{"include_path", "/home/u1/.ssh"}, {"include_path", ".:/etc"}, {"session.save_path", "/home/u1"},
		{"session.save_path", "/home/u1/../u2"}, {"allow_url_fopen", "1"}, {"mail.force_extra_parameters", "-f x@other.test"},
		{"disable_functions", "x"}, {"file_uploads", "On\nphp_admin_value[open_basedir] = /"},
	}
	for _, kv := range bad {
		if _, err := phpSiteOptions(map[string]any{kv[0]: kv[1]}, home, root, tmp, doms); err == nil {
			t.Errorf("%s=%q accepted", kv[0], kv[1])
		}
	}
	if _, err := phpSiteOptions(map[string]any{"mail.force_extra_parameters": "-f x@u1.test -X /tmp/log"}, home, root, tmp, doms); err == nil {
		t.Error("extra sendmail argument accepted")
	}
	o, err := phpSiteOptions(map[string]any{"open_basedir": "/home/u1/app:/home/u1/lib/", "session.save_path": "/home/u1/sess", "include_path": ".:/usr/share/pear:/home/u1/lib",
		"allow_url_fopen": "Off", "mail.force_extra_parameters": "-f info@U1.test"}, home, root, tmp, doms)
	if err != nil {
		t.Fatal(err)
	}
	if o.Basedir != root+":"+tmp+":/home/u1/app:/home/u1/lib:/usr/share/pear" || o.SessionPath != "/home/u1/sess" || strings.Join(o.Dirs, ",") != "/home/u1/lib,/home/u1/app,/home/u1/lib,/home/u1/sess" {
		t.Fatalf("%+v", o)
	}
	lines := o.fpmLines()
	for _, want := range []string{"php_admin_value[allow_url_fopen] = Off\n", "php_value[include_path] = .:/usr/share/pear:/home/u1/lib\n", `php_admin_value[mail.force_extra_parameters] = "-f info@U1.test"`} {
		if !strings.Contains(lines, want) {
			t.Errorf("missing %q in\n%s", want, lines)
		}
	}
	if p, _ := phpSiteOptions(map[string]any{"include_path": ".:/usr/share/pear"}, home, root, tmp, doms); p.Basedir != root+":"+tmp+":/usr/share/pear" {
		t.Fatalf("pear not in basedir: %s", p.Basedir)
	}
	if d, _ := phpSiteOptions(nil, home, root, tmp, nil); d.Basedir != root+":"+tmp || d.SessionPath != tmp || d.fpmLines() != "" {
		t.Fatalf("defaults: %+v", d)
	}
}

// TestPHPSiteExtensions runs the selection logic against a fake PHP CLI that loads what its
// PHP_INI_SCAN_DIR holds: b needs a (shows as an undefined symbol, as real PHP does), d conflicts
// with c. a, b, c, d are off server-wide; e and opcache (a zend_extension) are on.
func TestPHPSiteExtensions(t *testing.T) {
	dir := t.TempDir()
	ini := filepath.Join(dir, "php.d")
	if err := os.Mkdir(ini, 0755); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{"20-a.ini.disabled": "extension=a\n", "30-b.ini.disabled": "; b\nextension=b.so\n", "20-c.ini.disabled": "extension=c\n",
		"30-d.ini.disabled": "extension=d\n", "20-e.ini": "extension=e\n", "10-opcache.ini": "zend_extension=opcache\n", "99-otono.ini": "memory_limit=1G\n"} {
		if err := os.WriteFile(filepath.Join(ini, file), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	cli := filepath.Join(dir, "php")
	script := `#!/bin/sh
d=${PHP_INI_SCAN_DIR:-` + ini + `}
has() { cat "$d"/*.ini 2>/dev/null | grep -qx "extension=$1"; }
if has b.so && ! has a; then echo "Warning: PHP Startup: Unable to load dynamic library 'b.so' (undefined symbol: a_fn) in Unknown on line 0"; fi
if has c && has d; then echo 'PHP Warning:  Cannot load module "d" because conflicting module "c" is already loaded in Unknown on line 0'; fi
printf ok
`
	if err := os.WriteFile(cli, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	rt := phprt.Runtime{INIDir: ini, CLI: cli}
	names := []string{}
	for _, m := range phpModules(rt) {
		names = append(names, fmt.Sprintf("%s:%v", m.Name, m.Enabled))
	}
	if strings.Join(names, ",") != "opcache:true,a:false,c:false,e:true,b:false,d:false" {
		t.Fatalf("modules %v (load order, both kinds)", names)
	}
	// Only real differences are kept; unknown names are skipped.
	on, off, skipped := phpChoices(rt, []string{"b", "e", "zz"}, []string{"opcache", "a"})
	if strings.Join(on, ",") != "b" || strings.Join(off, ",") != "opcache" || strings.Join(skipped, ",") != "zz" {
		t.Fatalf("choices %v %v %v", on, off, skipped)
	}
	if err := phpCheckChoices(rt, []string{"b"}, nil); err == nil || !strings.Contains(err.Error(), "b cannot be loaded") {
		t.Fatalf("dependency: %v", err)
	}
	if err := phpCheckChoices(rt, []string{"c", "d"}, nil); err == nil || !strings.Contains(err.Error(), "d conflicts with c") {
		t.Fatalf("conflict: %v", err)
	}
	if err := phpCheckChoices(rt, []string{"a", "b"}, []string{"e", "opcache"}); err != nil {
		t.Fatal(err)
	}
	// The php.d: every on file and the settings stay, e and opcache go, a and b come in.
	scan := filepath.Join(dir, "site", "php.d")
	if changed, err := writeScanDir(scan, rt, []string{"a", "b"}, []string{"e", "opcache"}, 0750); err != nil || !changed {
		t.Fatal(changed, err)
	}
	got := []string{}
	entries, _ := os.ReadDir(scan)
	for _, e := range entries {
		target, _ := os.Readlink(filepath.Join(scan, e.Name()))
		got = append(got, e.Name()+">"+filepath.Base(target))
	}
	if strings.Join(got, ",") != "20-a.ini>20-a.ini.disabled,30-b.ini>30-b.ini.disabled,99-otono.ini>99-otono.ini" {
		t.Fatalf("php.d %v", got)
	}
	if changed, _ := writeScanDir(scan, rt, []string{"a", "b"}, []string{"e", "opcache"}, 0750); changed || !phpScanMatches(scan, rt, []string{"a", "b"}, []string{"e", "opcache"}) {
		t.Fatal("same choices must change nothing")
	}
	if changed, _ := writeScanDir(scan, rt, nil, nil, 0750); !changed || phpScanMatches(scan, rt, []string{"a", "b"}, []string{"e", "opcache"}) {
		t.Fatal("new choices must rewrite the links")
	}
	// The CLI missing: nothing is known about the selection.
	if err := phpCheckChoices(phprt.Runtime{INIDir: ini, CLI: filepath.Join(dir, "missing-php")}, []string{"a"}, nil); err != errPHPUnavailable {
		t.Fatal(err)
	}
}

func TestPHPSiteParens(t *testing.T) {
	for v, want := range map[string]bool{"E_ALL & ~(E_NOTICE | E_STRICT)": true, "E_ALL & (E_NOTICE": false, "E_ALL)(": false} {
		if parensBalanced(v) != want {
			t.Errorf("%q", v)
		}
	}
}
