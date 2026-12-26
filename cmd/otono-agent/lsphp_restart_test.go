package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLsphpChanged(t *testing.T) {
	vhosts, scan := t.TempDir(), t.TempDir()
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
	}
	site := func(name, children, rest string) {
		write(filepath.Join(vhosts, "otono-"+name, "vhconf.conf"),
			"docRoot /x\nextprocessor otono-refused {\n}\n\nextprocessor otono-php-1 {\n  env PHP_LSAPI_CHILDREN="+children+"\n}\n"+rest)
	}
	changed := func(step func()) bool {
		before := lsphpSettings(vhosts, scan)
		step()
		return lsphpChanged(before, lsphpSettings(vhosts, scan))
	}
	site("a_test", "10", "")
	if !lsphpChanged(nil, lsphpSettings(vhosts, scan)) {
		t.Error("an unknown state must restart PHP")
	}
	if changed(func() { site("a_test", "10", "rewrite {\n}\n") }) {
		t.Error("a change outside the PHP block restarts PHP")
	}
	if !changed(func() { site("a_test", "4", "") }) {
		t.Error("a new limit does not restart PHP")
	}
	if !changed(func() { write(filepath.Join(scan, "a_test", "php.d", "20-imap.ini"), "") }) {
		t.Error("another extension does not restart PHP")
	}
	if changed(func() { site("b_test", "10", "") }) {
		t.Error("a new site restarts the PHP of the others")
	}
	if changed(func() { _ = os.RemoveAll(filepath.Join(vhosts, "otono-b_test")) }) {
		t.Error("a removed site restarts the PHP of the others")
	}
}
