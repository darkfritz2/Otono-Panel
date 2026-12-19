package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDirectSizes(t *testing.T) {
	got, err := parseDirectSizes("/home/joe\n1234\n" + `{"result":{"status":1,"data":[{"disk_usage":1000,"database":"joe_a"},{"disk_usage":500}]}}`)
	if err != nil || got.home != "/home/joe" || got.homeBytes != 1234 || got.databases != 1500 {
		t.Errorf("%+v, %v", got, err)
	}
	for _, bad := range []string{"", "\n5\n{}", "/\n5\n{}", "/home\n5\n{}", "/home/../etc\n5\n{}", "/home/a b\n5\n{}", "/home/joe;id\n5\n{}", "/home/joe\nx\n{}"} {
		if _, err := parseDirectSizes(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestDirectSource(t *testing.T) {
	good := map[string]any{"host": "old.example.com", "cpanelUser": "joe", "password": "a b'$x"}
	s, err := newDirectSource(good)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(s.options(), " "), "a b") || s.port != "22" {
		t.Errorf("options %v", s.options())
	}
	for key, value := range map[string]string{"host": "-oProxyCommand=id", "cpanelUser": "joe;id", "sshPort": "22 -v", "password": "a\nb"} {
		bad := map[string]any{"host": "old.example.com", "cpanelUser": "joe", "password": "x"}
		bad[key] = value
		if _, err := newDirectSource(bad); err == nil {
			t.Errorf("accepted %s=%q", key, value)
		}
	}
}

func TestSQLLineCheckStream(t *testing.T) {
	long := "INSERT INTO a VALUES ('" + strings.Repeat("x", 5<<20) + "system y');\nSELECT 1;\n"
	out, err := io.ReadAll(newSQLLineCheck(strings.NewReader(long)))
	if err != nil || string(out) != long {
		t.Errorf("a long line must pass unchanged: %d of %d bytes, %v", len(out), len(long), err)
	}
	for _, bad := range []string{"SELECT 1;\n  \\! id\n", "\\. /etc/passwd", "Source /etc/passwd\n", "SYSTEM id\n"} {
		if _, err := io.ReadAll(newSQLLineCheck(strings.NewReader(bad))); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestDirectPipe(t *testing.T) {
	// A stand-in for ssh: it runs the script here.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\nfor a; do :; done\nexec sh -c \"$a\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	s := &directSource{host: "old.example.com", port: "22", account: "joe"}
	var got []byte
	read := func(r io.Reader) (err error) { got, err = io.ReadAll(r); return err }
	if err := s.pipe(t.Context(), io.Discard, "printf abc", read); err != nil || string(got) != "abc" {
		t.Errorf("%q, %v", got, err)
	}
	if err := s.pipe(t.Context(), io.Discard, "printf abc; echo lost >&2; exit 3", read); err == nil || !strings.Contains(err.Error(), "lost") {
		t.Errorf("a source that fails halfway must fail the copy: %v", err)
	}
	if err := s.pipe(t.Context(), io.Discard, "yes", func(r io.Reader) error { return errors.New("disk full") }); err == nil || err.Error() != "disk full" {
		t.Errorf("the receiver's reason must come through: %v", err)
	}
	if err := s.pipe(t.Context(), &cappedWriter{w: io.Discard, max: 1000}, "yes", read); err == nil || !strings.Contains(err.Error(), "limit reached") {
		t.Errorf("no limit: %v", err)
	}
}
