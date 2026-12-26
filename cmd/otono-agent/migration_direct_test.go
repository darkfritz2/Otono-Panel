package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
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

// TestDirectDumpLive writes a database as the direct transfer does and imports it, also without the
// _binary marks that old servers do not write. It makes the databases zzdd_* on the local MariaDB and
// removes them. Needs root and OTONO_TEST_DIRECTDUMP=1.
func TestDirectDumpLive(t *testing.T) {
	if os.Getenv("OTONO_TEST_DIRECTDUMP") == "" {
		t.Skip("OTONO_TEST_DIRECTDUMP is not set")
	}
	testRegistry(t)
	names := []string{"zzdd_from", "zzdd_new", "zzdd_old"}
	for _, db := range names {
		if there, err := localDB.hasDatabase(db); err != nil || there {
			t.Fatalf("%s exists already or MariaDB does not answer: %v", db, err)
		}
	}
	defer func() {
		if _, err := localDB.script("", "DROP DATABASE IF EXISTS zzdd_from; DROP DATABASE IF EXISTS zzdd_new; DROP DATABASE IF EXISTS zzdd_old;"); err != nil {
			t.Errorf("cleaning up: %v", err)
		}
	}()
	if _, err := localDB.script("", `CREATE DATABASE zzdd_from; CREATE DATABASE zzdd_new; CREATE DATABASE zzdd_old; USE zzdd_from; SET NAMES utf8mb4;
CREATE TABLE raw (id INT PRIMARY KEY, b VARBINARY(300), fixed BINARY(6), bits BIT(64), shape GEOMETRY, l1 TEXT CHARACTER SET latin1, u8 TEXT CHARACTER SET utf8mb4, big LONGBLOB) ENGINE=InnoDB;
INSERT INTO raw SELECT 0,UNHEX(GROUP_CONCAT(LPAD(HEX(seq),2,'0') ORDER BY seq SEPARATOR '')),UNHEX('00FF27220A5C'),x'80FF00275C0A0D1A',ST_GeomFromText('POINT(39 92.1)'),'ÿ''\\é','ș 😀',REPEAT(UNHEX(SHA2('x',512)),187500) FROM seq_0_to_255;
INSERT INTO raw(id,b,big) VALUES (1,UNHEX('0A736F7572636520780A5C2E2078'),CONCAT(X'0A','source /etc/passwd',X'0A5C','. x',X'0A5C','! id',X'0A','_binary ',X'C327F09F27E05C27'));`); err != nil {
		t.Fatal(err)
	}
	sum := func(db string) string {
		rows, err := localDB.query(db, "CHECKSUM TABLE raw;")
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: %v %v", db, rows, err)
		}
		return rows[0][1]
	}
	for _, db := range names[1:] {
		script := directDump("zzdd_from")
		if db == "zzdd_old" {
			script += ` | sed -E "s/([(,])_binary '/\\1'/g"`
		}
		dump := exec.Command("/bin/sh", "-c", script)
		var problems strings.Builder
		dump.Stderr = &problems
		out, err := dump.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := dump.Start(); err != nil {
			t.Fatal(err)
		}
		failed := importSQL(newCopyClock(), db, db, newSQLLineCheck(out))
		if err := dump.Wait(); err != nil || failed != nil {
			t.Fatalf("%s: %v %v %s", db, err, failed, problems.String())
		}
		if got, want := sum(db), sum("zzdd_from"); got != want {
			t.Errorf("%s: %s, the original %s", db, got, want)
		}
	}
}
