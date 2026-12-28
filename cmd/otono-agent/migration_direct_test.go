package main

import (
	"errors"
	"fmt"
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
	// A stand-in for ssh-keyscan: the old server has two keys.
	dir := t.TempDir()
	const scan = "# old.example.com:22 SSH-2.0-OpenSSH_9.9\n" +
		"old.example.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7\n" +
		"old.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKq1b0c2Vd3o8N4j0tYw5kq8fZ0yq1r2s3t4u5v6w7x8\n" +
		"old.example.com ssh-unknown AAAA\nnot a key line\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte("#!/bin/sh\ncat <<'E'\n"+scan+"E\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	old := directKnownHost
	directKnownHost = filepath.Join(dir, "known")
	t.Cleanup(func() { directKnownHost = old })

	keys := parseHostKeys(scan)
	if len(keys) != 2 || keys[0].Type != "ssh-ed25519" || !sshFingerprintRE.MatchString(keys[0].SHA256) || keys[0].SHA256 == keys[1].SHA256 {
		t.Fatalf("keys read from the scan: %+v", keys)
	}
	good := map[string]any{"host": "old.example.com", "cpanelUser": "joe", "password": "a b'$x", "sshSha256": keys[0].SHA256}
	s, err := newDirectSource(good)
	if err != nil {
		t.Fatal(err)
	}
	options := strings.Join(s.options(), " ")
	if strings.Contains(options, "a b") || s.port != "22" || !strings.Contains(options, "StrictHostKeyChecking=yes") || !strings.Contains(options, "UserKnownHostsFile="+s.knownHosts) {
		t.Errorf("options %v", s.options())
	}
	// ssh is held to the confirmed key alone, not to every key the server offered.
	if pinned, _ := os.ReadFile(s.knownHosts); string(pinned) != keys[0].line+"\n" {
		t.Errorf("known hosts: %q", pinned)
	}
	// No fingerprint, a made-up one, or one in another form: the password is not sent.
	for _, fingerprint := range []string{"", "SHA256:" + strings.Repeat("A", 43), strings.TrimPrefix(keys[0].SHA256, "SHA256:"), keys[0].SHA256 + " -oProxyCommand=id"} {
		bad := map[string]any{"host": "old.example.com", "cpanelUser": "joe", "password": "x", "sshSha256": fingerprint}
		if _, err := newDirectSource(bad); err == nil {
			t.Errorf("accepted the fingerprint %q", fingerprint)
		}
	}
	// The administrator's own choice to take any key.
	open, err := newDirectSource(map[string]any{"host": "old.example.com", "cpanelUser": "joe", "password": "x", "insecure": true})
	if err != nil || !strings.Contains(strings.Join(open.options(), " "), "StrictHostKeyChecking=no") {
		t.Errorf("insecure: %v", err)
	}
	for key, value := range map[string]string{"host": "-oProxyCommand=id", "cpanelUser": "joe;id", "sshPort": "22 -v", "password": "a\nb"} {
		bad := map[string]any{"host": "old.example.com", "cpanelUser": "joe", "password": "x", "sshSha256": keys[0].SHA256}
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

func TestSQLLineCheckDefiner(t *testing.T) {
	for in, want := range map[string]string{
		"/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */\n":                                                          "/*!50013  SQL SECURITY DEFINER */\n",
		"/*!50003 CREATE*/ /*!50017 DEFINER=`a_u`@`10.0.0.%`*/ /*!50003 TRIGGER t BEFORE INSERT ON x FOR EACH ROW SET @a=1 */;;": "/*!50003 CREATE*/ /*!50017 */ /*!50003 TRIGGER t BEFORE INSERT ON x FOR EACH ROW SET @a=1 */;;",
		"/*!50106 CREATE*/ /*!50117 DEFINER=`u`@`h`*/ /*!50106 EVENT `e` ON SCHEDULE EVERY 1 DAY DO SELECT 1 */ ;;\n":            "/*!50106 CREATE*/ /*!50117 */ /*!50106 EVENT `e` ON SCHEDULE EVERY 1 DAY DO SELECT 1 */ ;;\n",
		"CREATE DEFINER=`u`@`h` PROCEDURE `p`()\nBEGIN\n":                                                                        "CREATE  PROCEDURE `p`()\nBEGIN\n",
		"CREATE DEFINER=\"u\"@\"h\" PACKAGE \"p\" AS\n":                                                                          "CREATE  PACKAGE \"p\" AS\n",
		"CREATE ALGORITHM=UNDEFINED DEFINER='u'@'%' SQL SECURITY DEFINER VIEW `v` AS SELECT 1;\n":                                "CREATE ALGORITHM=UNDEFINED  SQL SECURITY DEFINER VIEW `v` AS SELECT 1;\n",
		"  definer = 'bob', other = 1;\n":                                                                                        "  definer = 'bob', other = 1;\n",
		"INSERT INTO a VALUES ('CREATE DEFINER=`u`@`h` PROCEDURE');\n":                                                           "INSERT INTO a VALUES ('CREATE DEFINER=`u`@`h` PROCEDURE');\n",
	} {
		if out, err := io.ReadAll(newSQLLineCheck(strings.NewReader(in))); err != nil || string(out) != want {
			t.Errorf("%q became %q, %v", in, out, err)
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
		if _, err := localDB.script("", "DROP DATABASE IF EXISTS zzdd_from; DROP DATABASE IF EXISTS zzdd_new; DROP DATABASE IF EXISTS zzdd_old; DROP USER IF EXISTS zzdd_u@localhost; DROP USER IF EXISTS zzdd_less@localhost; DROP USER IF EXISTS zzdd_admin@localhost;"); err != nil {
			t.Errorf("cleaning up: %v", err)
		}
	}()
	if _, err := localDB.script("", `CREATE DATABASE zzdd_from; CREATE DATABASE zzdd_new; CREATE DATABASE zzdd_old; USE zzdd_from; SET NAMES utf8mb4;
CREATE TABLE raw (id INT PRIMARY KEY, b VARBINARY(300), fixed BINARY(6), bits BIT(64), shape GEOMETRY, l1 TEXT CHARACTER SET latin1, u8 TEXT CHARACTER SET utf8mb4, big LONGBLOB) ENGINE=InnoDB;
INSERT INTO raw SELECT 0,UNHEX(GROUP_CONCAT(LPAD(HEX(seq),2,'0') ORDER BY seq SEPARATOR '')),UNHEX('00FF27220A5C'),x'80FF00275C0A0D1A',ST_GeomFromText('POINT(39 92.1)'),'ÿ''\\é','ș 😀',REPEAT(UNHEX(SHA2('x',512)),187500) FROM seq_0_to_255;
INSERT INTO raw(id,b,big) VALUES (1,UNHEX('0A736F7572636520780A5C2E2078'),CONCAT(X'0A','source /etc/passwd',X'0A5C','. x',X'0A5C','! id',X'0A','_binary ',X'C327F09F27E05C27'));`); err != nil {
		t.Fatal(err)
	}
	// Programs of an administrator, as a site's dump from elsewhere has them.
	if err := createPrograms(localDB, "zzdd_from", []dbProgram{
		{kind: "TABLE", create: "CREATE TABLE t (n INT)"},
		{kind: "VIEW", create: "CREATE DEFINER=`root`@`localhost` SQL SECURITY DEFINER VIEW v AS SELECT CURRENT_USER() AS who, COUNT(*) AS n FROM t"},
		{kind: "VIEW", create: "CREATE VIEW a_first AS SELECT n FROM v"},
		{kind: "VIEW", create: "CREATE VIEW calls AS SELECT f() AS n"},
		{kind: "TRIGGER", create: "CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW SET NEW.n=NEW.n+f()"},
		{kind: "FUNCTION", create: "CREATE FUNCTION f() RETURNS INT DETERMINISTIC RETURN 100"},
		{kind: "PROCEDURE", create: "CREATE PROCEDURE p()\nBEGIN\n  INSERT INTO t VALUES (1);\n  SELECT CURRENT_USER(), 'ț 😀';\nEND"},
		{kind: "PACKAGE", mode: "ORACLE", create: "CREATE PACKAGE pk AS FUNCTION one RETURN INT; END"},
		{kind: "PACKAGE BODY", mode: "ORACLE", create: "CREATE PACKAGE BODY pk AS FUNCTION one RETURN INT AS BEGIN RETURN 1; END; END"},
		{kind: "EVENT", create: "CREATE EVENT ev ON SCHEDULE EVERY 1 DAY DISABLE DO DELETE FROM t"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := localDB.script("", "CREATE USER zzdd_u@localhost IDENTIFIED BY 'scratch-Pass-1'; CREATE USER zzdd_less@localhost IDENTIFIED BY 'scratch-Pass-2'; GRANT ALL ON `zzdd\\_new`.* TO zzdd_u@localhost; GRANT SELECT ON `zzdd\\_new`.* TO zzdd_less@localhost; CREATE USER zzdd_admin@localhost IDENTIFIED BY 'scratch-Pass-3'; GRANT PROCESS ON *.* TO zzdd_admin@localhost; GRANT ALL ON `zzdd\\_new`.* TO zzdd_admin@localhost;"); err != nil {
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
		failed := importSQL(newCopyClock(), db, db, out)
		if err := dump.Wait(); err != nil || failed != nil {
			t.Fatalf("%s: %v %v %s", db, err, failed, problems.String())
		}
		if got, want := sum(db), sum("zzdd_from"); got != want {
			t.Errorf("%s: %s, the original %s", db, got, want)
		}
		if db == "zzdd_old" { // nobody had rights during the import, as in a cPanel one: the call after the users
			if _, err := localDB.script("", "GRANT ALL ON `zzdd\\_old`.* TO zzdd_u@localhost;"); err != nil {
				t.Fatal(err)
			}
			if err := adoptPrograms(localDB, db); err != nil {
				t.Fatalf("%s: %v", db, err)
			}
		}
		programs, err := dbPrograms(localDB, db)
		if err != nil || len(programs) != 9 {
			t.Fatalf("%s: %d programs, %v", db, len(programs), err)
		}
		for _, p := range programs {
			if _, user, host, _, _ := p.definer(); user != "zzdd_u" || host != "localhost" {
				t.Errorf("%s: %s %s belongs to %s@%s", db, p.kind, p.name, user, host)
			}
		}
		if rows, err := localDB.query(db, "SET NAMES utf8mb4; CALL p(); SELECT n,who FROM v; SELECT n FROM t; SELECT n FROM calls; SET sql_mode=ORACLE; SELECT pk.one();"); err != nil || fmt.Sprint(rows) != "[[zzdd_u@localhost ț 😀] [1 zzdd_u@localhost] [101] [100] [1]]" {
			t.Errorf("%s: the programs work: %v %v", db, rows, err)
		}
	}
}
