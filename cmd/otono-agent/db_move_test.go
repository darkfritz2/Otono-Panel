package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestDBMoveDefiners(t *testing.T) {
	p := &dbMovePlan{to: &dbServer{ID: 5, ClientHost: "192.0.2.1"}, st: dbMoveState{Grants: []dbMoveGrant{{User: "zz_u", Host: "localhost"}, {User: "zz_u", Host: "%"}, {User: "otono_detect", Host: "localhost"}}}}
	for create, want := range map[string]string{
		"CREATE DEFINER=`zz_u`@`localhost` PROCEDURE `p`()\nSELECT 'DEFINER=`zz_u`@`localhost`'":           "CREATE DEFINER=`zz_u`@`192.0.2.1` PROCEDURE `p`()\nSELECT 'DEFINER=`zz_u`@`localhost`'",
		"CREATE ALGORITHM=UNDEFINED DEFINER=`zz_u`@`%` SQL SECURITY DEFINER VIEW `v` AS select 1 AS `1`":   "CREATE ALGORITHM=UNDEFINED DEFINER=`zz_u`@`%` SQL SECURITY DEFINER VIEW `v` AS select 1 AS `1`",
		"CREATE DEFINER=\"zz_u\"@\"localhost\" PROCEDURE \"p\"()\nSELECT 1":                                "CREATE DEFINER=`zz_u`@`192.0.2.1` PROCEDURE \"p\"()\nSELECT 1",
		"CREATE DEFINER=`root`@`localhost` TRIGGER `t` BEFORE INSERT ON `a` FOR EACH ROW SET @a=1":         "",
		"CREATE DEFINER=`otono_detect`@`localhost` TRIGGER `t` BEFORE INSERT ON `a` FOR EACH ROW SET @a=1": "",
		"CREATE DEFINER=`zz_u`@`10.0.0.1` FUNCTION `f`() RETURNS int(11)\nRETURN 1":                        "",
		"CREATE DEFINER=`zz_role` FUNCTION `f`() RETURNS int(11)\nRETURN 1":                                "",
	} {
		got, ok := p.mapped(dbProgram{create: create})
		if ok != (want != "") || ok && got.create != want {
			t.Errorf("%s\n became %q, %v", create, got.create, ok)
		}
	}
}

func TestOldCopyIsNobodys(t *testing.T) {
	testRegistry(t)
	// a: moved from here to 3. b: moved from 3 to here. c: moved from here to 3, then deleted.
	reg := dbRegistry{Servers: []dbServer{{ID: 3, Name: "db1", ClientHost: "192.0.2.1"}}, Databases: map[string]int{"zz_a": 3}, Users: map[string][]int{},
		Old: map[string]dbOldCopy{"zz_a": {Server: 0}, "zz_b": {Server: 3}, "zz_c": {Server: 0}}}
	if err := writeDBRegistry(reg); err != nil {
		t.Fatal(err)
	}
	s3, _ := reg.server(3)
	if s, err := serverOf("zz_a"); err != nil || s.id() != 3 {
		t.Errorf("a is on %v, %v", s, err)
	}
	if s, err := serverOf("zz_b"); err != nil || s != nil {
		t.Errorf("b is on %v, %v", s, err)
	}
	if _, err := serverOf("zz_c"); err != errOnlyOldCopy {
		t.Errorf("c: %v", err)
	}
	for _, c := range []struct {
		name string
		s    *dbServer
		ok   bool
	}{{"zz_a", nil, false}, {"zz_a", s3, true}, {"zz_b", nil, true}, {"zz_b", s3, false}, {"zz_c", nil, false}, {"zz_c", s3, false}} {
		if err := claimDatabase(c.s, c.name, ""); (err == nil) != c.ok {
			t.Errorf("%s made on %d: %v", c.name, c.s.id(), err)
		}
	}
	if groups, err := groupByServer([]string{"zz_a", "zz_b", "zz_c"}); err != nil || len(groups) != 2 {
		t.Errorf("groups: %v %v", groups, err)
	}
	if res, err := databaseDelete(map[string]any{"name": "zz_c", "username": "zz_c"}); err != nil || res["deleted"] != true {
		t.Errorf("deleting what is gone: %v %v", res, err)
	}
}

func TestDBLogin(t *testing.T) {
	hash := "IDENTIFIED BY PASSWORD '*" + strings.Repeat("0A", 20) + "'"
	for login, want := range map[string]bool{
		hash: true, hash + " REQUIRE SSL WITH MAX_QUERIES_PER_HOUR 5 MAX_STATEMENT_TIME 1.500000 ACCOUNT LOCK PASSWORD EXPIRE INTERVAL 9 DAY": true,
		hash + "; GRANT ALL ON *.* TO `x`@`%`": false, hash + " REQUIRE ISSUER 'x'": false, "IDENTIFIED VIA unix_socket": false,
	} {
		if dbLoginRE.MatchString(login) != want {
			t.Errorf("%s: want %v", login, want)
		}
	}
	for _, password := range []string{`a"b\c\\"`, "plain", `\"`} {
		if got := confPassword((&dbServer{Host: "h"}).conf("u", password)); got != password {
			t.Errorf("%q became %q", password, got)
		}
	}
}

func TestDBMoveWaitsForOthers(t *testing.T) {
	old := dbMoveDir
	dbMoveDir = t.TempDir()
	defer func() { dbMoveDir = old }()
	end, err := beginDBOp("database.user", map[string]any{"username": "zz_u"})
	if err != nil {
		t.Fatal(err)
	}
	st, claimed := dbMoveState{Name: "zz_a", Grants: []dbMoveGrant{{User: "zz_u", Host: "localhost"}}}, make(chan error, 1)
	go func() { claimed <- st.claim() }()
	select {
	case err := <-claimed:
		t.Fatalf("the move did not wait: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if _, err := beginDBOp("database.password", map[string]any{"username": "zz_u"}); err == nil {
		t.Error("an operation began after the move")
	}
	end()
	if err := <-claimed; err != nil {
		t.Error(err)
	}
}

func TestScopeRefused(t *testing.T) {
	for out, want := range map[string]bool{
		"Failed to start transient scope unit: Transaction for otono-sw-39af.scope/start is destructive (user-1000.slice has 'stop' job queued, but 'start' is included in transaction).\n": true,
		"Failed to start transient scope unit: Access denied\n": false, "Error: x\nFailed to start transient scope unit: Transaction for otono-sw-1.scope/start is destructive": false, "": false,
	} {
		if scopeRefused(out) != want {
			t.Errorf("%q: %v", out, !want)
		}
	}
}

func TestDBMoveGuard(t *testing.T) {
	old := dbMoveDir
	dbMoveDir = t.TempDir()
	defer func() { dbMoveDir = old }()
	st := dbMoveState{Name: "zz_a", Username: "zzacc", Grants: []dbMoveGrant{{User: "zz_u", Host: "localhost"}}}
	if err := st.save(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		op      string
		payload map[string]any
		ok      bool
	}{
		{"database.delete", map[string]any{"name": "zz_a"}, false}, {"database.delete", map[string]any{"name": "zz_b"}, true},
		{"database.rename", map[string]any{"name": "zz_b", "newName": "zz_a"}, false}, {"database.user", map[string]any{"username": "zz_u"}, false},
		{"database.user.delete", map[string]any{"username": "zz_other"}, true}, {"pma.sso", map[string]any{"databases": []any{"zz_b", "zz_a"}}, false},
		{"database.move.clean", map[string]any{"name": "zz_a"}, false}, {"database.stats", map[string]any{"name": "zz_a"}, true},
		{"backup.restore", map[string]any{"username": "zzacc"}, false}, {"migration.restore", map[string]any{"username": "zzother"}, true},
	} {
		if err := dbMoveGuard(c.op, c.payload); (err == nil) != c.ok {
			t.Errorf("%s %v: %v", c.op, c.payload, err)
		}
	}
	st.Back = true
	if err := st.save(); err != nil {
		t.Fatal(err)
	}
	if err := dbMoveGuard("database.delete", map[string]any{"name": "zz_a"}); err != nil {
		t.Errorf("a move that is taken back still stops others: %v", err)
	}
}

// wpMoveStub answers the WP-CLI commands that a move uses: "config" on the file itself, and "eval" with
// the connection WordPress would make. There is no WordPress on the build server.
const wpMoveStub = `<?php
$path = ''; $args = [];
foreach (array_slice($argv, 1) as $a) { if (str_starts_with($a, '--path=')) $path = substr($a, 7); elseif ($a[0] !== '-') $args[] = $a; }
$file = "$path/wp-config.php"; $raw = in_array('--raw', $argv); $text = file_get_contents($file);
$re = fn($n) => "/^define\\( '$n', .*\\);\n/m";
if ($args[0] === 'eval') {
	if (is_file("$path/broken")) { fwrite(STDERR, "Error establishing a database connection\n"); exit(1); }
	include $file; [$h, $p] = array_pad(explode(':', DB_HOST), 2, 3306);
	mysqli_report(MYSQLI_REPORT_OFF);
	$m = $h === 'localhost' ? @mysqli_connect($h, DB_USER, DB_PASSWORD, DB_NAME) : @mysqli_connect($h, DB_USER, DB_PASSWORD, DB_NAME, (int) $p);
	if (!$m) { echo mysqli_connect_error(); exit(1); }
	$wpdb = new class($m) { function __construct(public $m) {} function get_var($q) { return $this->m->query($q)->fetch_row()[0]; } };
	echo "Notice: something\n"; eval($args[1]);
	fwrite(STDERR, "WordPress database error UPDATE command denied to user 'x'@'y' for query UPDATE wp_options"); exit; // its cron, at the end
}
[, $verb, $name] = $args;
if ($verb === 'get') { include $file; if (!defined($name)) { echo "Error: The constant '$name' is not defined in the 'wp-config.php' file.\n"; exit(1); } echo constant($name), "\n"; exit; }
$line = $verb === 'set' ? "define( '$name', " . ($raw ? $args[3] : var_export($args[3], true)) . " );\n" : '';
if (preg_match($re($name), $text)) $text = preg_replace_callback($re($name), fn() => $line, $text);
elseif ($verb === 'set') $text .= $line; else exit(1);
file_put_contents($file, $text);
`

// TestDatabaseMoveLive moves a database from the local MariaDB to a second, private one and back. It
// makes the databases and users zzmv_*, the system user zzdbmove and a MariaDB of its own that runs
// as nobody on 127.0.0.1, and removes them all. Needs root; OTONO_TEST_DBMOVE is a free port.
func TestDatabaseMoveLive(t *testing.T) {
	port, _ := strconv.Atoi(os.Getenv("OTONO_TEST_DBMOVE"))
	if port == 0 {
		t.Skip("OTONO_TEST_DBMOVE is not set")
	}
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	const name, other, account, u1, u2 = "zzmv_main", "zzmv_other", "zzdbmove", "zzmv_u1", "zzmv_u2"
	const pass1, pass2 = "first-Pass-1", "second-pass-2"
	for _, db := range []string{name, other} {
		if there, err := localDB.hasDatabase(db); err != nil || there {
			t.Fatalf("%s exists already or MariaDB does not answer: %v", db, err)
		}
	}
	if n, err := localDB.count("SELECT COUNT(*) FROM mysql.user WHERE User LIKE 'zzmv\\_%';"); err != nil || n > 0 {
		t.Fatalf("scratch users exist already: %d %v", n, err)
	}
	if _, err := user.Lookup(account); err == nil {
		t.Fatalf("user %s exists already", account)
	}
	defer func() {
		_, err := localDB.script("", "DROP DATABASE IF EXISTS zzmv_main; DROP DATABASE IF EXISTS zzmv_other; DROP USER IF EXISTS 'zzmv_u1'@'localhost'; DROP USER IF EXISTS 'zzmv_u2'@'localhost'; DROP USER IF EXISTS 'zzmv_u1'@'%'; DROP USER IF EXISTS 'zzmv_u3'@'localhost'; DROP USER IF EXISTS 'otono_sso_zzmv'@'localhost'; DROP USER IF EXISTS 'zzmv_u4'@'localhost'; DROP USER IF EXISTS 'zzmv_u5'@'localhost'; DROP DATABASE IF EXISTS zzmv_evil;")
		if err != nil {
			t.Errorf("cleaning up: %v", err)
		}
	}()

	// The second server.
	testRegistry(t)
	stateDir, wp := dbMoveDir, wpBinary
	dbMoveDir = t.TempDir()
	defer func() { dbMoveDir, wpBinary = stateDir, wp }()
	dir, err := os.MkdirTemp("/var/tmp", "zzdbmove-") // nobody cannot enter /root
	must("folder", err)
	defer os.RemoveAll(dir)
	must("folder", os.Chown(dir, 65534, 65534))
	nobody := &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	install := exec.Command("mariadb-install-db", "--no-defaults", "--datadir="+dir+"/data", "--skip-test-db", "--auth-root-authentication-method=normal", "--innodb-log-file-size=10M")
	install.SysProcAttr, install.Dir = nobody, dir
	if out, err := install.CombinedOutput(); err != nil {
		t.Fatalf("install: %s", lastLines(string(out), 5))
	}
	server := exec.Command("/usr/libexec/mariadbd", "--no-defaults", "--datadir="+dir+"/data", "--socket="+dir+"/s", fmt.Sprintf("--port=%d", port), "--bind-address=127.0.0.1",
		"--innodb-buffer-pool-size=16M", "--innodb-log-file-size=10M", "--key-buffer-size=1M", "--aria-pagecache-buffer-size=1M", "--performance-schema=0", "--skip-log-bin",
		"--max-connections=20", "--skip-name-resolve", "--event-scheduler=ON", "--pid-file="+dir+"/pid")
	server.SysProcAttr, server.Dir = nobody, dir
	logFile, _ := os.Create(filepath.Join(dir, "log"))
	server.Stdout, server.Stderr = logFile, logFile
	must("start", server.Start())
	defer func() { _ = server.Process.Kill(); _ = server.Wait() }()
	for i := 0; ; i++ {
		cmd := exec.Command("mariadb", "--no-defaults", "-uroot", "--socket="+dir+"/s")
		cmd.Stdin = strings.NewReader("DELETE FROM mysql.global_priv WHERE User='root' AND Host<>'localhost'; FLUSH PRIVILEGES; CREATE USER 'otono'@'127.0.0.1' IDENTIFIED BY 'admin-Pass-1'; GRANT ALL PRIVILEGES ON *.* TO 'otono'@'127.0.0.1' WITH GRANT OPTION;")
		out, err := cmd.CombinedOutput()
		if err == nil {
			break
		}
		if i > 60 {
			raw, _ := os.ReadFile(filepath.Join(dir, "log"))
			t.Fatalf("not up: %s %s", out, lastLines(string(raw), 8))
		}
		time.Sleep(500 * time.Millisecond)
	}
	remote := &dbServer{ID: 5, Name: "zz second", Host: "127.0.0.1", Port: port, User: "otono", ClientHost: "127.0.0.1"}
	must("login file", remote.install("admin-Pass-1", ""))
	must("registry", writeDBRegistry(dbRegistry{Servers: []dbServer{*remote}, Databases: map[string]int{}, Users: map[string][]int{}}))

	as := func(s *dbServer, user, pass, db, sql string) (string, error) {
		file := filepath.Join(t.TempDir(), "c")
		_ = os.WriteFile(file, []byte(s.conf(user, pass)), 0600)
		cmd := exec.Command("mariadb", s.defaultsArg(file), "-N", "-B", "--binary-mode", "--default-character-set=utf8mb4", db)
		cmd.Stdin = strings.NewReader(sql)
		out, err := cmd.CombinedOutput()
		if err != nil {
			err = fmt.Errorf("%s", out)
		}
		return strings.TrimSpace(string(out)), err
	}

	// The database, everything in it made by its own user as an app would.
	for _, db := range []string{name, other} {
		_, err := databaseCreate(map[string]any{"name": db, "username": u1, "password": pass1, "remoteHosts": []any{"%"}})
		must("create", err)
	}
	_, err = databaseUser(map[string]any{"action": "create", "username": u2, "password": pass2})
	must("second user", err)
	_, err = databaseUser(map[string]any{"action": "grant", "username": u2, "name": name, "privileges": []any{"SELECT", "SHOW VIEW"}})
	must("rights", err)
	_, err = as(localDB, u1, pass1, name, "SET NAMES utf8mb4;\n"+`
CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY, txt VARCHAR(100), raw BLOB, twice INT AS (CHAR_LENGTH(txt)*2) STORED, KEY (txt)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE child (id INT PRIMARY KEY, t_id INT, CONSTRAINT fk FOREIGN KEY (t_id) REFERENCES t(id) ON DELETE CASCADE) ENGINE=InnoDB;
CREATE TABLE old1 (a VARCHAR(20)) ENGINE=MyISAM DEFAULT CHARSET=latin1;
CREATE TABLE `+"`naïve-table`"+` (a INT) ENGINE=Aria;
CREATE TABLE seen (n INT);
CREATE SEQUENCE seq START WITH 100;
CREATE TABLE raw (id INT PRIMARY KEY, b VARBINARY(300), fixed BINARY(6), bits BIT(64), shape GEOMETRY, u UUID, l1 TEXT CHARACTER SET latin1, big LONGBLOB) ENGINE=InnoDB;
INSERT INTO raw SELECT 0,UNHEX(GROUP_CONCAT(LPAD(HEX(seq),2,'0') ORDER BY seq SEPARATOR '')),UNHEX('00FF27220A5C'),x'80FF00275C0A0D1A',ST_GeomFromText('POINT(39 92.1)'),'00ff2722-0a5c-11ee-8000-00275c0a0d1a','ÿ''\\é',REPEAT(UNHEX(SHA2('x',512)),187500) FROM seq_0_to_255;
INSERT INTO raw(id,b,big) VALUES (1,UNHEX('0A44454C494D49544552202424'),CONCAT(X'0A','DELIMITER $$',X'0D0A5C','! id',X'0A','\\q',X'C327F09F27E05C27'));
SELECT NEXTVAL(seq);
INSERT INTO t(txt,raw) VALUES ('ăîșț €',UNHEX('00FF0A0D275C')),('😀 it''s \\ here',NULL);
INSERT INTO child VALUES (1,1);
INSERT INTO old1 VALUES ('café');
CREATE VIEW a_top AS SELECT 1 AS n;
CREATE VIEW v AS SELECT COUNT(*) AS n FROM t WHERE txt<>'ș';
CREATE OR REPLACE VIEW a_top AS SELECT n FROM v;
CREATE INDEX extra ON old1(a);
DELIMITER $$
CREATE TRIGGER tr AFTER INSERT ON t FOR EACH ROW INSERT INTO seen VALUES (NEW.id)$$
CREATE FUNCTION f() RETURNS VARCHAR(20) CHARSET utf8mb4 DETERMINISTIC RETURN 'țară 😀'$$
CREATE PROCEDURE p() BEGIN INSERT INTO t(txt) VALUES (f()); END$$
SET sql_mode='ANSI_QUOTES'$$
CREATE PROCEDURE q() SELECT "n" FROM "v"$$
SET sql_mode='ORACLE'$$
CREATE PACKAGE pk AS FUNCTION one RETURN INT; END$$
CREATE PACKAGE BODY pk AS FUNCTION one RETURN INT AS BEGIN RETURN 1; END; END$$
SET sql_mode=''$$
CREATE EVENT ev ON SCHEDULE EVERY 1 SECOND DO INSERT INTO seen VALUES (-1)$$
CREATE EVENT ev_off ON SCHEDULE EVERY 1 DAY DISABLE DO INSERT INTO seen VALUES (-2)$$
DELIMITER ;
`)
	must("contents", err)
	// A user with nothing but a write right, and a sign-on to phpMyAdmin that does not move.
	_, err = localDB.script("", "CREATE USER 'zzmv_u3'@'localhost' IDENTIFIED BY 'third-pass-33'; GRANT INSERT ON `zzmv\\_main`.* TO 'zzmv_u3'@'localhost'; CREATE USER 'otono_sso_zzmv'@'localhost' IDENTIFIED BY 'sign-on-pass-4'; GRANT SELECT, INSERT ON `zzmv\\_main`.* TO 'otono_sso_zzmv'@'localhost';")
	must("more users", err)
	_, err = localDB.script("", "GRANT EXECUTE ON PROCEDURE zzmv_main.p TO 'zzmv_u2'@'localhost';")
	must("routine right", err)

	// The account and its site.
	if out, err := exec.Command("useradd", "-m", account).CombinedOutput(); err != nil {
		t.Fatalf("useradd: %s", out)
	}
	defer func() { _ = exec.Command("userdel", "-r", account).Run() }()
	home := "/home/" + account
	must("home", os.Chmod(home, 0711))
	wpBinary = filepath.Join(dir, "wp") // the account cannot read root's test folder
	must("folder", os.Chmod(dir, 0711))
	must("stub", os.WriteFile(wpBinary, []byte(wpMoveStub), 0644))
	write := func(rel, text string) {
		t.Helper()
		_, err := userRun(account, home, time.Minute, text, nil, "/bin/sh", "-c", `mkdir -p "$(dirname "$1")" && cat >"$1"`, "sh", filepath.Join(home, rel))
		must(rel, err)
	}
	write("site/wp-settings.php", "<?php\n")
	write("site/wp-config.php", "<?php\ndefine( 'DB_NAME', 'zzmv_main' );\ndefine( 'DB_USER', 'zzmv_u1' );\ndefine( 'DB_PASSWORD', 'first-Pass-1' );\ndefine( 'DB_HOST', 'localhost' );\n")
	write("shop/.env", "DB_HOST=localhost\nDB_DATABASE=zzmv_main\n")
	write("blog/.env", "DB_HOST=localhost\nDB_DATABASE=zzmv_main_2\n")
	host := func() string {
		raw, _ := os.ReadFile(home + "/site/wp-config.php")
		_, after, _ := strings.Cut(string(raw), "'DB_HOST', '")
		h, _, _ := strings.Cut(after, "'")
		return h
	}
	payload := func(to int) map[string]any {
		return map[string]any{"name": name, "serverId": float64(to), "username": account, "homeDir": home, "sites": []any{map[string]any{"path": "site", "phpVersion": "8.3", "engine": "apache"}}}
	}
	check := func(to int) map[string]any {
		t.Helper()
		res, err := databaseMoveCheck(payload(to))
		must("check", err)
		return res
	}
	noJournal := func() {
		t.Helper()
		if left, _ := filepath.Glob(filepath.Join(dbMoveDir, "*")); len(left) > 0 {
			t.Errorf("journals left: %v", left)
		}
	}
	contents := func(s *dbServer) string {
		t.Helper()
		out, err := as(s, u1, pass1, name, "SELECT id,txt,HEX(raw),twice FROM t ORDER BY id; SELECT HEX(a) FROM old1; SELECT * FROM a_top; CHECKSUM TABLE raw; SELECT id,HEX(b),HEX(fixed),HEX(bits),HEX(shape),u,HEX(l1),SHA2(big,256) FROM raw ORDER BY id; SELECT f(); SELECT * FROM child;")
		must("contents", err)
		return out
	}

	// What the check says, and what stops a move.
	res := check(5)
	if len(res["problems"].([]string)) != 0 || !slices.Equal(res["sites"].([]string), []string{"site"}) || !slices.Equal(res["files"].([]string), []string{"shop/.env"}) || res["tables"] != 7 {
		t.Fatalf("check: %v", res)
	}
	// The row of 12 MB: a note when it may fit, a problem when it cannot.
	if notes := strings.Join(res["notes"].([]string), "\n"); !strings.Contains(notes, "The table raw has a row of 12 MB") {
		t.Errorf("notes: %s", notes)
	}
	_, err = remote.script("", "SET GLOBAL max_allowed_packet=8388608;")
	must("limit", err)
	if problems := check(5)["problems"].([]string); len(problems) != 1 || !strings.Contains(problems[0], "at most 8 MB at once") {
		t.Errorf("a row that cannot fit: %q", problems)
	}
	_, err = remote.script("", "SET GLOBAL max_allowed_packet=16777216;")
	must("limit", err)
	_, err = localDB.script(name, "CREATE VIEW byroot AS SELECT 1 AS n; GRANT SELECT ON zzmv_main.t TO 'zzmv_u2'@'localhost'; GRANT SELECT ON `zzmv%`.* TO 'zzmv_u2'@'localhost';")
	must("obstacles", err)
	_, err = remote.script("", "CREATE USER 'zzmv_u2'@'10.0.0.1' IDENTIFIED BY 'strange';")
	must("stranger", err)
	if problems := check(5)["problems"].([]string); len(problems) != 4 {
		t.Errorf("problems: %q", problems)
	} else {
		t.Logf("problems: %q", problems)
	}
	if _, err := databaseMove(payload(5)); err == nil {
		t.Fatal("moved in spite of them")
	}
	_, err = localDB.script(name, "DROP VIEW byroot; REVOKE SELECT ON zzmv_main.t FROM 'zzmv_u2'@'localhost'; REVOKE SELECT ON `zzmv%`.* FROM 'zzmv_u2'@'localhost';")
	must("obstacles", err)
	_, err = remote.script("", "DROP USER 'zzmv_u2'@'10.0.0.1';")
	must("stranger", err)

	// There. A client that writes all the time: nothing it was told is saved may be missing.
	writer := func(s *dbServer) (stop func() int64) {
		var saved atomic.Int64
		end, done := make(chan bool), make(chan bool)
		go func() {
			defer close(done)
			for {
				select {
				case <-end:
					return
				default:
				}
				if _, err := as(s, u1, pass1, name, "INSERT INTO t(txt) VALUES ('writer');"); err == nil {
					saved.Add(1)
				}
			}
		}()
		return func() int64 { close(end); <-done; return saved.Load() }
	}
	// Rights that a dropped database left there would open the copy to somebody else.
	_, err = remote.script("", "CREATE USER 'zzmv_x'@'%' IDENTIFIED BY 'left-over-12'; GRANT SELECT ON `zzmv\\_%`.* TO 'zzmv_x'@'%';")
	must("left-over rights", err)
	if _, err := databaseMove(payload(5)); err == nil || !strings.Contains(err.Error(), "zzmv_x has rights on databases of this name") {
		t.Errorf("left-over rights: %v", err)
	}
	noJournal()
	_, err = remote.script("", "DROP USER 'zzmv_x'@'%';")
	must("left-over rights", err)
	// A second statement hidden in a program does not run as the administrator.
	for _, s := range []*dbServer{localDB, remote} {
		err := createPrograms(s, "mysql", []dbProgram{{kind: "PROCEDURE", name: "zzmv_evil", create: "CREATE PROCEDURE zzmv_evil() SELECT 1 /*!100000 ; CREATE DATABASE zzmv_evil */"}})
		if there, _ := s.hasDatabase("zzmv_evil"); err == nil || !strings.Contains(err.Error(), "1064") || there {
			t.Errorf("a hidden statement: %v, ran: %v", err, there)
		}
	}
	before := contents(localDB)
	stop := writer(localDB)
	time.Sleep(300 * time.Millisecond)
	// The panel restarts and sends the job again while the move runs: that call waits for the answer.
	type answer struct {
		res map[string]any
		err error
	}
	repeated := make(chan answer, 1)
	go func() {
		for softwareRunning := false; !softwareRunning; time.Sleep(5 * time.Millisecond) {
			_, softwareRunning = softwareBusy.Load(account)
		}
		res, err := databaseMove(payload(5))
		repeated <- answer{res, err}
	}()
	res, err = databaseMove(payload(5))
	saved := stop()
	must("move", err)
	if again := <-repeated; again.err != nil || again.res["note"] != res["note"] {
		t.Errorf("the job sent again during the move: %v %v", again.res, again.err)
	}
	t.Logf("note: %s", res["note"])
	noJournal()
	written := func(s *dbServer) int64 {
		t.Helper()
		n, err := s.count("SELECT COUNT(*) FROM zzmv_main.t WHERE txt='writer';")
		must("count", err)
		return int64(n)
	}
	if n := written(remote); n != saved || n == 0 {
		t.Errorf("the client saved %d rows, %d are there", saved, n)
	}
	_, err = as(remote, u1, pass1, name, "DELETE FROM t WHERE txt='writer';")
	must("write there", err)
	if got := contents(remote); got != before {
		t.Errorf("before:\n%s\nafter:\n%s", before, got)
	}
	if _, err := as(localDB, u1, pass1, name, "SELECT 1;"); err == nil {
		t.Error("the old copy is open to its user")
	}
	if _, err := as(localDB, u1, pass1, other, "SELECT 1;"); err != nil {
		t.Errorf("the other database closed too: %v", err)
	}
	if _, err := as(remote, u1, pass1, name, "CALL p(); INSERT INTO t(txt) VALUES ('new');"); err != nil {
		t.Errorf("the procedure and the trigger there: %v", err)
	}
	if out, err := as(remote, u2, pass2, name, "SELECT COUNT(*) FROM t; CALL p();"); err != nil || out != "4" {
		t.Errorf("the second user there: %q %v", out, err)
	}
	if _, err := as(remote, u2, pass2, name, "INSERT INTO seen VALUES (9);"); err == nil {
		t.Error("the second user got more rights")
	}
	if _, err := as(remote, "zzmv_u3", "third-pass-33", name, "INSERT INTO seen VALUES (9);"); err != nil {
		t.Errorf("the user that may only insert: %v", err)
	}
	if there, _ := remote.hasUser("otono_sso_zzmv"); there {
		t.Error("a sign-on moved")
	}
	if left, err := localDB.grants([]string{name}); err != nil || len(left) != 0 {
		t.Errorf("rights on the old copy: %v %v", left, err)
	}
	if out, _ := as(remote, u1, pass1, name, "SELECT NEXTVAL(seq) > 100;"); out != "1" {
		t.Errorf("the sequence begins again: %q", out)
	}
	if h := host(); h != remote.appHost() {
		t.Errorf("wp-config.php: %q", h)
	}
	eventState := func(s *dbServer) string {
		t.Helper()
		rows, err := s.query("", "SELECT GROUP_CONCAT(EVENT_NAME,' ',STATUS,' ',DEFINER ORDER BY EVENT_NAME) FROM information_schema.EVENTS WHERE EVENT_SCHEMA='zzmv_main';")
		must("events", err)
		return rows[0][0]
	}
	if got := eventState(remote); got != "ev ENABLED zzmv_u1@127.0.0.1,ev_off DISABLED zzmv_u1@127.0.0.1" {
		t.Errorf("events there: %s", got)
	}
	if got := eventState(localDB); got != "ev DISABLED zzmv_u1@localhost,ev_off DISABLED zzmv_u1@localhost" {
		t.Errorf("events of the old copy: %s", got)
	}
	time.Sleep(1500 * time.Millisecond)
	if n, _ := remote.count("SELECT COUNT(*) FROM zzmv_main.seen WHERE n=-1;"); n == 0 {
		t.Error("the event does not run there")
	}
	if again, err := databaseMove(payload(5)); err != nil || again["note"] != res["note"] {
		t.Errorf("the job ran again: %v %v", again, err)
	}
	// The panel's list from before the move does not bring the old place back; the copy stays on the list.
	synced, err := dbServerSync(map[string]any{"servers": []any{map[string]any{"id": 5.0, "name": "zz second", "host": "127.0.0.1", "port": float64(port), "user": "otono", "password": "admin-Pass-1", "tls": false}}, "databases": map[string]any{}, "old": map[string]any{}})
	if err != nil {
		t.Errorf("sync: %v", err)
	} else if old, left := synced["old"].(map[string]dbOldCopy)[name]; synced["databases"].(map[string]int)[name] != 5 || !left || old.Server != 0 {
		t.Errorf("sync: %v", synced)
	}
	// A backup finds it; a restore of its users does not open the old copy.
	parts := t.TempDir()
	must("dump", dumpDatabases(map[string]any{"databases": []any{name}}, parts))
	if raw, _ := os.ReadFile(filepath.Join(parts, "mysql", name+".sql")); !strings.Contains(string(raw), "'new'") {
		t.Error("the backup holds the old copy")
	}
	must("restore of rights", runRestoreGrants("GRANT ALL PRIVILEGES ON `zzmv\\_main`.* TO `zzmv_u1`@`localhost`;\n"))
	if _, err := as(localDB, u1, pass1, name, "SELECT 1;"); err == nil {
		t.Error("a restore opened the old copy")
	}

	// Back is refused while the old copy is there. Deleting it leaves the live one alone.
	if _, err := databaseMove(payload(0)); err == nil || !strings.Contains(err.Error(), "must be deleted first") {
		t.Errorf("back onto the old copy: %v", err)
	}
	if _, err := databaseMoveClean(map[string]any{"name": name, "serverId": 5.0}); err == nil {
		t.Error("the live database was taken for the copy")
	}
	_, err = databaseMoveClean(map[string]any{"name": name, "serverId": 0.0})
	must("clean", err)
	here, _ := localDB.hasDatabase(name)
	there, _ := remote.hasDatabase(name)
	if here || !there {
		t.Fatalf("after the clean: here %v, there %v", here, there)
	}
	if _, err := as(localDB, u1, pass1, other, "SELECT 1;"); err != nil {
		t.Errorf("the clean took a user that is still needed: %v", err)
	}

	// A failure late in the move: all goes back.
	unchanged := func(when string) {
		t.Helper()
		noJournal()
		if here, _ := localDB.hasDatabase(name); here {
			t.Errorf("%s: the copy was left", when)
		}
		if s, err := serverOf(name); err != nil || s.id() != 5 {
			t.Errorf("%s: on %v %v", when, s, err)
		}
		if _, err := as(remote, u1, pass1, name, "INSERT INTO t(txt) VALUES ('after "+when+"'); CREATE TABLE x (a INT); DROP TABLE x;"); err != nil {
			t.Errorf("%s: the source is not open: %v", when, err)
		}
		if got := eventState(remote); !strings.Contains(got, "ev ENABLED zzmv_u1@127.0.0.1") {
			t.Errorf("%s: %s", when, got)
		}
		if h := host(); h != remote.appHost() {
			t.Errorf("%s: wp-config.php: %q", when, h)
		}
		if _, err := as(localDB, u1, pass1, other, "SELECT 1;"); err != nil {
			t.Errorf("%s: a user that was there before is gone: %v", when, err)
		}
	}
	write("site/broken", "")
	_, err = databaseMove(payload(0))
	if err == nil || !strings.Contains(err.Error(), "in use where it was, nothing else changed") {
		t.Fatalf("a site that does not work: %v", err)
	}
	t.Logf("failure: %v", err)
	unchanged("failure")
	must("site", os.Remove(home+"/site/broken"))

	// A crash in the middle: the agent takes it back when it starts.
	p, err := planMove(payload(0))
	must("plan", err)
	if len(p.problems) > 0 {
		t.Fatal(p.problems)
	}
	p.st.MadeDB, p.st.Frozen = true, true
	must("journal", p.st.save())
	must("freeze", p.st.freeze(p.from))
	must("events", p.st.events(p.from, false, sameHost))
	if _, err := as(remote, u1, pass1, name, "INSERT INTO t(txt) VALUES ('frozen');"); err == nil {
		t.Error("the source takes changes during the copy")
	}
	if _, err := as(remote, u1, pass1, name, "SELECT * FROM a_top;"); err != nil {
		t.Errorf("the source cannot be read during the copy: %v", err)
	}
	if err := dbMoveGuard("database.delete", map[string]any{"name": name}); err == nil {
		t.Error("a delete in the middle of the move")
	}
	_, err = p.to.script("", "CREATE DATABASE zzmv_main;")
	must("half a copy", err)
	settleMoves()
	unchanged("crash")
	// A user the move had made here, which got rights on another database meanwhile, stays.
	_, err = localDB.script("", "CREATE USER 'zzmv_u4'@'localhost' IDENTIFIED BY 'fourth-pass-4'; GRANT SELECT ON `zzmv\\_other`.* TO 'zzmv_u4'@'localhost'; CREATE USER 'zzmv_u5'@'localhost' IDENTIFIED BY 'fifth-pass-55';")
	must("users", err)
	late := dbMoveState{Name: name, From: 5, Frozen: true, Back: true, Made: [][2]string{{"zzmv_u4", "localhost"}, {"zzmv_u5", "localhost"}}}
	must("journal", late.save())
	settleMoves()
	noJournal()
	four, _ := localDB.hasUser("zzmv_u4")
	five, _ := localDB.hasUser("zzmv_u5")
	if !four || five {
		t.Errorf("after the cleanup: used user %v, unused user %v", four, five)
	}
	_, err = localDB.script("", "DROP USER 'zzmv_u4'@'localhost';")
	must("users", err)

	// Back, with the client writing.
	before = contents(remote)
	stop = writer(remote)
	time.Sleep(300 * time.Millisecond)
	_, err = databaseMove(payload(0))
	saved = stop()
	must("back", err)
	noJournal()
	if n := written(localDB); n != saved || n == 0 {
		t.Errorf("back: the client saved %d rows, %d are there", saved, n)
	}
	_, err = as(localDB, u1, pass1, name, "DELETE FROM t WHERE txt='writer';")
	must("write here", err)
	if got := contents(localDB); got != before {
		t.Errorf("back, before:\n%s\nafter:\n%s", before, got)
	}
	if h := host(); h != localDB.appHost() {
		t.Errorf("back: wp-config.php: %q", h)
	}
	if got := eventState(localDB); got != "ev ENABLED zzmv_u1@localhost,ev_off DISABLED zzmv_u1@localhost" {
		t.Errorf("back: events: %s", got)
	}
	if _, err := as(remote, u1, pass1, name, "SELECT 1;"); err == nil {
		t.Error("back: the old copy is open")
	}
	if out, err := as(localDB, u2, pass2, name, "CALL p();"); err != nil {
		t.Errorf("back: the second user: %q %v", out, err)
	}
	removeServer := func() error {
		_, err := dbServerSync(map[string]any{"servers": []any{}, "databases": map[string]any{}})
		return err
	}
	if err := removeServer(); err == nil {
		t.Error("the server was removed with an old copy on it")
	}

	// A crash right after the commit goes forward: write rights and events on the target.
	st := dbMoveState{Name: name, From: 5, To: 0, Grants: p.st.Grants, Routines: p.st.Routines, Events: p.st.Events, Username: account, Home: home}
	must("journal of a committed move", st.save())
	_, err = localDB.script("", "REVOKE INSERT ON `zzmv\\_main`.* FROM 'zzmv_u1'@'localhost';")
	must("revoke", err)
	settleMoves()
	noJournal()
	if _, err := as(localDB, u1, pass1, name, "INSERT INTO t(txt) VALUES ('forward');"); err != nil {
		t.Errorf("a committed move did not go forward: %v", err)
	}
	_, err = databaseMoveClean(map[string]any{"name": name, "serverId": 5.0})
	must("clean there", err)
	if n, err := remote.count("SELECT (SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE 'zzmv%')+(SELECT COUNT(*) FROM mysql.user WHERE User LIKE 'zzmv%');"); err != nil || n != 0 {
		t.Errorf("left on the other server: %d %v", n, err)
	}
	if reg, _ := readDBRegistry(); len(reg.Old)+len(reg.Databases)+len(reg.Users) != 0 {
		t.Errorf("registry: %+v", reg)
	}
	must("the server goes", removeServer())
	for _, db := range []string{name, other} {
		_, err := databaseDelete(map[string]any{"name": db, "username": u1, "remoteHosts": []any{"%"}})
		must("delete", err)
	}
}
