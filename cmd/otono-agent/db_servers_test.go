package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Every client call for customer databases goes through dbServer (serverOf). What is listed here
// is about the local server itself: the panel's database, its status and its settings.
func TestMariaDBClientCallsNameTheirServer(t *testing.T) {
	local := map[string]string{
		"monitor.go": "performance of the local server", "admin_tools.go": "security check and tuning of the local server",
		"selfupdate.go": "the panel's own database", "mariadb_upgrade.go": "upgrade of the local server",
		"db_servers.go": "the one place that starts a client",
		"sql_import.go": "uses defaultsArg", "detect_db.go": "uses defaultsArg",
		"mariadb_upgrade_run.go": "upgrade of the local server",
	}
	call := regexp.MustCompile(`(exec\.Command(Context)?\((ctx, )?|runFor\([^"]*|outFor\([^"]*)"(mysql|mariadb)[a-z-]*"`)
	files, _ := filepath.Glob("*.go")
	if len(files) == 0 {
		t.Skip("no sources next to the test")
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil || strings.HasSuffix(f, "_test.go") || local[f] != "" {
			continue
		}
		if m := call.FindString(string(raw)); m != "" {
			t.Errorf("%s starts a MariaDB client itself (%s): use serverOf(database).command", f, m)
		}
	}
}

func testRegistry(t *testing.T) {
	dir, ca := dbServersDir, dbCADir
	dbServersDir, dbCADir = filepath.Join(t.TempDir(), "db-servers"), t.TempDir()
	t.Cleanup(func() { dbServersDir, dbCADir = dir, ca })
}

func TestDBRegistryFailsClosed(t *testing.T) {
	testRegistry(t)
	if s, err := serverOf("zzdbs_a"); s != nil || err != nil {
		t.Fatalf("no registry: %v %v", s, err)
	}
	reg := dbRegistry{Servers: []dbServer{{ID: 3, Name: "db1", ClientHost: "192.0.2.1"}, {ID: 4, Name: "new"}},
		Databases: map[string]int{"zzdbs_a": 3, "zzdbs_b": 4, "zzdbs_c": 9}, Users: map[string][]int{"zzdbs_u": {3}}}
	if err := writeDBRegistry(reg); err != nil {
		t.Fatal(err)
	}
	if s, err := serverOf("zzdbs_a"); err != nil || s.id() != 3 || s.userHost() != "192.0.2.1" {
		t.Fatalf("zzdbs_a: %v %v", s, err)
	}
	for _, db := range []string{"zzdbs_b", "zzdbs_c"} { // never reached, unknown
		if _, err := serverOf(db); err == nil {
			t.Errorf("%s taken for a local database", db)
		}
	}
	groups, err := groupByServer([]string{"zzdbs_a", "zzdbs_x", "zzdbs_y"})
	if err != nil || len(groups) != 2 || groups[1].server != nil || groups[1].list() != "'zzdbs_x','zzdbs_y'" {
		t.Fatalf("groups %v %v", groups, err)
	}
	// The list lost, but the login files there: nothing may be taken for local.
	_ = os.WriteFile(filepath.Join(dbServersDir, "3.cnf"), nil, 0600)
	_ = os.Remove(dbRegistryFile())
	if _, err := serverOf("zzdbs_x"); err == nil {
		t.Error("a lost registry was taken for an empty one")
	}
	_ = os.WriteFile(dbRegistryFile(), []byte("{"), 0600)
	if _, err := serverOf("zzdbs_x"); err == nil {
		t.Error("a damaged registry was taken for an empty one")
	}
}

func TestDBServerPayload(t *testing.T) {
	good := func() map[string]any {
		return map[string]any{"name": "db1", "host": "db1.example.net", "port": 3306.0, "user": "otono", "password": `a"b\c#d`, "tls": true}
	}
	if _, _, _, err := dbServerPayload(good()); err != nil {
		t.Fatal(err)
	}
	for key, bad := range map[string]any{"name": "a\nb", "host": "a b", "port": 70000.0, "user": "a'b", "password": "a\nssl=0", "ca": "no certificate"} {
		p := good()
		p[key] = bad
		if _, _, _, err := dbServerPayload(p); err == nil {
			t.Errorf("%s %q accepted", key, bad)
		}
	}
	s := dbServer{ID: 1, Host: "db1", Port: 3307, TLS: true}
	conf := s.conf("otono", `a"b\c#d`)
	if !strings.Contains(conf, `password="a\"b\\c#d"`+"\n") || !strings.Contains(conf, "ssl-verify-server-cert\nssl-ca=") {
		t.Errorf("login file:\n%s", conf)
	}
	if s.TLS = false; !strings.Contains(s.conf("otono", "x"), "skip-ssl") || s.appHost() != "db1:3307" {
		t.Error("server without TLS")
	}
}

func TestSplitRestoreGrants(t *testing.T) {
	script := "-- Otono Panel database grants\n" +
		"GRANT USAGE ON *.* TO `zz_u`@`localhost` IDENTIFIED BY PASSWORD '*AA';\n" +
		"GRANT ALL PRIVILEGES ON `zz\\_a`.* TO `zz_u`@`localhost`;\n" +
		"GRANT SELECT ON `zz\\_b`.* TO `zz_u`@`localhost`;\n" +
		"GRANT USAGE ON *.* TO `zz_idle`@`localhost` IDENTIFIED BY PASSWORD '*BB';\nFLUSH PRIVILEGES;\n"
	parts, users, err := splitRestoreGrants(script, map[string]int{"zz_b": 5})
	if err != nil || len(parts) != 2 || len(users[5]) != 1 {
		t.Fatalf("%v %v %v", parts, users, err)
	}
	for id, want := range map[int]string{0: "zz\\_a", 5: "zz\\_b"} {
		lines := strings.Split(strings.TrimSpace(parts[id]), "\n")
		if len(lines) != 2 || !strings.Contains(lines[0], "'*AA'") || !strings.Contains(lines[1], want) {
			t.Errorf("server %d: %q", id, parts[id])
		}
	}
	if _, _, err := splitRestoreGrants("DROP USER root@localhost;\n", nil); err == nil {
		t.Error("another statement accepted")
	}
}

// testCA makes a CA and a server certificate for ip.
func testCA(t *testing.T, dir, ip string) (caPEM string) {
	write := func(name, kind string, der []byte) string {
		out := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
		if err := os.WriteFile(filepath.Join(dir, name), out, 0600); err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "zz test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: ip}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP(ip)}}
	der, err := x509.CreateCertificate(rand.Reader, cert, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	write("server.pem", "CERTIFICATE", der)
	write("server.key", "PRIVATE KEY", keyDER)
	return write("ca.pem", "CERTIFICATE", caDER)
}

// TestRemoteDBServer runs the database operations against a second, private MariaDB that the test
// starts in a folder of its own. It needs root and the local MariaDB; OTONO_TEST_DBSERVER is an
// address of this host that is not loopback.
func TestRemoteDBServer(t *testing.T) {
	ip := os.Getenv("OTONO_TEST_DBSERVER")
	if ip == "" {
		t.Skip("OTONO_TEST_DBSERVER is not set")
	}
	testRegistry(t)
	dir, err := os.MkdirTemp("/root", "zzdbs-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ca := testCA(t, dir, ip)
	data, sock := filepath.Join(dir, "data"), filepath.Join(dir, "s")
	if out, err := exec.Command("mariadb-install-db", "--no-defaults", "--user=root", "--datadir="+data, "--skip-test-db", "--innodb-log-file-size=10M").CombinedOutput(); err != nil {
		t.Fatalf("install: %s", lastLines(string(out), 5))
	}
	const port = 33999
	server := exec.Command("/usr/libexec/mariadbd", "--no-defaults", "--user=root", "--datadir="+data, "--socket="+sock, fmt.Sprintf("--port=%d", port),
		"--bind-address="+ip, "--innodb-buffer-pool-size=16M", "--innodb-log-file-size=10M", "--performance-schema=0", "--skip-log-bin", "--pid-file="+dir+"/pid",
		"--ssl-cert="+dir+"/server.pem", "--ssl-key="+dir+"/server.key", "--ssl-ca="+dir+"/ca.pem", "--skip-name-resolve")
	log, _ := os.Create(filepath.Join(dir, "log"))
	server.Stdout, server.Stderr = log, log
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Process.Kill(); _ = server.Wait() }()
	const password = `zz"pa\ss#1'x`
	setup := fmt.Sprintf(`CREATE USER 'otono'@'%s' IDENTIFIED BY 'zz"pa\\ss#1\'x'; GRANT ALL PRIVILEGES ON *.* TO 'otono'@'%s' WITH GRANT OPTION; CREATE USER 'weak'@'%s' IDENTIFIED BY 'weak';`, ip, ip, ip)
	for i := 0; ; i++ {
		cmd := exec.Command("mariadb", "--no-defaults", "-uroot", "--socket="+sock)
		cmd.Stdin = strings.NewReader(setup)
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
	def := func(change map[string]any) map[string]any {
		p := map[string]any{"id": 7.0, "name": "zz db", "host": ip, "port": float64(port), "user": "otono", "password": password, "tls": true, "ca": ca}
		for k, v := range change {
			p[k] = v
		}
		return p
	}

	// The connection test.
	res, err := dbServerTest(map[string]any{"server": def(nil)})
	if err != nil || res["clientHost"] != ip || res["encrypted"] != true {
		t.Fatalf("test: %v %v", res, err)
	}
	otherCA := testCA(t, t.TempDir(), ip)
	for name, change := range map[string]map[string]any{
		"another CA": {"ca": otherCA}, "the system's CA list": {"ca": ""}, "a wrong password": {"password": "wrong"},
		"few rights": {"user": "weak", "password": "weak"}, "loopback": {"host": "127.0.0.1"},
	} {
		if res, err := dbServerTest(map[string]any{"server": def(change)}); err == nil {
			t.Errorf("%s accepted: %v", name, res)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
	if res, err := dbServerTest(map[string]any{"server": def(map[string]any{"tls": false, "ca": ""})}); err != nil || res["encrypted"] != false {
		t.Errorf("without TLS: %v %v", res, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dbServersDir, "*")); len(left) != 0 {
		t.Errorf("a test left files: %v", left)
	}

	sync := func(list ...any) error {
		res, err := dbServerSync(map[string]any{"servers": list, "default": 0.0, "databases": map[string]any{}})
		if err == nil && len(res["errors"].(map[string]string)) > 0 {
			err = fmt.Errorf("%v", res["errors"])
		}
		return err
	}
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	must("sync", sync(def(nil)))
	remote, err := serverOfID(7)
	must("server", err)
	canLogin := func(s *dbServer, user, pass, db string) bool {
		file := filepath.Join(t.TempDir(), "c")
		_ = os.WriteFile(file, []byte(s.conf(user, pass)), 0600)
		return exec.Command("mariadb", s.defaultsArg(file), db, "-e", "SELECT 1").Run() == nil
	}

	// Create, a second user made here and taken there, passwords, rename, repair, size.
	clean := func() { _ = dropDBUser("zzdbs_u2"); _ = dropDBUser("zzdbs_u1") }
	defer clean()
	create := map[string]any{"name": "zzdbs_one", "username": "zzdbs_u1", "password": "first-password-1", "serverId": 7.0}
	_, err = databaseCreate(create)
	must("create", err)
	_, err = databaseCreate(create) // the job ran again
	must("create again", err)
	if here, _ := localDB.hasDatabase("zzdbs_one"); here || !canLogin(remote, "zzdbs_u1", "first-password-1", "zzdbs_one") {
		t.Fatal("the database is not on the other server")
	}
	if _, err := remote.script("", "CREATE DATABASE zzdbs_foreign;"); err != nil {
		t.Fatal(err)
	}
	if _, err := databaseCreate(map[string]any{"name": "zzdbs_foreign", "username": "zzdbs_u9", "password": "first-password-1", "serverId": 7.0}); err == nil {
		t.Error("somebody else's database was taken over")
	}
	_, err = databaseUser(map[string]any{"action": "create", "username": "zzdbs_u2", "password": "second-password-2"})
	must("user", err)
	grant := map[string]any{"action": "grant", "username": "zzdbs_u2", "name": "zzdbs_one", "privileges": []any{"SELECT"}}
	_, err = databaseUser(grant)
	must("grant", err)
	if !canLogin(remote, "zzdbs_u2", "second-password-2", "zzdbs_one") {
		t.Error("the user did not come over with its password")
	}
	_, err = databasePassword(map[string]any{"name": "zzdbs_one", "username": "zzdbs_u2", "password": "third-password-3"})
	must("password", err)
	if !canLogin(remote, "zzdbs_u2", "third-password-3", "zzdbs_one") || !canLogin(localDB, "zzdbs_u2", "third-password-3", "") {
		t.Error("the password is not the same on both servers")
	}
	// A shared server: somebody else's user of this name is there.
	if _, err := remote.script("", "CREATE USER 'zzdbs_u3'@'"+ip+"' IDENTIFIED BY 'stranger-password'; CREATE DATABASE zzdbs_there;"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dropDBUser("zzdbs_u3") }()
	_, err = databaseUser(map[string]any{"action": "create", "username": "zzdbs_u3", "password": "own-password-33"})
	must("user 3", err)
	if _, err := databaseUser(map[string]any{"action": "grant", "username": "zzdbs_u3", "name": "zzdbs_one", "privileges": []any{"SELECT"}}); err == nil || !strings.Contains(err.Error(), "exists already") {
		t.Errorf("rights for a stranger's user: %v", err)
	}
	if err := runRestoreGrants("GRANT USAGE ON *.* TO `zzdbs_u3`@`localhost` IDENTIFIED BY PASSWORD '*0123456789ABCDEF0123456789ABCDEF01234567';\nGRANT SELECT ON `zzdbs\\_one`.* TO `zzdbs_u3`@`localhost`;\n"); err == nil {
		t.Error("a restore took over a stranger's user")
	}
	if canLogin(remote, "zzdbs_u3", "stranger-password", "zzdbs_one") || !canLogin(remote, "zzdbs_u3", "stranger-password", "") {
		t.Error("the stranger's user has rights here, or another password")
	}
	archive := t.TempDir()
	must("archive", os.WriteFile(filepath.Join(archive, "mysql.sql"), []byte("GRANT USAGE ON *.* TO 'zzdbs_u3'@'localhost' IDENTIFIED BY PASSWORD '*0123456789ABCDEF0123456789ABCDEF01234567';\nGRANT SELECT ON `zzdbs\\_one`.* TO 'zzdbs_u3'@'localhost';\n"), 0600))
	_, err = localDB.script("", "DROP USER 'zzdbs_u3'@'localhost';")
	must("drop user 3", err)
	if users, _, skipped := cpDatabaseUsers(archive, "zzdbs", []string{"zzdbs_one"}); len(users) != 0 || len(skipped) != 1 || !strings.Contains(skipped[0], "exists already on the server") {
		t.Errorf("a cPanel import and a stranger's user: %v %q", users, skipped)
	}
	if !canLogin(remote, "zzdbs_u3", "stranger-password", "") {
		t.Error("the import dropped the stranger's user")
	}
	// Rights of a user without a record (a lost list) are not reported as taken away.
	_, err = remote.script("", "GRANT SELECT ON `zzdbs\\_one`.* TO 'zzdbs_u3'@'"+ip+"';")
	must("rights", err)
	if _, err := databaseUser(map[string]any{"action": "grant", "username": "zzdbs_u3", "name": "zzdbs_one", "privileges": []any{}}); err == nil {
		t.Error("rights that stay were reported as taken away")
	}
	_, err = remote.script("", "DROP USER 'zzdbs_u3'@'"+ip+"';")
	must("drop the stranger", err)
	// The panel's list names a database that was dropped meanwhile, and one that is there.
	if _, err := dbServerSync(map[string]any{"servers": []any{def(nil)}, "databases": map[string]any{"zzdbs_dropped": 7.0, "zzdbs_there": 7.0}}); err != nil {
		t.Fatal(err)
	}
	if reg, _ := readDBRegistry(); reg.Databases["zzdbs_dropped"] != 0 || reg.Databases["zzdbs_there"] != 7 {
		t.Errorf("the registry after a sync: %v", reg.Databases)
	}
	must("forget", forgetDatabase("zzdbs_there"))
	must("import", importSQL(newCopyClock(), "zzdbs_one", "dump", strings.NewReader("CREATE TABLE a (id INT); INSERT INTO a VALUES (1),(2);\n")))
	_, err = remote.script("zzdbs_one", "CREATE VIEW v AS SELECT COUNT(*) AS n FROM a;")
	must("view", err)
	_, err = databaseRename(map[string]any{"name": "zzdbs_one", "newName": "zzdbs_two"})
	must("rename", err)
	_, err = databaseRename(map[string]any{"name": "zzdbs_one", "newName": "zzdbs_two"}) // again
	must("rename again", err)
	rows, err := remote.query("zzdbs_two", "SELECT n FROM v;")
	if err != nil || rows[0][0] != "2" || !canLogin(remote, "zzdbs_u2", "third-password-3", "zzdbs_two") {
		t.Errorf("after the rename: %v %v", rows, err)
	}
	if res, err := databaseRepair(map[string]any{"name": "zzdbs_two"}); err != nil || res["tables"] != 1 {
		t.Errorf("repair: %v %v", res, err)
	}
	if res, err := databaseStats(map[string]any{"databases": []any{map[string]any{"name": "zzdbs_two", "engine": "mariadb"}}}); err != nil || res["sizes"].(map[string]float64)["zzdbs_two"] <= 0 {
		t.Errorf("stats: %v %v", res, err)
	}
	if res, err := databaseUsers(map[string]any{"databases": []any{"zzdbs_two"}}); err != nil || len(res["grants"].(map[string]map[string][]string)) != 2 {
		t.Errorf("users: %v %v", res, err)
	}
	if res, err := detectDB(map[string]any{"databases": []any{"zzdbs_two"}}); err != nil || len(res["errors"].(map[string]string)) != 0 {
		t.Errorf("detect: %v %v", res, err)
	}

	// Backup and restore of the database and its users.
	// Without the view: the import user may not make one for another definer, on any server.
	_, err = remote.script("zzdbs_two", "DROP VIEW v;")
	must("drop view", err)
	parts := t.TempDir()
	must("dump", dumpDatabases(map[string]any{"databases": []any{"zzdbs_two"}}, parts))
	dumpGrants(map[string]any{"dbUsers": []any{"zzdbs_u1", "zzdbs_u2"}}, parts)
	grants, _ := os.ReadFile(filepath.Join(parts, "mysql.sql"))
	if strings.Contains(string(grants), ip) || strings.Count(string(grants), "`zzdbs\\_two`") != 2 {
		t.Errorf("grants in the backup:\n%s", regexp.MustCompile(`\*[0-9A-F]{40}`).ReplaceAllString(string(grants), "*"))
	}
	must("restore", importSQLFile(newCopyClock(), "zzdbs_two", filepath.Join(parts, "mysql", "zzdbs_two.sql")))
	_, err = remote.script("", "DROP USER 'zzdbs_u1'@'"+ip+"';")
	must("drop", err)
	must("restore grants", runRestoreGrants(string(grants)))
	if !canLogin(remote, "zzdbs_u1", "first-password-1", "zzdbs_two") {
		t.Error("the restored user cannot sign in")
	}

	// An installer's database goes to the default server.
	must("default", changeDBRegistry(func(reg *dbRegistry) error { reg.Default = 7; return nil }))
	app, appUser, appPass, err := createAppDatabase("zzdbs", "wp")
	must("app database", err)
	if s, _ := serverOf(app); s.id() != 7 || !canLogin(remote, appUser, appPass, app) {
		t.Error("the app's database is not on the default server")
	}

	// What comes with a site of its own stays here: its settings name localhost.
	defer dropNewDatabase("zzdbs_import", "")
	if created, skipped := createRestoreDatabases([]string{"zzdbs_import"}, nil); len(created) != 1 {
		t.Errorf("restore: %v", skipped)
	}
	if s, err := serverOf("zzdbs_import"); s != nil || err != nil || !databaseExists("zzdbs_import") {
		t.Errorf("an imported database is on %v (%v)", s, err)
	}
	if note := databasePlaceNote([]string{"zzdbs_import", "zzdbs_two"}, true); !strings.Contains(note, "made on this server") || !strings.Contains(note, "zzdbs_two on "+ip) {
		t.Errorf("note: %q", note)
	}
	// Also when new databases go here: the account may have had it on another server before.
	must("local default", changeDBRegistry(func(reg *dbRegistry) error { reg.Default = 0; return nil }))
	if note := databasePlaceNote([]string{"zzdbs_import"}, false); !strings.Contains(note, "made on this server") {
		t.Errorf("note with a local default: %q", note)
	}
	if note := databasePlaceNote([]string{"zzdbs_two"}, false); note != "" {
		t.Errorf("note for a database on its own server: %q", note)
	}
	dropNewDatabase("zzdbs_import", "")

	// PHP as WordPress connects: the flags wpDatabaseTLS sets.
	php := fmt.Sprintf(`$m=mysqli_init(); $ok=@mysqli_real_connect($m,getenv("H"),getenv("U"),getenv("P"),getenv("D"),%d,null,MYSQLI_CLIENT_SSL|MYSQLI_CLIENT_SSL_DONT_VERIFY_SERVER_CERT); echo $ok ? mysqli_fetch_row(mysqli_query($m,"SHOW STATUS LIKE 'Ssl_cipher'"))[1] : "failed ".mysqli_connect_error();`, port)
	cmd := exec.Command("php", "-r", php)
	cmd.Env = append(os.Environ(), "H="+ip, "U="+appUser, "P="+appPass, "D="+app)
	if out, _ := cmd.CombinedOutput(); len(out) == 0 || strings.Contains(string(out), "failed") {
		t.Errorf("PHP over TLS: %q", out)
	}
	dropAppDatabase(app)

	// The server stays while it holds a database; the list comes back after it was lost.
	if err := sync(); err == nil {
		t.Error("a server with databases was removed")
	}
	_ = os.Remove(dbRegistryFile())
	if _, err := databaseDelete(map[string]any{"name": "zzdbs_two", "username": "zzdbs_u1"}); err == nil {
		t.Error("deleted without knowing the server")
	}
	if _, err := dbServerSync(map[string]any{"servers": []any{def(nil)}, "databases": map[string]any{"zzdbs_two": 7.0}}); err != nil {
		t.Fatal(err)
	}
	if reg, _ := readDBRegistry(); len(reg.Users["zzdbs_u1"]) != 1 || len(reg.Users["zzdbs_u2"]) != 1 {
		t.Errorf("users after the loss: %v", reg.Users)
	}
	_, err = databaseDelete(map[string]any{"name": "zzdbs_two", "username": "zzdbs_u1"})
	must("delete", err)
	if there, _ := remote.hasDatabase("zzdbs_two"); there {
		t.Error("the database is still there")
	}
	if there, _ := remote.hasUser("zzdbs_u1"); there {
		t.Error("the user is still there")
	}
	clean()
	must("remove", sync())
	if left, _ := filepath.Glob(filepath.Join(dbServersDir, "*.cnf")); len(left) != 0 {
		t.Errorf("login files left: %v", left)
	}
}

func serverOfID(id int) (*dbServer, error) {
	reg, err := readDBRegistry()
	if err != nil {
		return nil, err
	}
	return reg.server(id)
}

func TestClientErrorHidesTheStatement(t *testing.T) {
	const dashes, why = "--------------\n", "ERROR 1064 (42000) at line 1: You have an error"
	for text, want := range map[string]string{
		why: why,
		dashes + "CREATE USER 'a'@'b' IDENTIFIED BY 'secret'\n" + dashes + "\n" + why + "\n":                why,
		"Warning: x\n" + dashes + "INSERT INTO t VALUES ('secret\n" + dashes + "')\n" + dashes + "\n" + why: "Warning: x\n" + why,
		dashes + "INSERT INTO t VALUES ('secret":                                                            "",
	} {
		if got := clientError(text); got != want {
			t.Errorf("%q became %q", text, got)
		}
	}
	if os.Getenv("OTONO_TEST_DBMOVE") == "" {
		return // the rest needs a MariaDB
	}
	if _, err := localDB.script("", "SELECT 'secret' FROM nowhere.nothing;"); err == nil || strings.Contains(err.Error(), "secret") || !strings.Contains(err.Error(), "ERROR") {
		t.Errorf("the client's error: %v", err)
	}
}
