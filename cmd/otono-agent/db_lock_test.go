package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestDatabaseLockLive locks throwaway users (zz_lock_*) of the local MariaDB: OTONO_LOCK_LIVE=1.
func TestDatabaseLockLive(t *testing.T) {
	if os.Getenv("OTONO_LOCK_LIVE") == "" {
		t.Skip("OTONO_LOCK_LIVE not set")
	}
	testRegistry(t)
	old := dbLockDir
	dbLockDir = t.TempDir()
	defer func() { dbLockDir = old }()
	sql := func(script string) string {
		t.Helper()
		out, err := localDB.script("", script)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	const password = "zz-throwaway-1234"
	drop := "DROP USER IF EXISTS 'zz_lock_a'@'localhost','zz_lock_c'@'127.0.0.%','zz_lock_b'@'localhost';"
	defer sql(drop)
	sql(drop + "CREATE USER 'zz_lock_a'@'localhost' IDENTIFIED BY '" + password + "','zz_lock_c'@'127.0.0.%' IDENTIFIED BY '" + password +
		"','zz_lock_b'@'localhost' IDENTIFIED BY '" + password + "'; ALTER USER 'zz_lock_b'@'localhost' ACCOUNT LOCK;")
	client := func(user, query string, more ...string) *exec.Cmd {
		cmd := exec.Command("mariadb", append([]string{"--no-defaults", "-u" + user, "-N", "-e", query}, more...)...)
		cmd.Env = append(os.Environ(), "MYSQL_PWD="+password)
		return cmd
	}
	if out, err := client("zz_lock_a", "SELECT 1").CombinedOutput(); err != nil {
		t.Fatalf("before the lock: %s", out)
	}
	open := client("zz_lock_c", "SELECT SLEEP(60)", "-h127.0.0.1") // a user of @127.0.0.%, whose client is called localhost
	if err := open.Start(); err != nil {
		t.Fatal(err)
	}
	running := false
	for range 100 {
		if running = sql("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER='zz_lock_c' AND INFO LIKE '%SLEEP(60)%';") == "1"; running {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !running {
		t.Fatal("the connection to end was never open")
	}
	run := func(action string, users ...any) error {
		_, err := databaseLock(map[string]any{"account": "a7", "action": action, "users": users})
		return err
	}
	for range 2 { // again changes nothing
		if err := run("lock", "zz_lock_a", "zz_lock_b", "zz_lock_c", "zz_lock_none"); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := client("zz_lock_a", "SELECT 1").CombinedOutput(); err == nil || !strings.Contains(string(out), "locked") {
		t.Errorf("a locked user signs in: %v %s", err, out)
	}
	if err := open.Wait(); err == nil {
		t.Error("the open connection went on")
	}
	// A new password does not open it.
	if _, err := databaseUser(map[string]any{"action": "password", "username": "zz_lock_a", "password": password}); err != nil {
		t.Fatal(err)
	}
	if client("zz_lock_a", "SELECT 1").Run() == nil {
		t.Error("a new password opens a locked user")
	}
	if err := run("unlock"); err != nil {
		t.Fatal(err)
	}
	if out, err := client("zz_lock_a", "SELECT 1").CombinedOutput(); err != nil {
		t.Errorf("after the unlock: %s", out)
	}
	// A second time: MariaDB keeps "account_locked": false after an unlock.
	if err := run("lock", "zz_lock_a"); err != nil || client("zz_lock_a", "SELECT 1").Run() == nil {
		t.Errorf("the second lock: %v, or the user signs in", err)
	}
	if err := run("unlock"); err != nil {
		t.Fatal(err)
	}
	const locked = "SELECT GROUP_CONCAT(User,'@',Host ORDER BY User,Host) FROM mysql.global_priv WHERE User LIKE 'zz\\_lock\\_%' AND JSON_VALUE(Priv,'$.account_locked')=1;"
	if got := sql(locked); got != "zz_lock_b@localhost" {
		t.Errorf("locked afterwards: %q, want only the one that was locked before", got)
	}
	if left, _ := os.ReadDir(dbLockDir); len(left) != 0 {
		t.Errorf("the record stays: %v", left)
	}
}

// TestDatabaseLockRoles: PostgreSQL through a stand-in; what cannot be opened is kept for the next try.
func TestDatabaseLockRoles(t *testing.T) {
	testRegistry(t)
	oldDir, oldAdmin := dbLockDir, pgAdmin
	dbLockDir = t.TempDir()
	defer func() { dbLockDir, pgAdmin = oldDir, oldAdmin }()
	login := map[string]bool{"zz_one": true, "zz_two": false, "templateshop_db": true}
	down := false
	named := regexp.MustCompile(`["'](zz_[a-z]+|templateshop_db)["']`)
	pgAdmin = func(sql string) (string, error) {
		if down {
			return "down", errors.New("down")
		}
		role := named.FindStringSubmatch(sql)[1]
		_, there := login[role]
		switch {
		case strings.Contains(sql, "NOLOGIN"):
			if !there {
				return "no role", errors.New("no role")
			}
			login[role] = false
		case strings.Contains(sql, "LOGIN;"):
			login[role] = true
		case there && (login[role] || !strings.Contains(sql, "rolcanlogin")):
			return "1", nil
		}
		return "", nil
	}
	run := func(action string) error {
		_, err := databaseLock(map[string]any{"account": "a8", "action": action, "roles": []any{"zz_one", "zz_two", "zz_gone", "templateshop_db"}})
		return err
	}
	if err := run("lock"); err != nil || login["zz_one"] || login["templateshop_db"] {
		t.Fatalf("lock: %v %v", err, login)
	}
	down = true
	if run("unlock") == nil {
		t.Error("no error while the server is down")
	}
	down = false
	if err := run("unlock"); err != nil || !login["zz_one"] || login["zz_two"] || !login["templateshop_db"] {
		t.Errorf("unlock: %v %v", err, login)
	}
	if err := run("lock"); err != nil {
		t.Fatal(err)
	}
	if err := run("forget"); err != nil || fileExists(filepath.Join(dbLockDir, "a8.json")) {
		t.Errorf("forget: %v", err)
	}
}

func TestDatabaseLockRefuses(t *testing.T) {
	testRegistry(t)
	old := dbLockDir
	dbLockDir = t.TempDir()
	defer func() { dbLockDir = old }()
	for _, p := range []map[string]any{
		{"account": "../a1", "action": "lock"},
		{"account": "a1", "action": "drop"},
		{"account": "a1", "action": "lock", "users": []any{"root"}},
		{"account": "a1", "action": "lock", "users": []any{"roundcube"}},
		{"account": "a1", "action": "lock", "users": []any{"x' OR '1"}},
		{"account": "a1", "action": "lock", "roles": []any{"postgres"}},
	} {
		if _, err := databaseLock(p); err == nil {
			t.Errorf("accepted: %v", p)
		}
	}
	if err := os.WriteFile(filepath.Join(dbLockDir, "a1.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := databaseLock(map[string]any{"account": "a1", "action": "unlock"}); err == nil {
		t.Error("a damaged record was taken for an empty one")
	}
}

// TestDatabaseLockOtherServer: there the hosts of the panel are locked, and nobody else's.
func TestDatabaseLockOtherServer(t *testing.T) {
	oldServers, oldLocks := dbServersDir, dbLockDir
	dir := t.TempDir()
	dbServersDir, dbLockDir = filepath.Join(dir, "servers"), filepath.Join(dir, "locks")
	defer func() { dbServersDir, dbLockDir = oldServers, oldLocks }()
	if err := writeDBRegistry(dbRegistry{Servers: []dbServer{{ID: 7, Name: "other", Host: "192.0.2.7", Port: 3306, ClientHost: "192.0.2.1"}},
		Users: map[string][]int{"zz_user": {7}}}); err != nil {
		t.Fatal(err)
	}
	// The local server has no such user; the other one has it for four hosts.
	script := `#!/bin/sh
read -r sql
case "$1 $sql" in
-uroot*) exit 0;;
*SELECT*) printf '192.0.2.1\t0\n203.0.113.5\t0\n10.0.0.%%\t0\n198.51.100.9\t0\noffice.example.com\t0\n';;
*) echo "$sql" >> ` + filepath.Join(dir, "sql") + `;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "mariadb"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if _, err := databaseLock(map[string]any{"account": "a7", "action": "lock", "users": []any{"zz_user"}, "hosts": []any{"203.0.113.5", "10.0.0.%", "Office.example.com"}}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "sql"))
	want := "ALTER USER 'zz_user'@'192.0.2.1' ACCOUNT LOCK;\nALTER USER 'zz_user'@'203.0.113.5' ACCOUNT LOCK;\nALTER USER 'zz_user'@'10.0.0.%' ACCOUNT LOCK;\nALTER USER 'zz_user'@'office.example.com' ACCOUNT LOCK;\n" +
		"KILL USER 'zz_user'@'192.0.2.1'; KILL USER 'zz_user'@'203.0.113.5'; KILL USER 'zz_user'@'office.example.com';\n"
	if string(raw) != want {
		t.Errorf("sent: %s", raw)
	}
}
