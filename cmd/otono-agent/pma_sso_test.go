package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPMASSOExpired(t *testing.T) {
	now := time.Unix(0x67000000, 0) // lifetime one hour
	for _, c := range []struct {
		user string
		want bool
	}{
		{"otono_sso_66ffe000_0a1b2c3d", true},    // 2h16m old
		{"otono_sso_66fff800_0a1b2c3d", false},   // 34m old
		{"otono_sso_66ffe000_0a1b2c3", false},    // not a name pmaSSO makes
		{"otono_sso_66ffe000_zzzzzzzz", false},   // not hex
		{"otono_sso_66ffe000_0a1b2c3d_x", false}, // extra part
		{"mau_sso_66ffe000_0a1b2c3d", false},
		{"root", false},
	} {
		if got := pmaSSOExpired(c.user, now); got != c.want {
			t.Errorf("pmaSSOExpired(%q) = %v, want %v", c.user, got, c.want)
		}
	}
}

func TestPMAWithBlock(t *testing.T) {
	base := "<?php\n$cfg['Servers'][$i]['auth_type'] = 'cookie';\n"
	once, _ := pmaWithBlock(base)
	if !strings.HasSuffix(once, pmaConfigBlock) || !strings.HasPrefix(once, base) {
		t.Fatalf("block not appended:\n%s", once)
	}
	if again, _ := pmaWithBlock(once); again != once {
		t.Fatalf("not idempotent:\n%s", again)
	}
	closed, _ := pmaWithBlock(base + "?>\n")
	if !strings.HasSuffix(closed, pmaConfigBlock+"?>\n") {
		t.Fatalf("block not before ?>:\n%s", closed)
	}
	if again, _ := pmaWithBlock(closed); strings.Count(again, pmaBlockStart) != 1 {
		t.Fatal("block doubled")
	}
	if _, ok := pmaWithBlock(base + pmaBlockStart + "\n$x = 1;\n"); ok {
		t.Fatal("a block without its end marker was rewritten")
	}
}

// TestDatabaseRights: FILE reads and writes files of the server, and the other server-wide rights open
// every database. Neither a customer's database user nor their phpMyAdmin may ever get one.
func TestDatabaseRights(t *testing.T) {
	rights := strings.Split(pmaAccountRights, ", ")
	for _, p := range dbPrivileges {
		rights = append(rights, p.name)
	}
	perDatabase := map[string]bool{}
	for _, name := range strings.Split("SELECT,INSERT,UPDATE,DELETE,CREATE,DROP,INDEX,ALTER,REFERENCES,CREATE TEMPORARY TABLES,LOCK TABLES,CREATE VIEW,SHOW VIEW,CREATE ROUTINE,ALTER ROUTINE,EXECUTE,EVENT,TRIGGER", ",") {
		perDatabase[name] = true
	}
	for _, right := range rights {
		if !perDatabase[right] {
			t.Errorf("%s is not a right on one database", right)
		}
	}
	if strings.Contains(grantDB("zz_one"), "*.*") {
		t.Error("a database user gets rights on the whole server")
	}
}

// TestPMASSOEnd: only the caller's own sign-on user is dropped, and only a name pmaSSO makes.
func TestPMASSOEnd(t *testing.T) {
	dir := t.TempDir()
	old, oldServers := pmaSSOOwners, dbServersDir
	pmaSSOOwners, dbServersDir = dir, filepath.Join(dir, "servers")
	defer func() { pmaSSOOwners, dbServersDir = old, oldServers }()
	if err := writeDBRegistry(dbRegistry{Servers: []dbServer{{ID: 7, Name: "remote", Host: "192.0.2.7", Port: 3306, ClientHost: "192.0.2.1"}}}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "sql")
	if err := os.WriteFile(filepath.Join(dir, "mariadb"), []byte("#!/bin/sh\nread -r sql\necho \"$1 $sql\" >> "+out+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	for owner, user := range map[string]string{"u1": "otono_sso_66ffe000_0a1b2c3d 0", "u4": "otono_sso_66ffe000_22222222 7", "u2": "otono_sso_66ffe000_11111111", "u3": "root", "u5": "otono_sso_66ffe000_33333333 9"} {
		if err := os.WriteFile(filepath.Join(dir, owner), []byte(user+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, owner := range []string{"u1", "u1", "u3", "u5", "u9", "u4"} { // a second time, a server that is gone and nobody's: no error
		if _, err := pmaSSOEnd(map[string]any{"owner": owner}); err != nil {
			t.Errorf("%s: %v", owner, err)
		}
	}
	if _, err := pmaSSOEnd(map[string]any{"owner": "../u2"}); err == nil {
		t.Error("a path as owner is accepted")
	}
	want := "-uroot DROP USER IF EXISTS 'otono_sso_66ffe000_0a1b2c3d'@'localhost'; KILL USER 'otono_sso_66ffe000_0a1b2c3d'@'localhost';\n" +
		"--defaults-file=" + filepath.Join(dbServersDir, "7.cnf") + " DROP USER IF EXISTS 'otono_sso_66ffe000_22222222'@'192.0.2.1'; KILL USER 'otono_sso_66ffe000_22222222'@'192.0.2.1';\n"
	if sql, _ := os.ReadFile(out); string(sql) != want {
		t.Errorf("sent to mariadb: %q", sql)
	}
	// A failed drop is reported, and the owner file stays for the next try.
	if err := os.WriteFile(filepath.Join(dir, "mariadb"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := pmaSSOEnd(map[string]any{"owner": "u2"}); err == nil || !fileExists(filepath.Join(dir, "u2")) {
		t.Errorf("failed drop: error %v, owner file kept %v", err, fileExists(filepath.Join(dir, "u2")))
	}
	// The next sign-on does not make the panel forget it; one on a server that was removed is gone.
	gone, next := "otono_sso_66ffe000_33333333", "otono_sso_66ffe000_44444444"
	if err := pmaSSORemember(filepath.Join(dir, "u2"), gone, 9); err != nil {
		t.Fatal(err)
	}
	_ = pmaSSODropLast(filepath.Join(dir, "u2"))
	if err := pmaSSORemember(filepath.Join(dir, "u2"), next, 7); err != nil {
		t.Fatal(err)
	}
	if kept, _ := os.ReadFile(filepath.Join(dir, "u2")); string(kept) != "otono_sso_66ffe000_11111111\n"+next+" 7\n" {
		t.Errorf("owner file: %q", kept)
	}
	if err := os.WriteFile(filepath.Join(dir, "mariadb"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := pmaSSOEnd(map[string]any{"owner": "u2"}); err != nil || fileExists(filepath.Join(dir, "u2")) {
		t.Errorf("both dropped: %v", err)
	}
}
