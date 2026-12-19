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
	testRegistry(t)
	dir := t.TempDir()
	old := pmaSSOOwners
	pmaSSOOwners = dir
	defer func() { pmaSSOOwners = old }()
	out := filepath.Join(dir, "sql")
	if err := os.WriteFile(filepath.Join(dir, "mariadb"), []byte("#!/bin/sh\nread -r sql; echo \"$sql\" >> "+out+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	for owner, user := range map[string]string{"u1": "otono_sso_66ffe000_0a1b2c3d", "u2": "otono_sso_66ffe000_11111111", "u3": "root", "u4": "otono_sso_66ffe000_22222222 9"} {
		if err := os.WriteFile(filepath.Join(dir, owner), []byte(user+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, owner := range []string{"u1", "u1", "u3", "u4", "u9"} { // a second time, a server that is gone and nobody's: no error
		if _, err := pmaSSOEnd(map[string]any{"owner": owner}); err != nil {
			t.Errorf("%s: %v", owner, err)
		}
	}
	if _, err := pmaSSOEnd(map[string]any{"owner": "../u2"}); err == nil {
		t.Error("a path as owner is accepted")
	}
	if sql, _ := os.ReadFile(out); string(sql) != "DROP USER IF EXISTS 'otono_sso_66ffe000_0a1b2c3d'@'localhost'; KILL USER 'otono_sso_66ffe000_0a1b2c3d'@'localhost';\n" {
		t.Errorf("sent to mysql: %q", sql)
	}
}
