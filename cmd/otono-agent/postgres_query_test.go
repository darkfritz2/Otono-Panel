package main

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestPostgresAccountRole(t *testing.T) {
	old := pgAdmin
	defer func() { pgAdmin = old }()
	role, sent := "", ""
	pgAdmin = func(sql string) (string, error) {
		switch {
		case strings.HasPrefix(sql, "BEGIN;"):
			sent = sql
			return "", nil
		case strings.Contains(sql, "FROM pg_database d"):
			return "zz_acc_shop zz_acc_shop false\nzz_acc_moved someone_else false\nzz_acc_super zz_acc_super true", nil
		case strings.Contains(sql, "shobj_description"):
			return role, nil
		}
		t.Errorf("unexpected: %s", sql)
		return "", nil
	}
	owners := map[string]string{"zz_acc_shop": "zz_acc_shop", "zz_acc_moved": "zz_acc_moved", "zz_acc_super": "zz_acc_super"}
	if err := pgAccountRole("zz_acc", "zz_acc_shop", owners, []string{"zz_acc_shop", "zz_other", "x'; DROP"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sent, `CREATE ROLE "zz_acc" LOGIN`) || !strings.Contains(sent, `GRANT "zz_acc_shop" TO "zz_acc";`) || !strings.Contains(sent, "REVOKE CONNECT ON DATABASE") {
		t.Error(sent)
	}
	if !strings.Contains(sent, "datname IN ('zz_acc_shop','zz_acc_shop','zz_other') AND (datacl") {
		t.Errorf("CONNECT is taken from more than the panel's databases: %s", sent)
	}
	// Other accounts' roles lose the database, and their sessions end after the commit.
	if !strings.Contains(sent, `g.rolname IN ('zz_acc_shop') AND u.rolname<>'zz_acc'`) || strings.Index(sent, "pg_terminate_backend") < strings.Index(sent, "COMMIT;") {
		t.Errorf("other roles: %s", sent)
	}
	if strings.Contains(sent, `GRANT "zz_acc_moved"`) || strings.Contains(sent, `GRANT "zz_acc_super"`) || strings.Contains(sent, "someone_else") {
		t.Errorf("rights on a database that is not the account's: %s", sent)
	}
	for _, db := range []string{"zz_acc_moved", "zz_acc_super", "zz_acc_gone"} {
		if pgAccountRole("zz_acc", db, owners, []string{"zz_acc_shop", "zz_other", "x'; DROP"}) == nil {
			t.Errorf("%s opened", db)
		}
	}
	role, sent = pgRoleComment+"|false", ""
	if err := pgAccountRole("zz_acc", "zz_acc_shop", owners, []string{"zz_acc_shop", "zz_other", "x'; DROP"}); err != nil || strings.Contains(sent, "CREATE ROLE") {
		t.Errorf("second time: %v %s", err, sent)
	}
	for _, other := range []string{"|false", pgRoleComment + "|true"} {
		if role = other; pgAccountRole("zz_acc", "zz_acc_shop", owners, []string{"zz_acc_shop", "zz_other", "x'; DROP"}) == nil {
			t.Errorf("took over the role %q", other)
		}
	}
	if pgAccountRole("postgres", "zz_acc_shop", owners, []string{"zz_acc_shop", "zz_other", "x'; DROP"}) == nil || pgAccountRole("pg_monitor", "zz_acc_shop", owners, []string{"zz_acc_shop", "zz_other", "x'; DROP"}) == nil {
		t.Error("a system role accepted")
	}
}

func TestPostgresAnswer(t *testing.T) {
	columns, rows, more := pgTable("id,note\n1,\"a,\"\"b\"\"\nc\"\n2,NULL\n")
	if len(columns) != 2 || len(rows) != 2 || rows[0][1] != "a,\"b\"\nc" || more {
		t.Errorf("%v %q %v", columns, rows, more)
	}
	if _, rows, more = pgTable("n\n" + strings.Repeat("1\n", pgMaxRows+1)); len(rows) != pgMaxRows || !more {
		t.Errorf("%d rows, more %v", len(rows), more)
	}
	if got := pgMessage("psql:<stdin>:2: ERROR:  relation \"x\" does not exist\nLINE 1: SELECT * FROM x\n"); !strings.HasPrefix(got, "ERROR:  relation") {
		t.Error(got)
	}
	// psql must never read the customer's text itself: -c and -f of it would run \! and \copy.
	src, err := os.ReadFile("postgres_query.go")
	if err != nil {
		t.Skip("no sources next to the test")
	}
	if !strings.Contains(string(src), `"-f", "-")`) || strings.Contains(string(src), `"-c", sql`) {
		t.Error("the query does not go through pgQueryScript")
	}
}

// bob's database "x" has the name of the role of the account bob_x: CREATE ROLE fails, and neither
// a new password nor the removal of the row may reach that role.
func TestPostgresKeepsOtherRoles(t *testing.T) {
	old := pgAdmin
	defer func() { pgAdmin = old }()
	owner, left, sent := "", "", []string{}
	pgAdmin = func(sql string) (string, error) {
		if strings.HasPrefix(sql, "SELECT 1 FROM pg_roles") {
			return left, nil
		}
		if strings.Contains(sql, "FROM pg_database d") {
			return owner, nil
		}
		sent = append(sent, sql)
		if strings.Contains(sql, "CREATE ROLE") {
			return `ERROR:  role "zzbob_x" already exists`, errors.New("exit status 3")
		}
		return "", nil
	}
	db := map[string]any{"name": "zzbob_x", "username": "zzbob_x", "password": "zz-password-123", "engine": "postgres"}
	if _, err := databaseCreate(db); err == nil || len(sent) != 1 {
		t.Errorf("create: %v %q", err, sent)
	}
	sent = nil
	if _, err := databasePassword(db); err == nil || len(sent) != 0 {
		t.Errorf("password without a database: %v %q", err, sent)
	}
	if _, err := databaseDelete(db); err != nil || len(sent) != 0 {
		t.Errorf("delete without a database: %v %q", err, sent)
	}
	for _, owner = range []string{"somebody false", "zzbob_x true"} {
		_, err := databasePassword(db)
		_, err2 := databaseDelete(db)
		if err == nil || err2 == nil || len(sent) != 0 {
			t.Errorf("owner %q: %v %v %q", owner, err, err2, sent)
		}
	}
	owner = "zzbob_x false"
	if _, err := databasePassword(db); err != nil || len(sent) != 1 || !strings.HasPrefix(sent[0], `ALTER ROLE "zzbob_x"`) {
		t.Errorf("own password: %v %q", err, sent)
	}
	sent = nil
	if _, err := databaseDelete(db); err != nil || len(sent) != 1 || !strings.Contains(sent[0], `DROP ROLE "zzbob_x"`) {
		t.Errorf("own database: %v %q", err, sent)
	}
	// The database went, its user did not: the next try finishes it.
	owner, left, sent = "", "1", nil
	if _, err := databaseDelete(db); err != nil || len(sent) != 1 || sent[0] != `DROP ROLE "zzbob_x";` {
		t.Errorf("left over user: %v %q", err, sent)
	}
	// A role made just before its database failed goes again.
	pgAdmin = func(sql string) (string, error) {
		sent = append(sent, sql)
		if strings.HasPrefix(sql, "CREATE DATABASE") {
			return "ERROR:  disk full", errors.New("exit status 3")
		}
		return "", nil
	}
	sent = nil
	if _, err := databaseCreate(db); err == nil || len(sent) != 3 || !strings.HasPrefix(sent[2], "DROP ROLE") {
		t.Errorf("half made: %v %q", err, sent)
	}
}

// The account "templateshop" is a customer like any other, and what databaseCreate refuses can
// still be deleted from the panel.
func TestPostgresNames(t *testing.T) {
	old := pgAdmin
	defer func() { pgAdmin = old }()
	owner, sent := "", ""
	pgAdmin = func(sql string) (string, error) {
		if strings.Contains(sql, "FROM pg_database d") && !strings.HasPrefix(sql, "SELECT 1") {
			return owner, nil
		}
		sent += sql
		return "", nil
	}
	db := func(name string) map[string]any {
		return map[string]any{"name": name, "username": name, "password": "zz-password-123", "engine": "postgres"}
	}
	for _, name := range []string{"templateshop_db", "pg_old"} {
		owner, sent = name+" false", ""
		if _, err := databasePassword(db(name)); err != nil || !strings.Contains(sent, `ALTER ROLE "`+name+`"`) {
			t.Errorf("password of %s: %v %s", name, err, sent)
		}
		if _, err := databaseDelete(db(name)); err != nil || !strings.Contains(sent, `DROP DATABASE "`+name+`"`) {
			t.Errorf("delete %s: %v %s", name, err, sent)
		}
		if _, err := postgresRelease(map[string]any{"username": "templateshop", "databases": []any{db(name)}}); err != nil {
			t.Errorf("release %s: %v", name, err)
		}
	}
	if _, err := databaseCreate(db("templateshop_db")); err != nil {
		t.Errorf("create: %v", err)
	}
	for _, name := range []string{"postgres", "template0", "template1", "pg_new", "a" + strings.Repeat("b", 63)} {
		sent, owner = "", ""
		if _, err := databaseCreate(db(name)); err == nil || sent != "" {
			t.Errorf("%s created: %s", name, sent)
		}
		if _, err := databaseDelete(db(name)); err != nil || strings.Contains(sent, "DROP") {
			t.Errorf("the refused %s cannot be removed, or was dropped: %v %s", name, err, sent)
		}
		if _, err := databasePassword(db(name)); err == nil {
			t.Errorf("password of %s", name)
		}
	}
}

func TestPostgresRelease(t *testing.T) {
	old := pgAdmin
	defer func() { pgAdmin = old }()
	sent := ""
	pgAdmin = func(sql string) (string, error) { sent = sql; return "", nil }
	moved := []any{map[string]any{"name": "zzold_shop", "username": "zzold_shop"}}
	if _, err := postgresRelease(map[string]any{"username": "zznew", "databases": moved}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"REVOKE %I FROM %I", "g.rolname IN ('zzold_shop')", "REVOKE ALL ON DATABASE", "u.rolname<>'zznew'", "REVOKE CONNECT ON DATABASE", "datname IN ('zzold_shop')", "COMMIT;\nSELECT pg_terminate_backend"} {
		if !strings.Contains(sent, want) {
			t.Errorf("%q is missing: %s", want, sent)
		}
	}
	if _, err := postgresRelease(map[string]any{"username": "zznew", "databases": []any{map[string]any{"name": "a'b", "username": "zz_a"}}}); err == nil {
		t.Error("a name with a quote accepted")
	}
}

// psql was cut off at the time limit: its query goes on in the server until the agent ends it.
func TestPostgresTimeoutEndsTheBackend(t *testing.T) {
	oldAdmin, oldUser := pgAdmin, pgAsUser
	defer func() { pgAdmin, pgAsUser = oldAdmin, oldUser }()
	sent := ""
	pgAdmin = func(sql string) (string, error) { sent += sql; return "", nil }
	pgAsUser = func(string, string, []string, ...string) (string, string, error) {
		return "", "OTONO_BACKEND 4711\n", errRunTimeout
	}
	if _, err := pgRunQuery("zz_acc", "/home/zz_acc", "zz_acc_shop", "SELECT pg_sleep(99)"); err == nil || !strings.Contains(err.Error(), "took too long") {
		t.Errorf("answer: %v", err)
	}
	if !strings.Contains(sent, "pg_terminate_backend(pid)") || !strings.Contains(sent, "pid=4711 AND usename='zz_acc'") {
		t.Errorf("sent: %q", sent)
	}
}

func TestPostgresBackend(t *testing.T) {
	rest, pid := pgBackend("OTONO_BACKEND 4711\nNOTICE:  OTONO_BACKEND 1\n")
	if pid != 4711 || rest != "NOTICE:  OTONO_BACKEND 1\n" {
		t.Errorf("%d %q", pid, rest)
	}
	if rest, pid = pgBackend("psql: error: no server\n"); pid != 0 || rest != "psql: error: no server\n" {
		t.Errorf("%d %q", pid, rest)
	}
}
