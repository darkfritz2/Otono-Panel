package main

import (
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
		case strings.Contains(sql, "FROM pg_database d"):
			return "zz_acc_shop zz_acc_shop false\nzz_acc_moved someone_else false\nzz_acc_super zz_acc_super true", nil
		case strings.Contains(sql, "shobj_description"):
			return role, nil
		}
		sent = sql
		return "", nil
	}
	owners := map[string]string{"zz_acc_shop": "zz_acc_shop", "zz_acc_moved": "zz_acc_moved", "zz_acc_super": "zz_acc_super"}
	if err := pgAccountRole("zz_acc", "zz_acc_shop", owners); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sent, `CREATE ROLE "zz_acc" LOGIN`) || !strings.Contains(sent, `GRANT "zz_acc_shop" TO "zz_acc";`) || !strings.Contains(sent, "REVOKE CONNECT ON DATABASE") {
		t.Error(sent)
	}
	if strings.Contains(sent, `GRANT "zz_acc_moved"`) || strings.Contains(sent, `GRANT "zz_acc_super"`) || strings.Contains(sent, "someone_else") {
		t.Errorf("rights on a database that is not the account's: %s", sent)
	}
	for _, db := range []string{"zz_acc_moved", "zz_acc_super", "zz_acc_gone"} {
		if pgAccountRole("zz_acc", db, owners) == nil {
			t.Errorf("%s opened", db)
		}
	}
	role, sent = pgRoleComment+"|false", ""
	if err := pgAccountRole("zz_acc", "zz_acc_shop", owners); err != nil || strings.Contains(sent, "CREATE ROLE") {
		t.Errorf("second time: %v %s", err, sent)
	}
	for _, other := range []string{"|false", pgRoleComment + "|true"} {
		if role = other; pgAccountRole("zz_acc", "zz_acc_shop", owners) == nil {
			t.Errorf("took over the role %q", other)
		}
	}
	if pgAccountRole("postgres", "zz_acc_shop", owners) == nil || pgAccountRole("pg_monitor", "zz_acc_shop", owners) == nil {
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
