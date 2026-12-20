package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHideSecrets(t *testing.T) {
	for query, keep := range map[string]string{
		"CREATE USER 'bob'@'%' IDENTIFIED BY 'hunter2'":                 "CREATE USER ",
		"create user bob identified by \"hunter2\"":                     "create user bob identified by ",
		"ALTER USER bob IDENTIFIED BY 'hun\\'hunter2'":                  "ALTER USER bob IDENTIFIED BY ",
		"SET PASSWORD FOR bob = PASSWORD('hunter2')":                    "SET PASSWORD FOR bob = PASSWORD(",
		"SET PASSWORD = 'hunter2 cut off in the mid":                    "SET PASSWORD = ",
		"ALTER ROLE bob PASSWORD $x$hunter2$x$":                         "ALTER ROLE bob PASSWORD ",
		"/* it's */ ALTER USER bob IDENTIFIED BY 'hunter2'":             "/* it",
		"UPDATE wp_users SET user_pass='hunter2' WHERE ID=1":            "UPDATE wp_users SET user_pass=",
		"UPDATE u SET pwd=0x68756e74657232":                             "UPDATE u SET pwd=",
		"CHANGE MASTER TO MASTER_HOST='db', MASTER_PASSWORD='hunter2'":  "CHANGE MASTER TO MASTER_HOST=",
		"SELECT 1 FROM p WHERE post_password='' AND password='hunter2'": "SELECT 1 FROM p WHERE post_password=",
	} {
		if got := hideSecrets(query); strings.Contains(got, "hunter2") || strings.Contains(got, "68756e") || !strings.HasPrefix(got, keep+"… (hidden") {
			t.Errorf("%s\nbecomes %s", query, got)
		}
	}
	for _, query := range []string{"SELECT * FROM wp_posts WHERE post_password = '' AND post_status = 'publish'", "SELECT password FROM users", "", "SELECT 'é'"} {
		if got := hideSecrets(query); got != query {
			t.Errorf("%s became %s", query, got)
		}
	}
	// Hidden before it is shortened, and the panel's own never shown.
	long := dbThread{Engine: "mariadb", User: "zz_a", Query: strings.Repeat("é", 400)}
	if long.text("otono", dbThreadShown); !long.Cut || long.Query != strings.Repeat("é", dbThreadShown) {
		t.Errorf("shortened to %d, cut %v", len(long.Query), long.Cut)
	}
	if own := (dbThread{Engine: "mariadb", User: "otono", Query: "UPDATE sessions SET x=1"}); true {
		if own.text("otono", dbThreadShown); own.Query != "" {
			t.Error("the panel's own query is shown")
		}
	}
}

// fakeQueries answers every SELECT with these rows (id, user, database, command) and records what
// else is sent, on whatever server.
func fakeQueries(t *testing.T, rows ...string) (sent func() string) {
	t.Helper()
	dir, text := t.TempDir(), ""
	for _, row := range rows {
		f := strings.Split(row, " ")
		text += fmt.Sprintf("%s\t%s\tlocalhost\t%s\t%s\t9\t\t1\t2\t7%s\t0\tSELECT 1\n", f[0], f[1], strings.TrimPrefix(f[2], "-"), f[3], f[0])
	}
	if err := os.WriteFile(filepath.Join(dir, "rows"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nread -r sql\necho \"$1 $sql\" >> " + dir + "/all\ncase \"$sql\" in SELECT*) while IFS= read -r l; do printf '%s\\n' \"$l\"; done < " + dir + "/rows;; *) echo \"$1 $sql\" >> " + dir + "/sql;; esac\n"
	if err := os.WriteFile(filepath.Join(dir, "mariadb"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return func() string { raw, _ := os.ReadFile(filepath.Join(dir, "sql")); return string(raw) }
}

func queryAccounts(own bool) map[string]any {
	accounts := []any{map[string]any{"id": 5.0, "users": []any{"zz_a", "x' OR '1"}, "databases": []any{"zz_db", "zz_far"}, "roles": []any{"zz_r"}, "owners": []any{"u1", "../u2"}}}
	if !own {
		accounts = append(accounts, map[string]any{"id": 6.0, "users": []any{"zz_b"}, "databases": []any{"zz_dbb"}})
	}
	return map[string]any{"own": own, "panelUser": "otono", "accounts": accounts}
}

func stopRequest(own bool, server int, id, user, action string) map[string]any {
	p := queryAccounts(own)
	p["engine"], p["server"], p["id"], p["queryId"], p["user"], p["action"] = "mariadb", float64(server), id, "7"+id, user, action
	return p
}

func TestQueryStopOwnershipAndRefusals(t *testing.T) {
	testRegistry(t)
	old := pmaSSOOwners
	pmaSSOOwners = t.TempDir()
	defer func() { pmaSSOOwners = old }()
	const sso, adminSSO = "otono_sso_66ffe000_0a1b2c3d", "otono_sso_66ffe000_22222222"
	for owner, user := range map[string]string{"u1": sso, "u2": adminSSO} {
		if err := os.WriteFile(filepath.Join(pmaSSOOwners, owner), []byte(user+" 0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeDBRegistry(dbRegistry{Servers: []dbServer{{ID: 3, Name: "far", Host: "192.0.2.3", Port: 3306, User: "faradmin", ClientHost: "192.0.2.1"}},
		Databases: map[string]int{"zz_far": 3}, Users: map[string][]int{"zz_a": {3}}}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what, row    string
		own          bool
		server       int
		user, action string
		ok           bool
	}{
		{"own query", "11 zz_a zz_db Query", true, 0, "zz_a", "query", true},
		{"own idle connection", "11 zz_a zz_db Sleep", true, 0, "zz_a", "connection", true},
		{"nothing to stop on an idle one", "11 zz_a zz_db Sleep", true, 0, "zz_a", "query", false},
		{"own phpMyAdmin", "11 " + sso + " zz_db Query", true, 0, sso, "query", true},
		{"an administrator's phpMyAdmin in the customer's database", "11 " + adminSSO + " zz_db Query", true, 0, adminSSO, "query", false},
		{"another account's", "11 zz_b zz_dbb Query", true, 0, "zz_b", "query", false},
		{"another account's in this one's database", "11 zz_b zz_db Query", true, 0, "zz_b", "query", false},
		{"the number is another user's by now", "11 zz_b zz_dbb Query", false, 0, "zz_a", "query", false},
		{"an administrator stops a customer's", "11 zz_b zz_dbb Query", false, 0, "zz_b", "connection", true},
		{"root", "11 root - Query", false, 0, "root", "query", false},
		{"the panel", "11 otono otono_v3 Query", false, 0, "otono", "connection", false},
		{"the webmail", "11 roundcube roundcube Sleep", false, 0, "roundcube", "connection", false},
		{"other server, own database", "11 zz_a zz_far Query", true, 3, "zz_a", "query", true},
		{"other server, somebody else's of that name", "11 zz_a other Query", true, 3, "zz_a", "query", false},
		{"other server, the panel's administrator", "11 faradmin - Query", false, 3, "faradmin", "connection", false},
		{"a server the panel does not know", "11 zz_a zz_db Query", false, 9, "zz_a", "query", false},
	} {
		sent := fakeQueries(t, c.row)
		_, err := databaseQueryStop(stopRequest(c.own, c.server, "11", c.user, c.action))
		want := ""
		if c.ok {
			login, kill := "-uroot", "KILL SOFT QUERY ID 711;"
			if c.server == 3 {
				login = "--defaults-file=" + filepath.Join(dbServersDir, "3.cnf")
			}
			if c.action == "connection" {
				kill = "KILL SOFT CONNECTION 11;"
			}
			want = login + " " + kill + "\n"
		}
		if (err == nil) != c.ok || sent() != want {
			t.Errorf("%s: error %v, sent %q", c.what, err, sent())
		}
	}
	// The connection runs another query than the one that was shown.
	sent := fakeQueries(t, "11 zz_a zz_db Query")
	p := stopRequest(true, 0, "11", "zz_a", "connection")
	p["queryId"] = "710"
	if _, err := databaseQueryStop(p); err == nil || sent() != "" {
		t.Errorf("another query: %v, sent %q", err, sent())
	}
	for key, bad := range map[string]any{"action": "user", "engine": "x", "id": "0", "panelUser": "", "accounts": []any{}} {
		p := stopRequest(true, 0, "11", "zz_a", "query")
		p[key] = bad
		if _, err := databaseQueryStop(p); err == nil || sent() != "" {
			t.Errorf("%s %v accepted: %v", key, bad, err)
		}
	}
	// A customer's request reaches no server without a database of the account, and the message of one
	// that fails does not name it.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "mariadb"), []byte("#!/bin/sh\necho asked >> "+dir+"/asked\necho 'Access denied for faradmin' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	p = stopRequest(true, 3, "11", "zz_a", "query")
	if _, err := databaseQueryStop(p); err == nil || strings.Contains(err.Error(), "far") || !fileExists(filepath.Join(dir, "asked")) {
		t.Errorf("a server that fails: %v", err)
	}
	_ = os.Remove(filepath.Join(dir, "asked"))
	p["accounts"].([]any)[0].(map[string]any)["databases"] = []any{"zz_db"}
	if _, err := databaseQueryStop(p); err == nil || fileExists(filepath.Join(dir, "asked")) {
		t.Errorf("a server without the account's databases was asked: %v", err)
	}
	for _, command := range []string{"Binlog Dump", "Binlog Dump GTID", "Slave_SQL", "Daemon"} {
		th := dbThread{Engine: "mariadb", User: "zz_repl", Command: command}
		if (&dbThreadScope{panelUser: "otono"}).mark(&th, nil); !th.System {
			t.Errorf("%s can be stopped", command)
		}
	}
}

func TestQueryList(t *testing.T) {
	testRegistry(t)
	fakeQueries(t, "11 zz_a zz_db Query", "12 zz_b zz_dbb Query", "13 root - Query")
	list := func(own bool) []dbThread {
		sc, err := dbThreadScopeOf(queryAccounts(own))
		if err != nil {
			t.Fatal(err)
		}
		threads, err := sc.mariadbThreads(nil, 0, dbThreadListText)
		if err != nil {
			t.Fatal(err)
		}
		return threads
	}
	if own := list(true); len(own) != 1 || own[0].User != "zz_a" || own[0].Account != 5 {
		t.Errorf("a customer sees %+v", own)
	}
	if all := list(false); len(all) != 3 || all[1].Account != 6 || all[2].Account != 0 || !all[2].System {
		t.Errorf("an administrator sees %+v", all)
	}
	// An account without database users asks nothing: an empty filter would be everybody.
	sc := &dbThreadScope{own: true, panelUser: "otono"}
	if threads, err := sc.mariadbThreads(nil, 0, 10); err != nil || len(threads) != 0 {
		t.Errorf("no users: %v %v", threads, err)
	}
	if threads, err := sc.postgresThreads(0, 10); err != nil || len(threads) != 0 {
		t.Errorf("no roles: %v %v", threads, err)
	}
}

func TestPostgresThreads(t *testing.T) {
	testRegistry(t)
	old := pgAdmin
	defer func() { pgAdmin = old }()
	asked, answer := "", ""
	pgAdmin = func(sql string) (string, error) { asked = sql; return answer, nil }
	answer = `[{"engine":"postgres","id":9,"queryId":"1.5/2.5","user":"zz_r","database":"zz_db","active":true,"query":"a\tb\n|c","cut":null},
		{"engine":"postgres","id":10,"queryId":"1.5/","user":"zz_r","database":"other","active":true}]`
	sc, err := dbThreadScopeOf(queryAccounts(true))
	if err != nil {
		t.Fatal(err)
	}
	threads, err := sc.postgresThreads(0, 10)
	if err != nil || len(threads) != 1 || threads[0].Account != 5 || threads[0].Query != "a\tb\n|c" || !strings.Contains(asked, "a.usename IN ('zz_r')") {
		t.Fatalf("%+v %v\n%s", threads, err, asked)
	}
	answer = "t"
	if err := stopThread(nil, threads[0], "query"); err != nil || !strings.Contains(asked, "pg_cancel_backend(a.pid)") || !strings.Contains(asked, "a.pid=9 AND "+pgThreadID+"='1.5/2.5' AND a.state='active'") {
		t.Errorf("%v\n%s", err, asked)
	}
	answer = "" // no row: the process is another session by now
	if stopThread(nil, threads[0], "connection") == nil || !strings.Contains(asked, "pg_terminate_backend") {
		t.Error("a session that is gone counts as stopped")
	}
	asked, threads[0].QueryID = "", "1' OR '1"
	if stopThread(nil, threads[0], "query") == nil || asked != "" {
		t.Error("an invalid query id reaches PostgreSQL")
	}
}

// TestQueryStopLive reads the local MariaDB's real list and stops two connections of its own:
// OTONO_QUERIES_LIVE=1. They are root's, which the op refuses, so stopThread is called itself.
func TestQueryStopLive(t *testing.T) {
	if os.Getenv("OTONO_QUERIES_LIVE") == "" {
		t.Skip("OTONO_QUERIES_LIVE not set")
	}
	testRegistry(t)
	sc, err := dbThreadScopeOf(map[string]any{"panelUser": "otono"})
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"query", "connection"} {
		mark := fmt.Sprintf("zz_queries_%s_%d", action, os.Getpid())
		cmd := exec.Command("mariadb", "-uroot", "--comments", "-e", "SELECT SLEEP(60) /* "+mark+" */")
		var out strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		var mine dbThread
		for range 100 {
			threads, err := sc.mariadbThreads(nil, 0, dbThreadListText)
			if err != nil {
				t.Fatal(err)
			}
			for _, th := range threads {
				if strings.HasPrefix(th.Query, "SELECT SLEEP(60)") && strings.Contains(th.Query, mark) {
					mine = th
				}
			}
			if mine.ID != 0 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if mine.ID == 0 || !mine.System || !mine.Active {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("own connection: %+v", mine)
		}
		p := map[string]any{"panelUser": "otono", "engine": "mariadb", "server": 0.0, "id": float64(mine.ID), "queryId": mine.QueryID, "user": "root", "action": action}
		if _, err := databaseQueryStop(p); err == nil || !strings.Contains(err.Error(), "not stopped from here") {
			t.Errorf("root's query: %v", err)
		}
		started := time.Now()
		if err := stopThread(nil, mine, action); err != nil {
			t.Error(err)
		}
		_ = cmd.Wait()
		if time.Since(started) > 20*time.Second {
			t.Errorf("%s: it went on", action)
		}
		t.Logf("%s: %s", action, strings.TrimSpace(out.String()))
		if err := stopThread(nil, mine, action); err == nil || !strings.Contains(err.Error(), "ended already") {
			t.Errorf("%s again: %v", action, err)
		}
	}
}
