package worker

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestConvertReleasePostgresLive: the moved PostgreSQL databases, and only those, are taken away from
// the source account's role. OTONO_TEST_DSN as in zone_merge_test.go.
func TestConvertReleasePostgresLive(t *testing.T) {
	dsn := os.Getenv("OTONO_TEST_DSN")
	if dsn == "" {
		t.Skip("OTONO_TEST_DSN not set")
	}
	st, err := store.Open(config.Config{DSN: dsn, AdminPassword: os.Getenv("OTONO_ADMIN_PASSWORD")})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	insert := func(q string, args ...any) int64 {
		t.Helper()
		res, err := st.DB.Exec(q, args...)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	uid := insert("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzconv','zzconv@example.invalid','x','account','active')")
	aid := insert(`INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status)
		VALUES (?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),'zz-conv.test','zzconv','/home/zzconv','active')`, uid)
	defer func() {
		_, _ = st.DB.Exec("DELETE FROM accounts WHERE id=?", aid)
		_, _ = st.DB.Exec("DELETE FROM users WHERE id=?", uid)
	}()
	ids := []int64{}
	for name, engine := range map[string]string{"zzold_pg": "postgres", "zzold_my": "mariadb"} {
		ids = append(ids, insert("INSERT INTO account_databases(account_id,engine,name,username,status,charset,remote_hosts) VALUES (?,?,?,?,'active','utf8mb4','[]')", aid, engine, name, name))
	}

	socket := filepath.Join(t.TempDir(), "agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	asked, answer := make(chan string, 4), make(chan string, 4)
	answer <- `{"ok":true,"result":{}}`
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			asked <- line
			_, _ = c.Write([]byte(<-answer + "\n"))
			c.Close()
		}
	}()
	w := &Worker{Store: st}
	if err := w.convertReleasePostgres("unix://"+socket, "zzconv", aid, append(ids, 999999)); err != nil {
		t.Fatal(err)
	}
	var req struct {
		Op      string
		Payload struct {
			Username  string
			Databases []struct{ Name, Username string }
		}
	}
	if err := json.Unmarshal([]byte(<-asked), &req); err != nil {
		t.Fatal(err)
	}
	if req.Op != "postgres.release" || req.Payload.Username != "zzconv" || len(req.Payload.Databases) != 1 || req.Payload.Databases[0].Name != "zzold_pg" {
		t.Errorf("%+v", req)
	}
	// An older agent: the conversion asks this before the records move, and stops.
	answer <- `{"ok":false,"error":"operation \"postgres.release\" is not allowed"}`
	if err := w.convertReleasePostgres("unix://"+socket, "zzconv", aid, ids); err == nil {
		t.Error("an agent without the operation was not noticed")
	}
}
