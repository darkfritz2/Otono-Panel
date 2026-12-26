package worker

import (
	"os"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestForwarderWithoutCopyLive: a deleted mailbox leaves its own forwarder, and no other one. It needs
// a scratch database (name starts with zz).
func TestForwarderWithoutCopyLive(t *testing.T) {
	dsn := os.Getenv("OTONO_TEST_DSN")
	if dsn == "" {
		t.Skip("OTONO_TEST_DSN not set")
	}
	if !strings.Contains(dsn, "/zz") {
		t.Fatal("OTONO_TEST_DSN must name a database that starts with zz")
	}
	st, err := store.Open(config.Config{DSN: dsn, AdminPassword: os.Getenv("OTONO_ADMIN_PASSWORD")})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	exec := func(query string, args ...any) int64 {
		t.Helper()
		res, err := st.DB.Exec(query, args...)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzfwd','zzfwd@outside.example','x','account','active')")
	account := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),'zzfwd.test','zzfwd','/home/zzfwd','active'", user)
	domain := exec("INSERT INTO mail_domains(account_id,domain,status) VALUES (?,'zzfwd.test','active')", account)
	w := &Worker{Store: st}
	for _, c := range []struct {
		source, before, after string
		jobs                  int
	}{
		{"box@zzfwd.test", "box@zzfwd.test,a@b.test", "a@b.test", 1},
		{"plain@zzfwd.test", "a@b.test,plain@zzfwd.test", "a@b.test,plain@zzfwd.test", 0},
		{"x@zzfwd.test", "x@zzfwd.test.example,a@b.test", "x@zzfwd.test.example,a@b.test", 0},
	} {
		id := exec("INSERT INTO mail_forwarders(domain_id,source,destination,status) VALUES (?,?,?,'active')", domain, c.source, c.before)
		if err := w.forwarderWithoutCopy(c.source); err != nil {
			t.Fatal(err)
		}
		var got string
		var jobs int
		if err := st.DB.QueryRow("SELECT destination,(SELECT COUNT(*) FROM jobs WHERE type='mail.forwarder' AND JSON_VALUE(payload,'$.forwarderId')=f.id) FROM mail_forwarders f WHERE id=?", id).Scan(&got, &jobs); err != nil {
			t.Fatal(err)
		}
		if got != c.after || jobs != c.jobs {
			t.Errorf("%s: %q with %d jobs, want %q with %d", c.source, got, jobs, c.after, c.jobs)
		}
	}
}
