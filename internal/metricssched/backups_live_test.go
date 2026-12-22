package metricssched

import (
	"os"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/store"
)

// TestBackupsDueLive: who is reported without a backup. It needs an empty scratch database (name
// starts with zz).
func TestBackupsDueLive(t *testing.T) {
	dsn := os.Getenv("OTONO_TEST_DSN")
	if dsn == "" {
		t.Skip("OTONO_TEST_DSN not set")
	}
	if !strings.Contains(dsn, "/zz") {
		t.Fatal("OTONO_TEST_DSN must name a database that starts with zz")
	}
	notify.SMTPAddr = "127.0.0.1:1" // no mail from a test
	t.Setenv("PATH", "")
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
	now := time.Now()
	// backup: days since the last finished one, -1 for none.
	account := func(name, status string, enabled, age, backup int) {
		user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,'x','account','active')", name, name+"@outside.example")
		id := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status,backup_enabled,created_at,updated_at) SELECT ?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),?,?,?,?,?,?,?",
			user, name+".test", name, "/home/"+name, status, enabled, now.UTC().AddDate(0, 0, -age), now.UTC().AddDate(0, 0, -age))
		if backup >= 0 {
			exec("INSERT INTO backups(account_id,username,type,status,path,finished_at) VALUES (?,?,'full','completed','',?)", id, name, now.UTC().AddDate(0, 0, -backup))
		}
		exec("INSERT INTO backups(account_id,username,type,status,path,finished_at) VALUES (?,?,'full','failed','',?)", id, name, now.UTC())
		exec("INSERT INTO backups(account_id,username,type,status,path,finished_at) VALUES (?,?,'home','completed','',?)", id, name, now.UTC())
	}
	account("zzfresh", "active", 1, 90, 1)
	account("zzold", "active", 1, 90, 5)
	account("zznever", "active", 1, 90, -1)
	account("zznew", "active", 1, 1, -1)
	account("zzoff", "active", 0, 90, -1)
	account("zzsusp", "suspended", 1, 90, -1)
	exec("UPDATE backup_settings SET enabled=1,include_suspended=0,daily_enabled=1,daily_days=127,weekly_enabled=0,monthly_enabled=0 WHERE id=1")
	open := func() string {
		t.Helper()
		if err := checkBackups(st.DB, now); err != nil {
			t.Fatal(err)
		}
		var message string
		_ = st.DB.QueryRow("SELECT COALESCE(MAX(message),'') FROM monitor_events WHERE kind='backup_missing' AND resolved_at IS NULL").Scan(&message)
		return message
	}
	if got := open(); got != "" {
		t.Errorf("schedule watched since now, reported already: %s", got)
	}
	exec("UPDATE settings SET setting_value=JSON_QUOTE(?) WHERE setting_key='backup.watch_since'", now.UTC().AddDate(0, 0, -30).Format(time.RFC3339))
	got := open()
	if !strings.HasPrefix(got, "2 account(s)") || !strings.Contains(got, "zznever (never)") || !strings.Contains(got, "zzold (20") {
		t.Errorf("reported: %q", got)
	}
	// One more is reported although an event is open; one unsuspended just now is not.
	account("zzthird", "active", 1, 90, -1)
	exec("UPDATE accounts SET status='active',updated_at=? WHERE username='zzsusp'", now.UTC())
	if got := open(); !strings.HasPrefix(got, "3 account(s)") || !strings.Contains(got, "zzthird") || strings.Contains(got, "zzsusp") {
		t.Errorf("a new one beside an open event: %q", got)
	}
	exec("UPDATE accounts SET backup_enabled=0 WHERE username='zzthird'")
	exec("UPDATE backups SET finished_at=? WHERE type='full' AND status='completed'", now.UTC())
	exec("UPDATE accounts SET backup_enabled=0 WHERE username='zznever'")
	if got := open(); got != "" {
		t.Errorf("still open once every account has a backup: %s", got)
	}
	exec("UPDATE backup_settings SET enabled=0 WHERE id=1")
	if open(); st.Setting("backup.watch_since", "") != "" {
		t.Error("turned off, the time must start again")
	}
}
