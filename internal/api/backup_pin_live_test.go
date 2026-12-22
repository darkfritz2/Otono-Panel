package api

import (
	"testing"

	"otonopanel/v3/internal/security"
)

// TestPinBackupLive: who may pin which backup, and who may change the encryption of the panel backup.
// Database as in access_live_test.go.
func TestPinBackupLive(t *testing.T) {
	l := newLive(t)
	l.exec("UPDATE nodes SET endpoint=?", fakeAgent(t, func(op string, p map[string]any) (map[string]any, error) {
		return map[string]any{"encrypted": p["action"] == "create", "key": "ZZKEY-SHOWN-ONCE"}, nil
	}))
	admin := l.browser()
	admin.userPort = false
	if status := admin.login("admin", testPassword); status != 200 {
		t.Fatalf("admin sign-in: status %d", status)
	}
	account, _ := l.account("zzpin")
	backup := func(kind, status string) string {
		return "/api/backups/" + security.Itoa(l.exec("INSERT INTO backups(account_id,username,type,status,path) VALUES (?,'zzpin',?,?,'')", account, kind, status)) + "/pin"
	}
	done, home, failed := backup("full", "completed"), backup("home", "completed"), backup("full", "failed")
	on := map[string]any{"pinned": true}
	admin.want(200, "PUT", done, on)
	if l.count("SELECT COUNT(*) FROM backups WHERE pinned=1") != 1 {
		t.Error("not pinned")
	}
	admin.want(400, "PUT", done, map[string]any{})
	admin.want(404, "PUT", home, on)
	admin.want(404, "PUT", failed, on)
	admin.want(200, "PUT", done, map[string]any{"pinned": false})
	if l.count("SELECT COUNT(*) FROM backups WHERE pinned=1") != 0 {
		t.Error("still pinned")
	}

	const key = "/api/server/panel-backup-key"
	admin.want(200, "GET", key, nil)
	admin.want(400, "POST", key, map[string]any{"action": "show", "password": testPassword})
	if status, _ := admin.call("POST", key, map[string]any{"action": "create", "password": "wrong"}); status < 400 || status >= 500 {
		t.Errorf("a wrong password: status %d", status)
	}
	admin.want(200, "POST", key, map[string]any{"action": "create", "password": testPassword})
	if l.count("SELECT COUNT(*) FROM audit_logs WHERE action='panel.backup.key'") != 1 {
		t.Error("the new key left no audit entry")
	}
	if l.count("SELECT COUNT(*) FROM audit_logs WHERE CONCAT_WS(' ',action,target_type,target_id,metadata) LIKE '%ZZKEY%'") != 0 {
		t.Error("the recovery key is in the audit log")
	}
	owner := l.signedIn("zzpin", testPassword)
	for _, call := range [][2]string{{"PUT", done}, {"GET", key}, {"POST", key}} {
		if status, out := owner.call(call[0], call[1], on); status != 403 {
			t.Errorf("an account owner at %s %s: status %d, %v", call[0], call[1], status, out)
		}
	}
}
