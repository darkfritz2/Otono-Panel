package api

import (
	"strings"
	"testing"

	"otonopanel/v3/internal/security"
)

// TestRestoreRemoteLive: which archives of a destination may be queued for a restore, and when the
// panel itself may be restored. Database as in access_live_test.go; there is no agent, so what must be
// refused is refused before it is asked.
func TestRestoreRemoteLive(t *testing.T) {
	l := newLive(t)
	admin := l.browser()
	admin.userPort = false
	if status := admin.login("admin", testPassword); status != 200 {
		t.Fatalf("admin sign-in: status %d", status)
	}
	id := l.exec("INSERT INTO backup_destinations(name,type,config,secret,enabled) VALUES ('zz','local','{}','{}',0)")
	path := func(what string) string { return "/api/backup-destinations/" + security.Itoa(id) + "/" + what }
	const stamp = "-20261220T024100Z.tar"
	panel := map[string]any{"name": "otono-panel-20261220T162729Z.tar", "password": testPassword}

	admin.want(400, "POST", path("restore-panel"), map[string]any{"name": "../x.tar", "password": testPassword})
	if status, out := admin.call("POST", path("restore-panel"), map[string]any{"name": panel["name"], "password": "wrong"}); status < 400 || status >= 500 || errorCode(out) == "agent_error" {
		t.Errorf("a wrong password: status %d, %v", status, out)
	}
	accountID, _ := l.account("zzremote")
	admin.want(409, "POST", path("restore-panel"), panel) // the panel has an account now

	for _, names := range [][]string{{}, {"notes.txt"}, {"cpmove-../x" + stamp}, {"cpmove-zzremote" + stamp, "cpmove-zzremote-20261219T024100Z.tar"}} {
		admin.want(400, "POST", path("restore-accounts"), map[string]any{"names": names})
	}
	l.exec("UPDATE accounts SET status='suspended' WHERE id=?", accountID)
	admin.want(409, "POST", path("restore-accounts"), map[string]any{"names": []string{"cpmove-zznew" + stamp, "cpmove-zzremote" + stamp}})
	if n := l.count("SELECT COUNT(*) FROM jobs WHERE type='backup.fetch'"); n != 0 {
		t.Fatalf("%d jobs queued by refused requests", n)
	}
	l.exec("UPDATE accounts SET status='active' WHERE id=?", accountID)
	admin.want(202, "POST", path("restore-accounts"), map[string]any{"names": []string{"cpmove-zznew" + stamp, "cpmove-zzremote" + stamp}})
	if n := l.count("SELECT COUNT(*) FROM jobs j JOIN migrations m ON m.id=JSON_VALUE(j.payload,'$.migrationId') WHERE j.type='backup.fetch' AND m.status='queued' AND JSON_VALUE(j.payload,'$.destinationId')=?", id); n != 2 {
		t.Errorf("%d restores queued, want 2", n)
	}
	admin.want(409, "POST", path("restore-accounts"), map[string]any{"names": []string{"cpmove-zzremote" + stamp}}) // waiting already
	admin.want(409, "POST", "/api/server/panel-restore", map[string]any{})                                          // restores wait

	admin.want(200, "PATCH", "/api/backup-destinations/"+security.Itoa(id), map[string]any{"enabled": true})
	admin.want(400, "PATCH", "/api/backup-destinations/"+security.Itoa(id), map[string]any{})
	if l.count("SELECT enabled FROM backup_destinations WHERE id=?", id) != 1 {
		t.Error("the destination was not turned on")
	}
	// A restore that stopped as the space is tight starts again in pieces, once.
	tight := l.exec("INSERT INTO migrations(kind,username,status,account_id) VALUES ('restore','zzremote','tight',?)", accountID)
	pieces := "/api/migrations/" + security.Itoa(tight) + "/continue"
	admin.want(400, "POST", pieces, map[string]any{"how": "x"})
	admin.want(202, "POST", pieces, map[string]any{"how": "pieces"})
	admin.want(409, "POST", pieces, map[string]any{"how": "exact"})
	if n := l.count("SELECT COUNT(*) FROM jobs WHERE type='migration.restore' AND JSON_VALUE(payload,'$.migrationId')=? AND JSON_VALUE(payload,'$.accountId')=? AND JSON_CONTAINS(payload,'true','$.pieces')", tight, accountID); n != 1 {
		t.Errorf("%d restores in pieces queued, want 1", n)
	}
	owner := l.signedIn("zzremote", testPassword)
	for _, call := range [][2]string{{"PATCH", "/api/backup-destinations/" + security.Itoa(id)}, {"GET", path("backups")}, {"POST", path("restore-accounts")}, {"POST", path("restore-panel")}, {"POST", pieces}, {"GET", "/api/server/panel-restore"}, {"POST", "/api/server/panel-restore"}, {"POST", "/api/backup-destinations/ssh-key"}} {
		if status, out := owner.call(call[0], call[1], panel); status != 403 || strings.Contains(errorCode(out), "csrf") {
			t.Errorf("an account owner at %s %s: status %d, %v", call[0], call[1], status, out)
		}
	}
}
