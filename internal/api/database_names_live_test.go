package api

import (
	"testing"

	"otonopanel/v3/internal/security"
)

// No database user may be named like an account, and no account like another account's
// database user.
func TestLiveDatabaseNames(t *testing.T) {
	live := newLive(t)
	bob, _ := live.account("zzbob")
	live.account("zzbob_x")
	live.account("zzbob_yy_z")
	live.exec("INSERT INTO account_former_names(username,account_id) VALUES ('zzbob_old',?)", bob)
	for suffix, free := range map[string]bool{"x": false, "x_app": false, "old": false, "yy_z": false, "yy": true, "xy": true} {
		if name, err := live.s.accountName(bob, suffix, 64); (err == nil) != free {
			t.Errorf("suffix %s: %q %v", suffix, name, err)
		}
	}
	pending := live.exec("INSERT INTO account_databases(account_id,engine,name,username,status,charset,remote_hosts) VALUES (?,'mariadb','zzbob_app','zzbob_app','pending','utf8mb4','[]')", bob)
	live.exec("INSERT INTO account_database_users(account_id,username) VALUES (?,'zzbob_user'),(?,'zzbob')", bob, bob)
	// cPanel's names of a longer account: a new account with just its first 8 characters would own them.
	long, _ := live.account("zzlongname")
	live.exec("INSERT INTO account_database_users(account_id,username) VALUES (?,'zzlongna_wp')", long)
	for name, reserved := range map[string]bool{"zzlongna": true, "zzlongn": false, "zzlongnb": false, "zzbob_app": true, "zzbob_user": true, "zzbob_old": true, "zzbob": false, "zzcarl": false} {
		if live.s.reservedUsername(name) != reserved {
			t.Errorf("%s reserved: %v", name, !reserved)
		}
	}

	p := live.signedIn("zzbob", testPassword)
	path := "/api/databases/" + security.Itoa(pending) + "/"
	p.want(409, "POST", path+"password", map[string]any{})
	p.want(409, "PATCH", path+"remote", map[string]any{"remoteHosts": []string{}})
	if n := live.count("SELECT COUNT(*) FROM jobs WHERE type LIKE 'database.%'"); n != 0 {
		t.Errorf("%d job(s) for a database that was not made", n)
	}
	live.exec("UPDATE account_databases SET status='active' WHERE id=?", pending)
	p.want(202, "POST", path+"password", map[string]any{})
}
