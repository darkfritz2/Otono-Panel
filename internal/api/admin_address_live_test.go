package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"otonopanel/v3/internal/security"
)

// The address limit of administrators: every way in, and who it leaves alone.
func TestLiveAdminAddresses(t *testing.T) {
	l := newLive(t)
	l.exec("DELETE FROM settings WHERE setting_key=?", settingAdminAddresses)
	t.Cleanup(func() { l.exec("DELETE FROM settings WHERE setting_key=?", settingAdminAddresses) })
	from := func(ip string) *person {
		p := l.browser()
		p.userPort, p.ip = false, ip
		return p
	}
	hash, _ := security.HashPassword(testPassword)
	l.exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzseller','zzseller@outside.example',?,'reseller','active')", hash)
	const path = "/api/settings/admin-addresses"
	here, away := from("192.0.2.10"), from("198.51.100.20")
	if here.login("admin", testPassword) != 200 || away.login("admin", testPassword) != 200 {
		t.Fatal("without a list every address signs in")
	}
	token := func(allow string) string {
		text := "otono_" + security.RandomToken(32)
		l.exec("INSERT INTO api_tokens(user_id,name,token_hash,scopes,ip_allowlist) SELECT id,'zz',?,'admin',? FROM users WHERE username='admin'", security.HashToken(text), allow)
		return text
	}
	open, own := from("198.51.100.20"), from("198.51.100.20")
	open.token, own.token = token(""), token("198.51.100.20")
	open.want(200, "GET", path, nil)

	for _, bad := range []any{map[string]any{}, map[string]any{"adresses": []string{}}, map[string]any{"addresses": []string{"192.0.2.0/33"}}, map[string]any{"addresses": []string{"office"}}} {
		here.want(400, "PUT", path, bad)
	}
	if out := here.want(409, "PUT", path, map[string]any{"addresses": []string{"203.0.113.0/24"}}); errorCode(out) != "lockout" {
		t.Errorf("a list without the own address: %v", out)
	}
	out := here.want(200, "PUT", path, map[string]any{"addresses": []string{" 192.0.2.10 ", "192.0.2.10/32", "2001:db8::/32"}})
	if got := toText(out["addresses"]); got != `["192.0.2.10","2001:db8::/32"]` {
		t.Errorf("stored: %s", got)
	}

	here.want(200, "GET", path, nil)
	if out := away.want(401, "GET", "/api/me", nil); errorCode(out) != "admin_address" {
		t.Errorf("a session from elsewhere: %v", out)
	}
	if from("198.51.100.20").login("admin", testPassword) != 401 {
		t.Error("an administrator signed in from an address that is not on the list")
	}
	if l.count("SELECT COUNT(*) FROM audit_logs WHERE action='auth.address_refused'") == 0 {
		t.Error("no audit entry for the refused sign-in")
	}
	open.want(401, "GET", path, nil)
	own.want(200, "GET", path, nil)
	if from("2001:db8::5").login("admin", testPassword) != 401 { // RemoteAddr without brackets is no address: refused
		t.Error("an address that cannot be read signed in")
	}
	if from("[2001:db8::5]").login("admin", testPassword) != 200 || from("127.0.0.1").login("admin", testPassword) != 401 {
		t.Error("the network of the list is refused, or any program on the server passes")
	}
	// `otono api` lifts the limit from the server itself, though that is not on the list.
	cli := from("127.0.0.1")
	cli.token = token("127.0.0.1,::1")
	before := cli.want(200, "GET", path, nil)
	cli.want(200, "PUT", path, map[string]any{"addresses": []string{}})
	away.want(200, "GET", "/api/me", nil)
	cli.want(200, "PUT", path, map[string]any{"addresses": before["addresses"]})
	if from("198.51.100.20").login("admin", testPassword) != 401 {
		t.Error("the list was not put back")
	}
	// Only administrators.
	if from("198.51.100.20").login("zzseller", testPassword) != 200 {
		t.Error("a reseller cannot sign in")
	}

	// An account panel that an administrator opened obeys the list, one that a reseller opened does not.
	l.exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzopened','zzopened@outside.example','x','account','active')")
	l.exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT id,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),'zzopened.test','zzopened','/home/zzopened','active' FROM users WHERE username='zzopened'")
	opened := func(by string) string {
		parent, child := security.HashToken(security.RandomToken(32)), security.HashToken(security.RandomToken(32))
		for hash, user := range map[string]string{parent: by, child: "zzopened"} {
			l.exec("INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at,client_ip) SELECT ?,id,'x',UTC_TIMESTAMP(3)+INTERVAL 1 HOUR,'' FROM users WHERE username=?", hash, user)
		}
		l.exec("UPDATE sessions SET parent_hash=? WHERE token_hash=?", parent, child)
		return child
	}
	for _, c := range []struct {
		by, ip string
		ok     bool
	}{{"admin", "192.0.2.10", true}, {"admin", "198.51.100.20", false}, {"zzseller", "198.51.100.20", true}} {
		if _, err := l.s.sessionByHash(&http.Request{RemoteAddr: c.ip + ":1"}, opened(c.by)); (err == nil) != c.ok {
			t.Errorf("an account panel opened by %s, used from %s: %v", c.by, c.ip, err)
		}
	}

	// The recovery console, which cannot ask the database.
	old := RecoveryAdminsFile
	RecoveryAdminsFile = filepath.Join(t.TempDir(), "admins.json")
	t.Cleanup(func() { RecoveryAdminsFile = old })
	if err := WriteRecoveryAdmins(l.s.Store.DB); err != nil {
		t.Fatal(err)
	}
	var admins []recoveryAdmin
	raw, _ := os.ReadFile(RecoveryAdminsFile)
	if json.Unmarshal(raw, &admins) != nil || len(admins) != 1 || !strings.Contains(admins[0].From, "192.0.2.10") {
		t.Errorf("the recovery console does not know the list: %s", raw)
	}

	// A list that cannot be read lets in nobody.
	l.exec("UPDATE settings SET setting_value='\"x\"' WHERE setting_key=?", settingAdminAddresses)
	here.want(401, "GET", path, nil)
	if from("192.0.2.10").login("admin", testPassword) != 401 {
		t.Error("a damaged list lets somebody in")
	}
	l.exec("UPDATE settings SET setting_value='[]' WHERE setting_key=?", settingAdminAddresses)
	away.want(200, "GET", "/api/me", nil)
}
