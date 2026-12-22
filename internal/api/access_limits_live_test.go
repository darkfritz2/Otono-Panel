package api

// The limits inside an area (access_limits.go), against a real MariaDB and a stand-in for the agent.
// See access_live_test.go for what they need.

import (
	"bufio"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"otonopanel/v3/internal/security"
)

// limitsAgent answers the panel's agent calls on a socket of its own and keeps them.
type limitsAgent struct {
	mu       sync.Mutex
	calls    []string
	folders  map[string][]map[string]any // what file.list answers, by path
	results  map[string]map[string]any   // what another op answers
	endpoint string                      // where it listens
	broken   bool                        // every call fails
	during   func(op string)             // runs while a call is being answered
}

func (l *liveTest) agent() *limitsAgent {
	l.Helper()
	a := &limitsAgent{folders: map[string][]map[string]any{}}
	socket := filepath.Join(l.TempDir(), "a.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		l.Fatal(err)
	}
	l.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go a.answer(conn)
		}
	}()
	a.endpoint = "unix://" + socket
	l.exec("UPDATE nodes SET endpoint=?", a.endpoint)
	return a
}

func (a *limitsAgent) answer(conn net.Conn) {
	defer conn.Close()
	line, _ := bufio.NewReader(conn).ReadBytes('\n')
	var req struct {
		Op      string         `json:"op"`
		Payload map[string]any `json:"payload"`
	}
	_ = json.Unmarshal(line, &req)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, req.Op+" "+toText(req.Payload))
	if a.during != nil {
		a.during(req.Op)
	}
	out := map[string]any{"ok": true, "result": map[string]any{}}
	if a.broken {
		out = map[string]any{"ok": false, "error": "broken"}
	} else if req.Op == "file.list" {
		path, _ := req.Payload["path"].(string)
		if items, ok := a.folders[path]; ok {
			out["result"] = map[string]any{"items": items}
		} else {
			out = map[string]any{"ok": false, "error": "no such folder"}
		}
	} else if result, ok := a.results[req.Op]; ok {
		out["result"] = result
	}
	_ = json.NewEncoder(conn).Encode(out)
}

// took returns the number of calls of an op that name text, and forgets all calls.
func (a *limitsAgent) took(op, text string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, c := range a.calls {
		if strings.HasPrefix(c, op+" ") && strings.Contains(c, text) {
			n++
		}
	}
	a.calls = nil
	return n
}

// The websites area must not open files that only the files area may open. Each refused call is made
// by a person and by a token, and then by somebody who has the files too.
func TestLiveWebsitesArea(t *testing.T) {
	l := newLive(t)
	accountID, _ := l.account("zzone")
	agent := l.agent()
	agent.folders = map[string][]map[string]any{
		"public_html":         {{"name": "private", "type": "dir"}, {"name": "empty", "type": "dir"}, {"name": "link", "type": "symlink"}, {"name": "file", "type": "file"}},
		"public_html/empty":   {},
		"public_html/private": {{"name": ".htaccess", "type": "file"}},
	}
	if err := l.s.Store.SetSetting("web.stack", "nginx_apache"); err != nil {
		t.Fatal(err)
	}
	owner := l.signedIn("zzone", testPassword)
	made := owner.want(201, "POST", "/api/account/users", map[string]any{"currentPassword": testPassword, "login": "jane", "email": "jane@outside.example", "areas": []string{"websites"}})
	l.exec("UPDATE users SET password_hash=(SELECT password_hash FROM (SELECT password_hash FROM users WHERE username='zzone') x) WHERE id=?", idOf(made))
	jane := l.signedIn("jane@zzone", testPassword)
	token := owner.want(201, "POST", "/api/account/tokens", map[string]any{"currentPassword": testPassword, "name": "web", "areas": []string{"websites"}, "days": 1})
	bot := l.bearer(token["token"].(string))

	siteID := l.count("SELECT id FROM sites WHERE account_id=?", accountID)
	site := toText(siteID)
	php := "/api/php/site-settings?siteId=" + site
	settings := func(kv ...string) map[string]any {
		out := map[string]string{"allow_url_fopen": "Off"}
		for i := 0; i < len(kv); i += 2 {
			out[kv[i]] = kv[i+1]
		}
		return map[string]any{"settings": out}
	}
	domain := func(name, path string) map[string]any {
		return map[string]any{"type": "subdomain", "domain": name + ".zzone.test", "path": path}
	}
	refused := []struct {
		what, method, path string
		body               any
	}{
		{"a session folder", "PUT", php, settings("session.save_path", "/home/zzone/sessions")},
		{"a listed session folder", "PUT", php, settings("session.save_path", "/home/zzone/public_html/s")},
		{"open_basedir", "PUT", php, settings("open_basedir", "/home/zzone/private")},
		{"include_path", "PUT", php, settings("include_path", "/home/zzone/lib")},
		{"a chosen folder", "POST", "/api/account/domains", domain("a", "public_html/private/deep")},
		{"a chosen folder on an addon domain", "POST", "/api/account/domains", map[string]any{"type": "addon", "domain": "zz-a.test", "path": "public_html/private"}},
		{"a name that is a used folder", "POST", "/api/account/domains", domain("private", "")},
		{"a name that is a symlink", "POST", "/api/account/domains", domain("link", "")},
		{"a name that is a file", "POST", "/api/account/domains", domain("file", "")},
		{"the page cache", "PATCH", "/api/account/cache", map[string]any{"enabled": true}},
		{"a folder listing", "PATCH", "/api/sites/" + site + "/htaccess/indexes?subdir=private", map[string]any{"settings": map[string]any{"mode": "list"}}},
		{"a folder listing with names", "PATCH", "/api/sites/" + site + "/htaccess/indexes", map[string]any{"settings": map[string]any{"mode": "names"}}},
		{"rewrite rules in a folder", "PATCH", "/api/sites/" + site + "/htaccess/hotlink?subdir=/private", map[string]any{"settings": map[string]any{"enabled": true, "allowed": []string{"zzone.test"}}}},
	}
	for _, c := range refused {
		for who, p := range map[string]*person{"person": jane, "token": bot} {
			if status, out := p.call(c.method, c.path, c.body); status != 403 || errorCode(out) != "area_denied" {
				t.Errorf("%s by a %s: %d %v", c.what, who, status, out)
			}
		}
	}
	if n := l.count("SELECT COUNT(*) FROM sites WHERE account_id=?", accountID) + l.count("SELECT COUNT(*) FROM site_php_settings WHERE site_id=?", siteID); n != 1 {
		t.Errorf("a refused call changed something (%d)", n)
	}
	if agent.took("site.htaccess", "") != 0 {
		t.Error("a refused .htaccess change reached the agent")
	}

	// What the area is for still works.
	jane.want(202, "PUT", php, settings())
	jane.want(201, "POST", "/api/account/domains", domain("empty", ""))
	jane.want(201, "POST", "/api/account/domains", domain("new", ""))
	jane.want(201, "POST", "/api/account/domains", map[string]any{"type": "alias", "domain": "zz-alias.test", "parent": "zzone.test"})
	jane.want(200, "PATCH", "/api/sites/"+site+"/htaccess/indexes", map[string]any{"settings": map[string]any{"mode": "none"}})
	jane.want(200, "PATCH", "/api/sites/"+site+"/htaccess/hotlink", map[string]any{"settings": map[string]any{"enabled": false}})
	// No answer about the folder: no site.
	delete(agent.folders, "public_html")
	jane.want(502, "POST", "/api/account/domains", domain("later", ""))

	// What the owner set stays when the form sends it back; it cannot be taken away either.
	owner.want(202, "PUT", php, settings("open_basedir", "/home/zzone/private"))
	jane.want(202, "PUT", php, settings("open_basedir", "/home/zzone/private", "file_uploads", "On"))
	jane.want(403, "PUT", php, settings())
	if status, _ := owner.call("PATCH", "/api/account/cache", map[string]any{"enabled": true}); status == 200 {
		jane.want(200, "PATCH", "/api/account/cache", map[string]any{"enabled": true, "ttl": 60})
		jane.want(200, "PATCH", "/api/account/cache", map[string]any{"enabled": false})
		jane.want(403, "PATCH", "/api/account/cache", map[string]any{"enabled": true})
	} else {
		t.Errorf("the owner turns the cache on: %d", status)
	}

	// Session files in a site folder: refused for everybody, also under another site's folder.
	l.exec("UPDATE sites SET document_root='/home/zzone/shop' WHERE domain='new.zzone.test'")
	for _, p := range []string{"/home/zzone/public_html", "/home/zzone/public_html/s", "/home/zzone/tmp/../public_html/s", "/home/zzone/shop/s/"} {
		owner.want(400, "PUT", php, settings("session.save_path", p))
	}
	owner.want(202, "PUT", php, settings("session.save_path", "/home/zzone/public_html2"))

	// With the files area the person can do all of it through the files anyway.
	owner.want(200, "PATCH", "/api/account/users/"+idOf(made), map[string]any{"currentPassword": testPassword, "areas": []string{"websites", "files"}})
	jane.want(202, "PUT", php, settings("session.save_path", "/home/zzone/sessions"))
	jane.want(201, "POST", "/api/account/domains", domain("a", "public_html/private/deep"))
}

// Giving access needs the owner's password, and taking it away closes phpMyAdmin too.
func TestLiveGivingAccess(t *testing.T) {
	l := newLive(t)
	accountID, ownerID := l.account("zzone")
	l.account("zztwo")
	agent := l.agent()
	owner := l.signedIn("zzone", testPassword)
	person := func(extra map[string]any) map[string]any {
		out := map[string]any{"login": "jane", "email": "jane@outside.example", "areas": []string{"databases"}}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	token := map[string]any{"name": "t", "areas": []string{"dns"}, "days": 5}
	right := map[string]any{"currentPassword": testPassword}
	denied := func(method, path string, body map[string]any) {
		t.Helper()
		for _, password := range []string{"", "wrong"} {
			l.exec("DELETE FROM login_failures")
			with := map[string]any{"currentPassword": password}
			for k, v := range body {
				with[k] = v
			}
			if status, out := owner.call(method, path, with); status != 400 || errorCode(out) != "invalid_password" {
				t.Errorf("%s %s with password %q: %d %v", method, path, password, status, out)
			}
		}
		l.exec("DELETE FROM login_failures")
	}
	denied("POST", "/api/account/users", person(nil))
	denied("POST", "/api/account/tokens", token)
	if n := l.count("SELECT COUNT(*) FROM subuser_accounts") + l.count("SELECT COUNT(*) FROM api_tokens"); n != 0 {
		t.Errorf("%d people and tokens without the password", n)
	}
	made := owner.want(201, "POST", "/api/account/users", person(right))
	user := "/api/account/users/" + idOf(made)
	denied("PATCH", user, map[string]any{"areas": []string{"files"}})
	denied("PATCH", user, map[string]any{"password": testPassword + "9"})
	denied("PATCH", user, map[string]any{"active": true})
	denied("POST", user+"/link", nil)
	// Taking access away, and a new name, need no password.
	owner.want(200, "PATCH", user, map[string]any{"name": "Jane"})

	pma := `"owner":"u` + idOf(made) + `"`
	agent.took("", "")
	for what, body := range map[string]map[string]any{
		"disable":      {"active": false},
		"new password": {"password": testPassword + "2", "currentPassword": testPassword},
		"other areas":  {"areas": []string{"dns"}, "currentPassword": testPassword},
	} {
		if out := owner.want(200, "PATCH", user, body); out["phpMyAdminOpen"] != false {
			t.Errorf("%s: %v", what, out)
		}
		if agent.took("pma.sso.end", pma) != 1 {
			t.Errorf("%s leaves phpMyAdmin open", what)
		}
	}
	owner.want(200, "PATCH", user, map[string]any{"areas": []string{"databases", "dns"}, "currentPassword": testPassword})
	if agent.took("pma.sso.end", "") != 0 {
		t.Error("phpMyAdmin closes although the area stays")
	}

	// The address of an extra user is free for a hosting account, and for a person of another one.
	l.exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzthree','jane@outside.example','x','account','active')")
	l.signedIn("zztwo", testPassword).want(201, "POST", "/api/account/users", person(right))
	again := person(right)
	again["login"] = "jane2"
	owner.want(409, "POST", "/api/account/users", again)
	if _, err := l.s.Store.DB.Exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzfour','jane@outside.example','x','account','active')"); err == nil {
		t.Error("two hosting accounts share an address")
	}

	// The mail after a password reset says who else can still get in.
	if l.s.accessLeft(ownerID) == "" {
		l.exec("UPDATE users SET status='active' WHERE id=?", idOf(made))
	}
	tokenBody := map[string]any{"name": "t", "areas": []string{"dns"}, "days": 5, "currentPassword": testPassword}
	owner.want(201, "POST", "/api/account/tokens", tokenBody)
	if text := l.s.accessLeft(ownerID); !strings.Contains(text, "people: 1, API tokens: 1") {
		t.Errorf("after a reset: %q", text)
	}

	// A panel that an administrator opened has no password to ask for.
	l.exec("UPDATE sessions SET parent_hash=REPEAT('a',64) WHERE user_id=?", ownerID)
	if owner.want(200, "GET", "/api/account/users", nil)["askPassword"] != false {
		t.Error("an opened panel asks for the owner's password")
	}
	owner.want(200, "PATCH", user, map[string]any{"active": true})

	agent.broken = true
	if out := owner.want(200, "PATCH", user, map[string]any{"active": false}); out["phpMyAdminOpen"] != true {
		t.Errorf("the agent did not close phpMyAdmin and nobody is told: %v", out)
	}
	agent.broken = false
	agent.took("", "")
	owner.want(200, "DELETE", user, nil)
	if agent.took("pma.sso.end", pma) != 1 {
		t.Error("a deleted person's phpMyAdmin stays open")
	}
	l.exec("UPDATE api_tokens SET revoked_at=UTC_TIMESTAMP(3) WHERE account_id=?", accountID)
	if text := l.s.accessLeft(ownerID); text != "" {
		t.Errorf("nobody left: %q", text)
	}
}

// Every new password puts others out: their sessions, phpMyAdmin and the external logins they linked.
func TestLiveNewPassword(t *testing.T) {
	l := newLive(t)
	accountID, ownerID := l.account("zzone")
	agent := l.agent()
	pma := `"owner":"u` + security.Itoa(ownerID) + `"`
	link := func() {
		l.exec("DELETE FROM user_identities")
		l.exec("INSERT INTO user_identities(user_id,issuer,subject,name) VALUES (?,'https://id.example','s','me')", ownerID)
	}
	change := func(from, to string, extra map[string]any) {
		t.Helper()
		body := map[string]any{"current": from, "password": to}
		for k, v := range extra {
			body[k] = v
		}
		owner, second := l.signedIn("zzone", from), l.signedIn("zzone", from)
		agent.took("", "")
		owner.want(200, "POST", "/api/account/password", body)
		if agent.took("pma.sso.end", pma) != 1 {
			t.Error("phpMyAdmin stays open after a new password")
		}
		second.want(401, "GET", "/api/me", nil)
	}
	link()
	if status, _ := l.signedIn("zzone", testPassword).call("POST", "/api/account/password", map[string]any{"current": "wrong", "password": testPassword + "2"}); status != 400 {
		t.Errorf("a wrong password: %d", status)
	}
	if l.count("SELECT COUNT(*) FROM user_identities") != 1 {
		t.Error("a refused change removed the linked login")
	}
	l.exec("DELETE FROM login_failures")
	change(testPassword, testPassword+"2", map[string]any{"keepLogins": true})
	if l.count("SELECT COUNT(*) FROM user_identities") != 1 {
		t.Error("the linked login was to be kept")
	}
	change(testPassword+"2", testPassword+"3", nil)
	if l.count("SELECT COUNT(*) FROM user_identities") != 0 {
		t.Error("a linked login survives the new password")
	}

	// WHMCS sets it.
	link()
	owner := l.signedIn("zzone", testPassword+"3")
	admin := l.browser()
	admin.userPort = false
	if admin.login("admin", testPassword) != 200 {
		t.Fatal("administrator sign-in")
	}
	agent.took("", "")
	if out := admin.want(200, "POST", "/api/whmcs", map[string]any{"action": "changepassword", "username": "zzone", "password": testPassword + "4"}); out["result"] != "success" {
		t.Fatalf("whmcs: %v", out)
	}
	owner.want(401, "GET", "/api/me", nil)
	if agent.took("pma.sso.end", pma) != 1 || l.count("SELECT COUNT(*) FROM user_identities") != 0 {
		t.Error("a password from WHMCS leaves phpMyAdmin or a linked login open")
	}

	// Disabled, or without the area, while phpMyAdmin opens: the new sign-on is closed again.
	l.exec("INSERT INTO account_databases(account_id,engine,name,username,status) VALUES (?,'mariadb','zzone_db','zzone_db','active')", accountID)
	owner = l.signedIn("zzone", testPassword+"4")
	made := owner.want(201, "POST", "/api/account/users", map[string]any{"login": "jane", "email": "jane@outside.example", "password": testPassword + "5", "areas": []string{"databases"}, "currentPassword": testPassword + "4"})
	janeID := idOf(made)
	l.exec("UPDATE users SET must_change_password=0 WHERE id=?", janeID)
	for what, change := range map[string][2]string{
		"disabled":     {"UPDATE users SET status='disabled' WHERE id=?", "UPDATE users SET status='active' WHERE id=?"},
		"another area": {`UPDATE subuser_accounts SET permissions='["dns"]' WHERE user_id=?`, `UPDATE subuser_accounts SET permissions='["databases"]' WHERE user_id=?`},
	} {
		jane := l.signedIn(made["username"].(string), testPassword+"5")
		agent.took("", "")
		jane.want(200, "POST", "/api/databases/phpmyadmin/sso", nil)
		if agent.took("pma.sso.end", "") != 0 {
			t.Error("phpMyAdmin closes for a person who may open it")
		}
		agent.during = func(op string) {
			if op == "pma.sso" {
				l.exec(change[0], janeID)
			}
		}
		jane.want(403, "POST", "/api/databases/phpmyadmin/sso", nil)
		agent.during = nil
		if agent.took("pma.sso.end", `"owner":"u`+janeID+`"`) != 1 {
			t.Errorf("%s while phpMyAdmin opens: it stays open", what)
		}
		l.exec(change[1], janeID)
	}
	agent.during = func(op string) {
		if op == "pma.sso" {
			l.exec("UPDATE accounts SET status='suspending' WHERE id=?", accountID)
		}
	}
	owner.want(403, "POST", "/api/databases/phpmyadmin/sso", nil)
	if agent.took("pma.sso.end", pma) != 1 {
		t.Error("suspended while phpMyAdmin opens: it stays open")
	}
}
