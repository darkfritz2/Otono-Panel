package api

// Tests of account users, account tokens and external sign-in against a real MariaDB. They need an
// empty scratch database, never the panel's own:
// OTONO_TEST_DSN='user:pass@unix(/var/lib/mysql/mysql.sock)/zz_test?parseTime=true&loc=UTC'

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

const testPassword = "Zz-test-password-1"

// The list of the preset "disabled" names what is off for everybody: it stays as it is.
const allFeaturesOn = "UPDATE feature_items SET enabled=1 WHERE list_id IN (SELECT id FROM feature_lists WHERE global_disabled=0)"

type liveTest struct {
	*testing.T
	s       *Server
	handler http.Handler
}

// person is one browser (cookies, CSRF token) or one API token.
type person struct {
	live     *liveTest
	cookies  map[string]*http.Cookie
	csrf     string
	token    string
	ip       string
	userPort bool
}

func newLive(t *testing.T) *liveTest {
	t.Helper()
	dsn := os.Getenv("OTONO_TEST_DSN")
	if dsn == "" {
		t.Skip("OTONO_TEST_DSN not set")
	}
	if c, err := mysql.ParseDSN(dsn); err != nil || !strings.HasPrefix(c.DBName, "zz") {
		t.Fatal("OTONO_TEST_DSN must name a scratch database that starts with zz")
	}
	// Nothing here may reach the machine it runs on: no mail server, no programs, no agent.
	notify.SMTPAddr = "127.0.0.1:1"
	t.Setenv("PATH", "")
	st, err := store.Open(config.Config{DSN: dsn, AdminPassword: testPassword, AdminEmail: "zz@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	agent.SetCallGuard(st.HeldBack) // as otonod does
	live := &liveTest{T: t, s: New(st, config.Config{PublicURL: "https://panel.test:2087", UserAddr: "0.0.0.0:2083", CookieSecure: true, SessionDuration: time.Hour, GeoIPPath: "/nonexistent"})}
	live.exec("UPDATE nodes SET endpoint='unix:///nonexistent/agent.sock'")
	for _, table := range []string{"login_failures", "password_resets", "api_tokens", "sessions", "user_totp", "jobs", "oidc_settings", "accounts"} {
		live.exec("DELETE FROM " + table)
	}
	live.exec("DELETE FROM users WHERE username<>'admin'")
	live.exec(allFeaturesOn)
	live.exec("UPDATE packages SET feature_list_id=(SELECT id FROM feature_lists WHERE name='default')")
	live.handler = live.s.Handler()
	return live
}

func (l *liveTest) exec(query string, args ...any) int64 {
	l.Helper()
	res, err := l.s.Store.DB.Exec(query, args...)
	if err != nil {
		l.Fatalf("%s: %v", query, err)
	}
	id, _ := res.LastInsertId()
	return id
}

func (l *liveTest) count(query string, args ...any) int {
	l.Helper()
	var n int
	if err := l.s.Store.DB.QueryRow(query, args...).Scan(&n); err != nil {
		l.Fatalf("%s: %v", query, err)
	}
	return n
}

// account makes an owner and an active account with one site.
func (l *liveTest) account(name string) (accountID, ownerID int64) {
	l.Helper()
	hash, _ := security.HashPassword(testPassword)
	ownerID = l.exec("INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,?,'account','active')", name, name+"@outside.example", hash)
	accountID = l.exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),?,?,?,'active'", ownerID, name+".test", name, "/home/"+name)
	l.exec("INSERT INTO sites(account_id,node_id,domain,document_root) SELECT id,node_id,domain,CONCAT(home_dir,'/public_html') FROM accounts WHERE id=?", accountID)
	return accountID, ownerID
}

func (l *liveTest) browser() *person {
	return &person{live: l, cookies: map[string]*http.Cookie{}, ip: "192.0.2.10", userPort: true}
}

func (l *liveTest) bearer(token string) *person {
	p := l.browser()
	p.token = token
	return p
}

func (p *person) send(method, path string, body any) *httptest.ResponseRecorder {
	raw := []byte{}
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(raw))
	r.RemoteAddr, r.Host = p.ip+":40000", "panel.test:2087"
	if p.userPort {
		r.Host = "panel.test:2083"
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(&net.TCPAddr{Port: 2083})))
	}
	if p.token != "" {
		r.Header.Set("Authorization", "Bearer "+p.token)
	}
	for _, c := range p.cookies {
		if strings.HasPrefix(r.URL.Path, c.Path) {
			r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
		}
	}
	r.Header.Set("X-CSRF-Token", p.csrf)
	w := httptest.NewRecorder()
	p.live.handler.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(p.cookies, c.Name)
		} else {
			p.cookies[c.Name] = c
		}
	}
	return w
}

// call sends one request and returns the status and the JSON answer.
func (p *person) call(method, path string, body any) (int, map[string]any) {
	w := p.send(method, path, body)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (p *person) want(status int, method, path string, body any) map[string]any {
	p.live.Helper()
	got, out := p.call(method, path, body)
	if got != status {
		p.live.Fatalf("%s %s: status %d, want %d: %v", method, path, got, status, out)
	}
	return out
}

func (p *person) login(username, password string) int {
	status, out := p.call("POST", "/api/auth/login", map[string]any{"username": username, "password": password})
	p.csrf, _ = out["csrf"].(string)
	return status
}

func (l *liveTest) signedIn(username, password string) *person {
	l.Helper()
	p := l.browser()
	if status := p.login(username, password); status != 200 {
		l.Fatalf("sign-in of %s: status %d", username, status)
	}
	return p
}

func errorCode(out map[string]any) string {
	e, _ := out["error"].(map[string]any)
	code, _ := e["code"].(string)
	return code
}

func idOf(out map[string]any) string { return security.Itoa(int64(out["id"].(float64))) }

func toText(v any) string { raw, _ := json.Marshal(v); return string(raw) }

// walkRoutes sends a request for every route of the panel, through the real middleware, and checks
// that only the routes of area and the base ones get in. The handlers are stubs: nothing runs.
func (p *person) walkRoutes(area string) {
	l := p.live
	l.Helper()
	const in = 299
	mux := http.NewServeMux()
	routes := registeredRoutes(l.T)
	for pattern := range routes {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(in) })
	}
	real := l.handler
	l.handler = apiV1(l.s.middleware(l.s.auditRoutes(mux))) // the chain of Handler()
	defer func() { l.handler = real }()
	opened := 0
	for pattern := range routes {
		method, path := routeRequest(pattern)
		if !strings.HasPrefix(path, "/api/") || publicRoutes[pattern] && pattern != "POST /api/auth/logout" {
			continue
		}
		rule, listed := accountRoutes[pattern]
		allowed := listed && rule.and == "" && (rule.area == area || rule.area == areaBase || rule.area == areaSelf && p.token == "") && !(p.token != "" && rule.session)
		for _, prefix := range []string{"/api/", "/api/v1/"} {
			status, out := p.call(method, prefix+strings.TrimPrefix(path, "/api/"), nil)
			if allowed && status != in {
				l.Errorf("area %s: %s %s refused with %d %v", area, method, path, status, out)
			}
			if !allowed && status != http.StatusForbidden {
				l.Errorf("area %s: %s %s is open (status %d)", area, method, path, status)
			}
		}
		if allowed {
			opened++
		}
	}
	if opened < 5 {
		l.Errorf("area %s: only %d routes open", area, opened)
	}
}

func TestLiveAccountUsers(t *testing.T) {
	l := newLive(t)
	accountID, _ := l.account("zzone")
	otherID, _ := l.account("zztwo")
	owner := l.signedIn("zzone", testPassword)
	other := l.signedIn("zztwo", testPassword)

	// Made with a one-time link: no password works until the person chose one.
	made := owner.want(201, "POST", "/api/account/users", map[string]any{"currentPassword": testPassword, "login": "Jane", "name": "Jane Roe", "email": "jane@outside.example", "areas": []string{"dns"}})
	link, _ := made["passwordLink"].(string)
	if made["username"] != "jane@zzone" || made["mailed"] != true || !strings.HasPrefix(link, "https://panel.test:2083/#/reset/") {
		t.Fatalf("new user: %v", made)
	}
	if l.browser().login("jane@zzone", "") == 200 {
		t.Fatal("a user without a password can sign in")
	}
	token := link[strings.LastIndex(link, "/")+1:]
	nobody := l.browser()
	nobody.want(200, "POST", "/api/auth/password-reset/confirm", map[string]any{"token": token, "password": testPassword})
	nobody.want(400, "POST", "/api/auth/password-reset/confirm", map[string]any{"token": token, "password": testPassword + "x"})

	jane := l.signedIn("jane@zzone", testPassword)
	me := jane.want(200, "GET", "/api/me", nil)
	if toText(me["access"]) != `{"areas":["dns"]}` || me["user"].(map[string]any)["role"] != "account" {
		t.Fatalf("me: %v", me)
	}
	if owner.want(200, "GET", "/api/me", nil)["access"] != nil {
		t.Error("the owner has limited access")
	}
	overview := jane.want(200, "GET", "/api/account/overview", nil)
	features := overview["features"].(map[string]any)
	if int64(overview["accountId"].(float64)) != accountID || features["zone_editor"] != true || features["file_manager"] != false || features["subusers"] != false || features["api_tokens"] != false {
		t.Errorf("overview: %v", overview)
	}
	jane.want(200, "GET", "/api/dns/zones", nil)
	jane.walkRoutes("dns")
	user := "/api/account/users/" + idOf(made)
	for _, area := range []string{"mail", "databases", "websites", "stats", "files", "backups", "apps", "cron", "terminal"} {
		owner.want(200, "PATCH", user, map[string]any{"currentPassword": testPassword, "areas": []string{area}})
		jane.walkRoutes(area)
	}

	// The feature list stays above the areas.
	owner.want(200, "PATCH", user, map[string]any{"currentPassword": testPassword, "areas": []string{"dns", "mail"}})
	l.exec("UPDATE feature_items SET enabled=0 WHERE feature_key='forwarders'")
	if status, out := jane.call("GET", "/api/mail/forwarders", nil); status != 403 || errorCode(out) != "feature_disabled" {
		t.Errorf("a switched-off feature: %d %v", status, out)
	}
	l.exec(allFeaturesOn)

	// The email area does not run programs as the account.
	mailDomain := l.exec("INSERT INTO mail_domains(account_id,domain,status) VALUES (?,'zzone.test','active')", accountID)
	if status, out := jane.call("POST", "/api/mail/forwarders", map[string]any{"domainId": mailDomain, "source": "x", "destination": "|/home/zzone/bin/x"}); status != 403 || errorCode(out) != "area_denied" {
		t.Errorf("a pipe forwarder from the email area: %d %v", status, out)
	}
	// The websites area does not publish another folder of the home.
	owner.want(200, "PATCH", user, map[string]any{"currentPassword": testPassword, "areas": []string{"websites"}})
	if status, out := jane.call("POST", "/api/account/domains", map[string]any{"type": "addon", "domain": "zz-new.test", "path": ".ssh"}); status != 403 || errorCode(out) != "area_denied" {
		t.Errorf("a site over .ssh from the websites area: %d %v", status, out)
	}

	// Nor does it make an error page run as PHP.
	site := security.Itoa(int64(l.count("SELECT id FROM sites WHERE account_id=?", accountID)))
	for path, body := range map[string]any{
		"mime-types":    map[string]any{"mimeTypes": []map[string]string{{"ext": "html", "type": "application/X-httpd-PHP83"}}},
		"htaccess/mime": map[string]any{"settings": map[string]any{"types": []map[string]string{{"type": "application/x-httpd-php", "ext": "html"}}}},
	} {
		method := map[bool]string{true: "PUT", false: "PATCH"}[path == "mime-types"]
		if status, out := jane.call(method, "/api/sites/"+site+"/"+path, body); status != 403 || errorCode(out) != "area_denied" {
			t.Errorf("a program type through %s: %d %v", path, status, out)
		}
	}
	jane.want(202, "PUT", "/api/sites/"+site+"/mime-types", map[string]any{"mimeTypes": []map[string]string{{"ext": "webp", "type": "image/webp"}}})

	// Another account's owner, and the user, change nothing here.
	for _, call := range [][2]string{{"PATCH", ""}, {"DELETE", ""}, {"POST", "/link"}} {
		other.want(404, call[0], user+call[1], map[string]any{"active": false})
		jane.want(403, call[0], user+call[1], map[string]any{"active": false})
	}
	if items := other.want(200, "GET", "/api/account/users", nil)["items"].([]any); len(items) != 0 {
		t.Error("an owner sees users of another account")
	}
	// The owner's and another account's login are not extra users.
	for _, id := range []int64{accountID, otherID} {
		owner.want(404, "DELETE", "/api/account/users/"+security.Itoa(int64(l.count("SELECT user_id FROM accounts WHERE id=?", id))), nil)
	}

	// The audit log names the person.
	if l.count("SELECT COUNT(*) FROM audit_logs WHERE actor_name='jane@zzone' AND action='account.delegate_change' AND target_id=?", accountID) == 0 {
		t.Error("the audit log does not name the person")
	}

	// Disabled: the open session ends at once, and no new one starts.
	owner.want(200, "PATCH", user, map[string]any{"active": false})
	if l.count("SELECT COUNT(*) FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.username='jane@zzone'") != 0 {
		t.Error("the session of a disabled user stays")
	}
	jane.want(401, "GET", "/api/account/overview", nil)
	if l.browser().login("jane@zzone", testPassword) != 401 {
		t.Error("a disabled user can sign in")
	}
	owner.want(200, "PATCH", user, map[string]any{"currentPassword": testPassword, "active": true})

	// Each of these stops the person on the next request.
	for what, change := range map[string][2]string{
		"suspended account": {"UPDATE accounts SET status='suspended' WHERE username='zzone'", "UPDATE accounts SET status='active' WHERE username='zzone'"},
		"owner's login off": {"UPDATE users SET status='disabled' WHERE username='zzone'", "UPDATE users SET status='active' WHERE username='zzone'"},
		"feature off":       {"UPDATE feature_items SET enabled=0 WHERE feature_key='subusers'", allFeaturesOn},
	} {
		jane = l.signedIn("jane@zzone", testPassword)
		l.exec(change[0])
		if status, _ := jane.call("GET", "/api/account/overview", nil); status != 401 {
			t.Errorf("%s: status %d", what, status)
		}
		if l.browser().login("jane@zzone", testPassword) == 200 {
			t.Errorf("%s: the person can sign in", what)
		}
		l.exec(change[1])
	}

	// A password set by the owner ends the sessions and must be changed.
	jane = l.signedIn("jane@zzone", testPassword)
	owner.want(200, "PATCH", user, map[string]any{"currentPassword": testPassword, "password": testPassword + "2"})
	jane.want(401, "GET", "/api/me", nil)
	jane = l.signedIn("jane@zzone", testPassword+"2")
	if _, out := jane.call("GET", "/api/account/overview", nil); errorCode(out) != "password_change_required" {
		t.Errorf("a password set by the owner: %v", out)
	}
	jane.want(200, "POST", "/api/account/password", map[string]any{"current": testPassword + "2", "password": testPassword + "3"})
	if l.browser().login("zzone", testPassword) != 200 {
		t.Error("the owner's password changed")
	}

	jane = l.signedIn("jane@zzone", testPassword+"3")
	owner.want(200, "DELETE", user, nil)
	jane.want(401, "GET", "/api/me", nil)
	if l.count("SELECT COUNT(*) FROM users WHERE username='jane@zzone'")+l.count("SELECT COUNT(*) FROM subuser_accounts") != 0 {
		t.Error("the deleted user stays")
	}

	for _, body := range []map[string]any{
		{"login": "a b", "email": "a@b.example", "areas": []string{"dns"}}, {"login": "x@zztwo", "email": "a@b.example", "areas": []string{"dns"}},
		{"login": "ok", "email": "nothing", "areas": []string{"dns"}}, {"login": "ok", "email": "a@b.example", "areas": []string{}},
		{"login": "ok", "email": "a@b.example", "areas": []string{"users"}}, {"login": "ok", "email": "a@b.example", "areas": []string{"dns"}, "password": "short"},
	} {
		owner.want(400, "POST", "/api/account/users", body)
	}
	// A login from an old version has no areas stored: it gets in and reaches nothing.
	hash, _ := security.HashPassword(testPassword)
	old := l.exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzold','zzold@outside.example',?,'subuser','active')", hash)
	l.exec("INSERT INTO subuser_accounts(user_id,account_id) VALUES (?,?)", old, accountID)
	l.signedIn("zzold", testPassword).walkRoutes("none")
}

func TestLiveAccountTokens(t *testing.T) {
	l := newLive(t)
	accountID, _ := l.account("zzone")
	l.account("zztwo")
	owner, other := l.signedIn("zzone", testPassword), l.signedIn("zztwo", testPassword)
	create := func(body map[string]any) (string, string) {
		t.Helper()
		body["days"], body["currentPassword"] = 30, testPassword
		out := owner.want(201, "POST", "/api/account/tokens", body)
		return idOf(out), out["token"].(string)
	}
	id, token := create(map[string]any{"name": "deploy", "areas": []string{"dns"}})
	if l.count("SELECT COUNT(*) FROM api_tokens WHERE token_hash=?", token) != 0 || l.count("SELECT COUNT(*) FROM api_tokens WHERE token_hash=?", security.HashToken(token)) != 1 {
		t.Error("the token is not stored as a hash")
	}
	if strings.Contains(toText(owner.want(200, "GET", "/api/account/tokens", nil)), token) {
		t.Error("the token is shown again")
	}
	bot := l.bearer(token)
	if n := int64(bot.want(200, "GET", "/api/account/overview", nil)["accountId"].(float64)); n != accountID {
		t.Errorf("the token works on account %d", n)
	}
	bot.want(200, "GET", "/api/dns/zones", nil)
	for _, a := range tokenAreas() {
		l.exec("UPDATE api_tokens SET scopes=? WHERE id=?", a.Key, id)
		bot.walkRoutes(a.Key)
	}
	// A row that says more than the form allows gives nothing more.
	l.exec("UPDATE api_tokens SET scopes='admin' WHERE id=?", id)
	bot.walkRoutes("none")
	l.exec("UPDATE api_tokens SET scopes='terminal' WHERE id=?", id)
	bot.want(403, "GET", "/api/ssh/keys", nil)
	bot.want(403, "GET", "/api/account/terminal/ws", nil)
	l.exec("UPDATE api_tokens SET scopes='dns' WHERE id=?", id)

	_, reader := create(map[string]any{"name": "reader", "areas": []string{"files", "dns"}, "readOnly": true})
	read := l.bearer(reader)
	read.want(200, "GET", "/api/dns/zones", nil)
	read.want(403, "POST", "/api/dns/zones", map[string]any{"domain": "x.test"})
	read.want(403, "POST", "/api/account/files/delete", map[string]any{"path": "x"})
	read.want(403, "GET", "/api/account/files/download-archive?path=x", nil)
	if status, _ := read.call("POST", "/api/tools/dns", map[string]any{"name": "bad name"}); status != 400 {
		t.Errorf("a lookup with a read-only token: %d", status)
	}

	_, bound := create(map[string]any{"name": "office", "areas": []string{"dns"}, "ipAllowlist": []string{"198.51.100.0/24", "2001:db8::1"}})
	office := l.bearer(bound)
	office.want(401, "GET", "/api/dns/zones", nil)
	office.ip = "198.51.100.7"
	office.want(200, "GET", "/api/dns/zones", nil)

	// Only the owner, in a browser, manages tokens, and only the own ones.
	bot.want(403, "GET", "/api/account/tokens", nil)
	bot.want(403, "DELETE", "/api/account/tokens/"+id, nil)
	other.want(404, "DELETE", "/api/account/tokens/"+id, nil)
	if items := other.want(200, "GET", "/api/account/tokens", nil)["items"].([]any); len(items) != 0 {
		t.Error("an owner sees tokens of another account")
	}
	for _, body := range []map[string]any{
		{"name": "", "areas": []string{"dns"}, "days": 1}, {"name": "x", "areas": []string{}, "days": 1}, {"name": "x", "areas": []string{"terminal"}, "days": 1},
		{"name": "x", "areas": []string{"dns"}, "days": 0}, {"name": "x", "areas": []string{"dns"}, "days": 366}, {"name": "x\ny", "areas": []string{"dns"}, "days": 1},
		{"name": "x", "areas": []string{"dns"}, "days": 1, "ipAllowlist": []string{"office"}},
	} {
		owner.want(400, "POST", "/api/account/tokens", body)
	}

	// An administrator's token and an account's token stay apart.
	if _, _, ok := l.s.tokenUser(tokenRequest(token)); ok {
		t.Error("an account's token passes as an administrator's")
	}
	admin := "otono_" + security.RandomToken(32)
	l.exec("INSERT INTO api_tokens(user_id,name,token_hash,scopes) SELECT id,'zz',?,'admin' FROM users WHERE username='admin'", security.HashToken(admin))
	if _, _, ok := l.s.accountToken(tokenRequest(admin)); ok {
		t.Error("an administrator's token passes as an account's")
	}

	bot.want(202, "POST", "/api/dns/zones", map[string]any{"domain": "zzone.test"})
	if l.count("SELECT COUNT(*) FROM audit_logs WHERE actor_name=? AND action='account.delegate_change' AND metadata LIKE '%POST /api/dns/zones%'", "zzone [token "+id+" deploy]") == 0 {
		t.Error("the audit log does not name the token")
	}

	for what, change := range map[string][2]string{
		"suspended account":  {"UPDATE accounts SET status='suspended' WHERE username='zzone'", "UPDATE accounts SET status='active' WHERE username='zzone'"},
		"owner's login off":  {"UPDATE users SET status='disabled' WHERE username='zzone'", "UPDATE users SET status='active' WHERE username='zzone'"},
		"feature off":        {"UPDATE feature_items SET enabled=0 WHERE feature_key='api_tokens'", allFeaturesOn},
		"expired":            {"UPDATE api_tokens SET expires_at=UTC_TIMESTAMP(3)-INTERVAL 1 SECOND WHERE id=" + id, "UPDATE api_tokens SET expires_at=UTC_TIMESTAMP(3)+INTERVAL 1 DAY WHERE id=" + id},
		"another owner":      {"UPDATE api_tokens SET user_id=(SELECT id FROM users WHERE username='zztwo') WHERE id=" + id, "UPDATE api_tokens SET user_id=(SELECT id FROM users WHERE username='zzone') WHERE id=" + id},
		"terminated account": {"UPDATE accounts SET status='terminated' WHERE username='zzone'", "UPDATE accounts SET status='active' WHERE username='zzone'"},
	} {
		l.exec(change[0])
		if status, _ := bot.call("GET", "/api/account/overview", nil); status != 401 {
			t.Errorf("%s: status %d", what, status)
		}
		l.exec(change[1])
		if status, _ := bot.call("GET", "/api/account/overview", nil); status != 200 {
			t.Errorf("after %s: status %d", what, status)
		}
	}
	owner.want(200, "DELETE", "/api/account/tokens/"+id, nil)
	bot.want(401, "GET", "/api/account/overview", nil)
}

func tokenRequest(token string) *http.Request {
	r := httptest.NewRequest("GET", "/api/account/overview", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

func TestLiveMailboxExposed(t *testing.T) {
	l := newLive(t)
	accountID, ownerID := l.account("zzone")
	owner := l.signedIn("zzone", testPassword)
	check := func(when, email string, want bool) {
		t.Helper()
		if got := l.s.mailboxExposed(ownerID, email); got != want {
			t.Errorf("%s: %s exposed = %v", when, email, got)
		}
	}
	check("nobody else", "me@zzone.test", false)
	made := owner.want(201, "POST", "/api/account/users", map[string]any{"currentPassword": testPassword, "login": "jane", "email": "jane@zzone.test", "areas": []string{"stats"}})
	check("a user of the statistics", "me@zzone.test", false)
	for _, area := range []string{"mail", "dns", "databases", "files", "terminal"} {
		l.exec("UPDATE subuser_accounts SET permissions=? WHERE account_id=?", `["`+area+`"]`, accountID)
		check("a user of "+area, "me@zzone.test", true)
		check("a user of "+area, "me@mail.ZZone.test", true)
		check("a user of "+area, "me@notzzone.test", false)
		check("a user of "+area, "me@outside.example", false)
	}
	l.exec("UPDATE users SET status='disabled' WHERE id=?", idOf(made))
	check("a disabled user", "me@zzone.test", false)
	owner.want(201, "POST", "/api/account/tokens", map[string]any{"currentPassword": testPassword, "name": "t", "areas": []string{"stats", "mail"}, "days": 5})
	check("a token of mail", "me@zzone.test", true)
	l.exec("UPDATE api_tokens SET revoked_at=UTC_TIMESTAMP(3)")
	check("a revoked token", "me@zzone.test", false)
}
