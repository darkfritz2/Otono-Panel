package api

// No account and no reseller reaches another customer's things by changing an ID. Every table
// that belongs to an account gets one row of a victim, all with the same ID, so that the number in an
// address fits whatever a handler looks up. Not tried: the public routes and those of the own login (selfRoutes), API
// tokens and further users of an account, and a leak that shows no text of the victim. OTONO_TEST_DSN as in access_live_test.go.

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"otonopanel/v3/internal/detectsched"
	"otonopanel/v3/internal/security"
)

const (
	victimID   = 777001
	victimName = "zzvictim"
)

// notCrossed are the routes this test leaves out. Adding one here is a review decision.
var notCrossed = map[string]string{
	"POST /api/tools/dns":        "asks the internet",
	"POST /api/tools/traceroute": "asks the internet",
}

// ownerNotFound are the routes with an ID on which the victim's owner gets "not found" too, so that a stranger's
// 404 proves nothing there: with the reason, and where the check is tested instead.
var ownerNotFound = map[string]string{
	"GET /api/mailfilter/quarantine/{id}":           "the agent compares the message's domain with the account's (scopeDomains)",
	"POST /api/mailfilter/quarantine/{id}/{action}": "as above",
	"GET /api/mailfilter/archive/{id}":              "as above",
	"POST /api/mailfilter/archive/{id}/deliver":     "as above",
	"GET /api/sites/{id}/raw-logs":                  "for administrators and resellers only",
	"GET /api/sites/{id}/raw-logs/download":         "for administrators and resellers only",
}

// victimRows fills the tables of accounts, and those below them, with rows of the victim.
type victimRows struct {
	l      *liveTest
	tables []string
	insert map[string]string
	where  map[string]string
	// The routes of WordPress look for one kind of program, those of the other programs for another.
	runtime string
}

type tableColumn struct{ name, kind, full, nullable string }

func newVictimRows(l *liveTest) *victimRows {
	l.Helper()
	v := &victimRows{l: l, insert: map[string]string{}, where: map[string]string{}, runtime: "node"}
	columns := map[string][]tableColumn{}
	rows, err := l.s.Store.DB.Query("SELECT c.table_name,c.column_name,c.data_type,c.column_type,c.is_nullable FROM information_schema.columns c JOIN information_schema.tables t ON t.table_schema=c.table_schema AND t.table_name=c.table_name WHERE c.table_schema=DATABASE() AND t.table_type='BASE TABLE' AND c.extra NOT LIKE '%GENERATED%' ORDER BY c.table_name,c.ordinal_position")
	if err != nil {
		l.Fatal(err)
	}
	for rows.Next() {
		var table string
		var c tableColumn
		if err := rows.Scan(&table, &c.name, &c.kind, &c.full, &c.nullable); err != nil {
			l.Fatal(err)
		}
		columns[table] = append(columns[table], c)
	}
	rows.Close()
	parents := map[string][]string{}
	rows, err = l.s.Store.DB.Query("SELECT table_name,referenced_table_name FROM information_schema.key_column_usage WHERE table_schema=DATABASE() AND referenced_table_name IS NOT NULL")
	if err != nil {
		l.Fatal(err)
	}
	for rows.Next() {
		var table, parent string
		if err := rows.Scan(&table, &parent); err != nil {
			l.Fatal(err)
		}
		parents[table] = append(parents[table], parent)
	}
	rows.Close()
	// The people and the account itself are made by hand; the owner is no extra user of the account.
	byHand := []string{"accounts", "users", "resellers", "subuser_accounts", "sessions", "user_totp", "password_resets", "login_failures", "user_identities"}
	mine := map[string]bool{}
	for table, list := range columns {
		mine[table] = !slices.Contains(byHand, table) && slices.ContainsFunc(list, func(c tableColumn) bool { return c.name == "account_id" })
	}
	for again := true; again; {
		again = false
		for table := range columns {
			if !mine[table] && !slices.Contains(byHand, table) && slices.ContainsFunc(parents[table], func(p string) bool { return mine[p] }) {
				mine[table], again = true, true
			}
		}
	}
	for _, table := range slices.Sorted(maps.Keys(columns)) {
		if !mine[table] {
			continue
		}
		names, values := []string{}, []string{}
		for _, c := range columns[table] {
			names, values = append(names, "`"+c.name+"`"), append(values, victimValue(table, c))
			if c.name == "id" || c.name == "account_id" || v.where[table] == "" && strings.HasSuffix(c.name, "_id") {
				v.where[table] = "`" + c.name + "`=" + fmt.Sprint(victimID)
			}
		}
		v.tables = append(v.tables, table)
		v.insert[table] = "INSERT INTO " + table + "(" + strings.Join(names, ",") + ") VALUES (" + strings.Join(values, ",") + ")"
	}
	if len(v.tables) < 30 {
		l.Fatalf("only %d tables of accounts found", len(v.tables))
	}
	return v
}

func victimValue(table string, c tableColumn) string {
	switch {
	case table == "detection_findings" && c.name == "details":
		return `'{"path":"/home/` + victimName + `/public_html/x.php"}'`
	case table == "detection_findings" && c.name == "status":
		return "'open'"
	case table == "malware_quarantine" && c.name == "actor_kind":
		return "'customer'"
	case table == "detection_findings" && c.name == "kind":
		return "'malware'"
	case c.name == "redirect_to":
		return "''"
	case c.name == "engine":
		return "'apache'"
	case table == "malware_quarantine" && c.name == "status":
		return "'kept'"
	case c.name == "node_id":
		return "(SELECT MIN(n.id) FROM nodes n)"
	case c.nullable == "YES" && (c.name == "reseller_id" || c.name == "package_id" || c.name == "destination_id" || c.name == "job_id"):
		return "DEFAULT"
	case c.name == "id" && c.kind != "varchar" && c.kind != "char", strings.HasSuffix(c.name, "_id") && strings.HasSuffix(c.kind, "int"):
		return fmt.Sprint(victimID)
	case c.kind == "enum":
		for _, want := range []string{"active", "completed", "open"} {
			if strings.Contains(c.full, "'"+want+"'") {
				return "'" + want + "'"
			}
		}
		return strings.TrimSuffix(strings.SplitN(strings.TrimPrefix(c.full, "enum("), ",", 2)[0], ")")
	case strings.HasSuffix(c.kind, "int"), c.kind == "decimal", c.kind == "double", c.kind == "float":
		return "1"
	case c.kind == "date" || c.kind == "datetime" || c.kind == "timestamp":
		return "UTC_TIMESTAMP()"
	case c.kind == "longtext" || c.kind == "json":
		return "'{}'" // most hold JSON, which the database checks
	case c.kind == "varbinary" || c.kind == "blob" || c.kind == "binary":
		return "'" + victimName + "'"
	case c.name == "status" || c.name == "state":
		return map[bool]string{true: "'completed'", false: "'active'"}[table == "backups"]
	case c.name == "domain" || c.name == "name" && strings.Contains(table, "zone"):
		return "'" + victimName + ".test'"
	case strings.Contains(c.name, "email") || c.name == "source" || c.name == "address":
		return "'" + victimName + "@" + victimName + ".test'"
	case table == "backups" && c.name == "type":
		return "'account'"
	case table == "backups" && c.name == "path":
		return "'/var/backups/otono/snapshots/" + victimName + "/1'"
	case c.name == "document_root":
		return "'/home/" + victimName + "/public_html'"
	case c.name == "runtime":
		return "'node'"
	case c.name == "ip_address" || c.name == "ip" || c.name == "cidr":
		return "'192.0.2.77'"
	}
	return "LEFT('" + victimName + "_" + c.name + "',COALESCE((SELECT character_maximum_length FROM information_schema.columns i WHERE i.table_schema=DATABASE() AND i.table_name='" + table + "' AND i.column_name='" + c.name + "'),20))"
}

// fill puts the victim's rows back as they were.
func (v *victimRows) fill() {
	v.l.Helper()
	ctx := v.l.Context()
	conn, err := v.l.s.Store.DB.Conn(ctx)
	if err != nil {
		v.l.Fatal(err)
	}
	defer conn.Close()
	queries := []string{"SET FOREIGN_KEY_CHECKS=0"}
	for _, table := range v.tables {
		queries = append(queries, "DELETE FROM "+table+" WHERE "+v.where[table], v.insert[table])
	}
	failed := false
	number := fmt.Sprint(victimID)
	for _, q := range append(queries,
		"DELETE FROM jobs WHERE id="+number, "INSERT INTO jobs(id,type,status,payload,finished_at) VALUES ("+number+",'site.apply','completed','{\"accountId\":"+number+"}',UTC_TIMESTAMP(3))",
		"UPDATE users SET must_change_password=0,status='active'",
		"UPDATE app_services SET runtime='"+v.runtime+"' WHERE id="+number, "UPDATE accounts SET status='active' WHERE id="+number, "SET FOREIGN_KEY_CHECKS=1") {
		if _, err := conn.ExecContext(ctx, q); err != nil {
			failed = true
			v.l.Errorf("%v: %s", err, q)
		}
	}
	if failed {
		v.l.FailNow()
	}
}

// state is every row of the victim as text, by table.
func (v *victimRows) state() map[string]string {
	v.l.Helper()
	out := map[string]string{}
	where := maps.Clone(v.where)
	where["accounts"], where["users"], where["resellers"], where["packages"] = "id="+fmt.Sprint(victimID), "username LIKE '"+victimName+"%'", "id="+fmt.Sprint(victimID), "id="+fmt.Sprint(victimID)
	for table, cond := range where {
		rows, err := v.l.s.Store.DB.Query("SELECT * FROM " + table + " WHERE " + cond)
		if err != nil {
			v.l.Fatal(err)
		}
		names, _ := rows.Columns()
		for rows.Next() {
			cells, into := make([]sql.RawBytes, len(names)), make([]any, len(names))
			for i := range cells {
				into[i] = &cells[i]
			}
			if err := rows.Scan(into...); err != nil {
				v.l.Fatal(err)
			}
			for i, name := range names {
				if !strings.HasPrefix(name, "last_login") {
					out[table] += name + "=" + string(cells[i]) + ";"
				}
			}
			out[table] += "\n"
		}
		rows.Close()
	}
	return out
}

func TestOwnershipByIDLive(t *testing.T) {
	l := newLive(t)
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("ab", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := security.LoadTOTPKey(keyFile); err != nil {
		t.Fatal(err)
	}
	if err := l.s.Store.SetSetting("containers.enabled", true); err != nil {
		t.Fatal(err)
	}

	// A stand-in for the agent keeps what it is asked to do.
	var mu sync.Mutex
	asked := []string{}
	socket := filepath.Join(t.TempDir(), "a.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				var req struct {
					Op      string
					Payload map[string]any
				}
				_ = json.Unmarshal([]byte(line), &req)
				mu.Lock()
				asked = append(asked, req.Op+" "+toText(req.Payload))
				mu.Unlock()
				_, _ = c.Write([]byte(`{"ok":true,"result":{}}` + "\n"))
			}()
		}
	}()
	agentCalls := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := asked
		asked = nil
		return out
	}

	hash, _ := security.HashPassword(testPassword)
	reseller := func(id int64, name string) {
		user := l.exec("INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,?,'reseller','active')", name, name+"@outside.example", hash)
		l.exec(`INSERT INTO resellers(id,user_id,company,status,max_accounts,max_disk_mb,max_bandwidth_mb,nameserver1,nameserver2,privileges) VALUES (?,?,?,'active',50,0,0,'','','["create_accounts","suspend_accounts","manage_dns","manage_ssl","manage_backups","manage_packages","terminate_accounts","modify_accounts"]')`, id, user, name)
	}
	l.exec("DELETE FROM resellers")
	reseller(victimID, victimName+"res")
	reseller(victimID+1, "zzstrangerres")
	victim, _ := l.account(victimName)
	stranger, _ := l.account("zzstranger")
	l.exec("DELETE FROM sites WHERE account_id=?", victim)
	l.exec("UPDATE accounts SET id=?,reseller_id=? WHERE id=?", victimID, victimID, victim)
	l.exec("UPDATE accounts SET reseller_id=? WHERE id=?", victimID+1, stranger)
	l.exec("UPDATE nodes SET endpoint=?", "unix://"+socket)
	l.exec("DELETE FROM packages WHERE id=?", victimID)
	l.exec("INSERT INTO packages(id,name,disk_mb,bandwidth_mb,reseller_id) VALUES (?,?,100,1000,?)", victimID, victimName+"_package", victimID)
	malwareSettings := detectsched.LoadMalwareSettings(l.s.Store.DB)
	malwareSettings.CustomerFiles, malwareSettings.CustomerScan = true, true
	if err := detectsched.SaveMalwareSettings(l.s.Store.DB, malwareSettings); err != nil {
		t.Fatal(err)
	}
	v := newVictimRows(l)
	v.fill()

	people := map[string]*person{}
	for _, name := range []string{victimName, victimName + "res", "zzstranger", "zzstrangerres"} {
		people[name] = l.signedIn(name, testPassword)
	}
	// What a request says about its target: every name a handler may read an ID from.
	body := map[string]any{"domain": victimName + ".test", "username": victimName, "name": "www", "enabled": true, "action": "restart", "status": "active", "type": "A", "value": "192.0.2.1", "password": testPassword, "currentPassword": testPassword, "destination": "zz@outside.example", "path": "public_html/zz",
		"content": "192.0.2.1", "ttl": 3600, "days": 30, "mode": "local", "incoming": true, "quotaMb": 100, "host": "mail.outside.example", "zoneFile": "www 3600 IN A 192.0.2.1", "paths": []string{"public_html/x.php"},
		"collection": "zz", "access": "read", "template": "business", "fields": map[string]any{"title": "zz"}, "engine": "apache"}
	for _, key := range []string{"id", "accountId", "siteId", "domainId", "databaseId", "mailboxId", "zoneId", "appId", "backupId", "userId", "listId", "certificateId", "requestId", "deploymentId"} {
		body[key] = victimID
	}
	values := map[string][]string{"id": {fmt.Sprint(victimID)}, "index": {"0"}, "domain": {victimName + ".test"}, "name": {victimName + "_username"}, "code": {"404"},
		"fingerprint": {strings.Repeat("A", 40)}, "key": {"ghost"}, "kind": {"hotlink", "npm", "mailboxes"}, "action": {"release", "suspend", "unsuspend", "update"}, "version": {"8.3"}, "token": {"zz"}, "tag": {"zz"}, "op": {"accept"}, "target": {"postfix"}, "area": {"ssh"}, "list": {"findings"}, "unit": {"httpd"}, "path...": {"x"}}
	address := func(pattern string, n int) string {
		_, path, _ := strings.Cut(pattern, " ")
		for name, list := range values {
			path = strings.ReplaceAll(path, "{"+name+"}", list[n%len(list)])
		}
		if strings.Contains(path, "{") {
			t.Errorf("%s: teach this test a value for its variable", pattern)
		}
		return path
	}

	jobs := l.count("SELECT COALESCE(MAX(id),0) FROM jobs WHERE id<>777001")
	before := v.state()
	tried, reached := 0, 0
	for _, pattern := range slices.Sorted(maps.Keys(registeredRoutes(t))) {
		method, path, _ := strings.Cut(pattern, " ")
		if !strings.HasPrefix(path, "/api/") || publicRoutes[pattern] || selfRoutes[pattern] || notCrossed[pattern] != "" {
			continue
		}
		var content any
		if method != http.MethodGet {
			content = body
		}
		runtime := "node"
		if strings.Contains(path, "wordpress") {
			runtime = "wordpress"
		}
		if v.runtime != runtime {
			v.runtime = runtime
			v.fill()
			before = v.state()
		}
		rounds := 1
		if strings.Contains(path, "{kind}") || strings.Contains(path, "{action}") || strings.HasSuffix(path, "/action") {
			rounds = 4
		}
		notRefused := map[int]string{} // round -> an answer to a stranger that is no plain refusal
		for n := range rounds {
			body["action"] = []string{"restart", "suspend", "stop", "start"}[n]
			for _, name := range []string{"zzstranger", "zzstrangerres"} {
				tried++
				agentCalls()
				url := address(pattern, n) + fmt.Sprintf("?accountId=%d&siteId=%d&domainId=%d&domain=%s.test&databaseId=%d&mailboxId=%d&days=30&kind=error", victimID, victimID, victimID, victimName, victimID, victimID)
				w := people[name].send(method, url, content)
				if w.Code == 401 || strings.Contains(w.Body.String(), "password_change_required") {
					t.Fatalf("%s as %s: no longer signed in, so nothing here proves anything: %.200s", pattern, name, w.Body)
				}
				if w.Code != 403 && w.Code != 404 {
					notRefused[n] = fmt.Sprintf("%s: %d %.200s", name, w.Code, w.Body)
				}
				if w.Code < 300 && strings.Contains(w.Body.String(), victimName) {
					t.Errorf("%s as %s: status %d shows the victim's: %.300s", pattern, name, w.Code, w.Body)
				}
				if method != http.MethodGet && strings.Contains(path, "{id}") && w.Code < 300 {
					t.Errorf("%s as %s: accepted with status %d: %.300s", pattern, name, w.Code, w.Body)
				}
				for _, call := range agentCalls() {
					// Its own words come back as a name it chose (privacyUser), never as the account asked about.
					if strings.Contains(strings.ReplaceAll(call, `"privacyUser":"`+victimName+`"`, ""), victimName) {
						t.Errorf("%s as %s: the agent was asked about the victim: %.300s", pattern, name, call)
					}
				}
				var queued sql.NullString
				_ = l.s.Store.DB.QueryRow("SELECT GROUP_CONCAT(CONCAT(type,' ',payload)) FROM jobs WHERE id>? AND id<>777001 AND (payload LIKE ? OR payload LIKE ?)", jobs, "%"+victimName+"%", fmt.Sprintf("%%%d%%", victimID)).Scan(&queued)
				if queued.Valid {
					t.Errorf("%s as %s: a job about the victim: %.300s", pattern, name, queued.String)
				}
				if method == http.MethodGet && w.Code >= 400 {
					continue
				}
				changed := false
				now := v.state()
				for table, was := range before {
					if now[table] != was {
						changed = true
						t.Errorf("%s as %s: status %d changed the victim's %s:\n%s%s", pattern, name, w.Code, table, was, now[table])
					}
				}
				if changed || queued.Valid {
					v.fill()
					before = v.state()
				}
				l.exec("DELETE FROM jobs WHERE id>? AND id<>777001", jobs)
			}
		}
		// The counter-check: the row is there, its owner gets to it.
		if !strings.Contains(path, "{id}") {
			continue
		}
		owner := people[victimName]
		if strings.HasPrefix(path, "/api/accounts/") || strings.HasPrefix(path, "/api/reseller") {
			owner = people[victimName+"res"]
		} else if _, account := accountRoutes[pattern]; !account {
			continue // for administrators
		}
		found, forAdmins, proven := false, false, false
		var last string
		for n := range rounds {
			body["action"] = []string{"restart", "suspend", "stop", "start"}[n]
			w := owner.send(method, address(pattern, n)+"?days=30&kind=error", content)
			if w.Code != 404 && w.Code != 403 {
				found = true
				proven = proven || notRefused[n] == ""
				if w.Code < 300 && notRefused[n] != "" {
					t.Errorf("%s: accepted from the owner, and a stranger is not refused as such: %s", pattern, notRefused[n])
				}
			}
			forAdmins = forAdmins || strings.Contains(w.Body.String(), "Administrator access required")
			last = fmt.Sprintf("%d %.200s", w.Code, w.Body)
			v.fill()
		}
		before = v.state()
		l.exec("DELETE FROM jobs WHERE id>? AND id<>777001", jobs)
		if _, account := accountRoutes[pattern]; forAdmins && !account {
			continue
		}
		if found {
			reached++
			// Any other refusal may come before the question whose it is, and prove nothing.
			if !proven {
				t.Errorf("%s: a stranger is not refused as such: %s; the owner: %s", pattern, notRefused[0], last)
			}
		}
		if _, listed := ownerNotFound[pattern]; listed == found {
			t.Errorf("%s: the owner gets there = %v, listed in ownerNotFound = %v: %s", pattern, found, listed, last)
		}
	}
	t.Logf("%d requests of strangers; the owner reaches %d routes with an ID", tried, reached)
	time.Sleep(200 * time.Millisecond) // answers of background work after the last request
	if tried < 1200 || reached < 80 {
		t.Errorf("only %d requests and %d routes of the owner", tried, reached)
	}
}
