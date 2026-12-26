package api

import (
	"errors"
	"strings"
	"testing"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/worker"
)

func TestMergeRemoteLists(t *testing.T) {
	file := func(user, stamp string, exists bool) any {
		return map[string]any{"name": "cpmove-" + user + "-" + stamp + ".tar", "username": user, "stamp": stamp, "userExists": exists}
	}
	panel := askedServer{name: "panel", result: map[string]any{"panel": []any{"own"}, "other": 1.0, "accounts": []any{file("a", "3", false), file("shared", "2", true)}}}
	data := askedServer{name: "data", result: map[string]any{"panel": []any{"not from here"}, "other": 2.0, "accounts": []any{file("b", "4", false), file("shared", "2", false), file("a", "1", true)}}}
	away := askedServer{name: "away", err: errors.New("offline")}

	out, err := mergeRemoteLists([]askedServer{panel, data, away})
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, a := range out["accounts"].([]map[string]any) {
		exists := "missing"
		if a["userExists"] == true {
			exists = "there"
		} else if a["userExists"] == nil {
			exists = "unknown"
		}
		got = append(got, a["name"].(string)+" "+a["server"].(string)+" "+exists)
	}
	// Newest first, a shared file once; whether the user exists is the panel's server's word, unknown
	// when that server says nothing of it.
	if want := "cpmove-b-4.tar data unknown|cpmove-a-3.tar panel missing|cpmove-shared-2.tar panel there|cpmove-a-1.tar data missing"; strings.Join(got, "|") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, "|"), want)
	}
	if list := out["panel"].([]any); len(list) != 1 || list[0] != "own" || out["other"] != 3.0 {
		t.Errorf("panel copies %v, other files %v", list, out["other"])
	}
	if p := out["problems"].([]string); len(p) != 1 || p[0] != "away: offline" {
		t.Errorf("problems %v", p)
	}

	// The panel's server has no such folder: the others' lists still count, its panel copies are none.
	out, err = mergeRemoteLists([]askedServer{{name: "panel", err: errors.New("no folder")}, data})
	if err != nil || len(out["accounts"].([]map[string]any)) != 3 || len(out["panel"].([]any)) != 0 {
		t.Errorf("%v %v", out, err)
	}
	if _, err = mergeRemoteLists([]askedServer{{name: "panel", err: errors.New("no folder")}, away}); err == nil || err.Error() != "panel: no folder; away: offline" {
		t.Errorf("no server could read it: %v", err)
	}
}

func TestDatabaseTestResult(t *testing.T) {
	good := askedServer{name: "panel", result: map[string]any{"version": "11.8", "clientHost": "192.0.2.1", "encrypted": true}}
	bad := askedServer{name: "data", err: errors.New("access denied")}
	out, err := databaseTestResult([]askedServer{good, bad})
	if err != nil || out["clientHost"] != "192.0.2.1" {
		t.Fatalf("%v %v", out, err)
	}
	rows := out["servers"].([]map[string]any)
	if len(rows) != 2 || rows[0]["clientHost"] != "192.0.2.1" || rows[0]["error"] != nil || rows[1]["error"] != "access denied" {
		t.Errorf("servers: %v", rows)
	}
	if _, err := databaseTestResult([]askedServer{{name: "panel", err: errors.New("refused")}, bad}); err == nil || err.Error() != "panel: refused; data: access denied" {
		t.Errorf("the panel's own server cannot reach it: %v", err)
	}
	if _, err := databaseTestResult(nil); err == nil {
		t.Error("no servers accepted")
	}
}

// Both routes ask every server for accounts that is online. Needs what access_live_test.go says.
func TestLiveEveryServerAsked(t *testing.T) {
	l := newLive(t)
	clean := func() { l.exec("DELETE FROM nodes WHERE is_local=0") }
	clean()
	t.Cleanup(clean)
	other := l.agent()
	panel := l.agent() // the panel's own server is this one now
	l.exec("UPDATE nodes SET name='zz-panel' WHERE is_local=1")
	for _, n := range [][]any{{"zz-data", "edge", other.endpoint, "online"}, {"zz-dns", "dns", "unix:///nowhere/dns", "online"}, {"zz-away", "edge", "unix:///nowhere/away", "offline"}} {
		l.exec("INSERT INTO nodes(name,role,endpoint,status,is_local) VALUES (?,?,?,?,0)", n...)
	}
	list := func(user string) map[string]any {
		return map[string]any{"accounts": []any{map[string]any{"name": "cpmove-" + user + "-20261220T024100Z.tar", "username": user, "stamp": "20261220T024100Z", "userExists": false}}, "panel": []any{user}}
	}
	login := func(host string) map[string]any {
		return map[string]any{"version": "11.8", "clientHost": host, "encrypted": true}
	}
	panel.results = map[string]map[string]any{"backup.destination": list("zzone"), "dbserver.test": login("192.0.2.1")}
	other.results = map[string]map[string]any{"backup.destination": list("zztwo"), "dbserver.test": login("192.0.2.2")}
	admin := l.browser()
	admin.userPort = false
	if admin.login("admin", testPassword) != 200 {
		t.Fatal("administrator sign-in")
	}

	place := l.exec("INSERT INTO backup_destinations(name,type,config,secret,enabled) VALUES ('zzevery','local','{}','{}',0)")
	read := "/api/backup-destinations/" + security.Itoa(place) + "/backups"
	out := admin.want(200, "GET", read, nil)
	at := map[string]any{}
	for _, a := range out["accounts"].([]any) {
		at[a.(map[string]any)["username"].(string)] = a.(map[string]any)["server"]
	}
	if len(at) != 2 || at["zzone"] != "zz-panel" || at["zztwo"] != "zz-data" || toText(out["panel"]) != `["zzone"]` || toText(out["problems"]) != `["zz-away: offline"]` {
		t.Errorf("the folder of every server: %v", out)
	}
	l.exec("UPDATE backup_destinations SET type='nfs' WHERE id=?", place) // the same from everywhere
	other.took("", "")
	admin.want(200, "GET", read, nil)
	if other.took("backup.destination", "") != 0 {
		t.Error("a share was read on every server")
	}

	server := l.exec("INSERT INTO database_servers(name,host,username,password,ca) VALUES ('zz every','db.outside.example','otono','','')")
	t.Cleanup(func() { l.exec("DELETE FROM database_servers WHERE id=?", server) })
	names := func(out map[string]any) string {
		all := []string{}
		for _, row := range out["servers"].([]any) {
			row := row.(map[string]any)
			if row["error"] != nil {
				all = append(all, row["name"].(string)+": "+row["error"].(string))
			} else {
				all = append(all, row["name"].(string)+" "+row["clientHost"].(string))
			}
		}
		return strings.Join(all, "|")
	}
	try := "/api/server/database-servers/" + security.Itoa(server) + "/test"
	const want = "zz-panel 192.0.2.1|zz-data 192.0.2.2|zz-away: offline"
	if got := names(admin.want(200, "POST", try, nil)); got != want {
		t.Errorf("the test ran from %s, want %s", got, want)
	}
	other.broken = true // it cannot sign in: named, and the panel's own answer counts
	if got := names(admin.want(200, "POST", try, nil)); got != "zz-panel 192.0.2.1|zz-data: broken|zz-away: offline" {
		t.Errorf("one server without a connection: %s", got)
	}
	panel.broken = true
	admin.want(502, "POST", try, nil)
}

func TestPublicAddress(t *testing.T) {
	for address, public := range map[string]bool{"8.8.8.8": true, "2001:4860::1": true, "100.63.0.1": true, "100.128.0.1": true, "100.64.0.6": false, "100.127.255.1": false, "::ffff:100.64.0.6": false, "10.0.0.1": false, "": false} {
		if (worker.PublicAddress(address) != "") != public {
			t.Errorf("%q public: want %v", address, public)
		}
	}
}
