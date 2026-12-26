package api

import (
	"strconv"
	"testing"
)

// The routes for moving a database: who may use them, the typed name, and what blocks what.
func TestLiveDatabaseMoves(t *testing.T) {
	l := newLive(t)
	l.exec("DELETE FROM database_old_copies")
	l.exec("DELETE FROM database_servers")
	accountID, _ := l.account("zzone")
	l.exec("INSERT INTO account_databases(account_id,name,username,engine,status,remote_hosts) VALUES (?,'zzone_db','zzone_db','mariadb','active','[]')", accountID)
	server := l.exec("INSERT INTO database_servers(name,host,username,password,ca) VALUES ('zz second','db.outside.example','otono','','')")
	owner := l.signedIn("zzone", testPassword)
	admin := l.browser()
	admin.userPort = false
	if status := admin.login("admin", testPassword); status != 200 {
		t.Fatalf("sign-in: %d", status)
	}
	const moves = "/api/server/database-moves"
	move := map[string]any{"name": "zzone_db", "serverId": server, "confirm": "zzone_db"}
	for _, c := range [][2]string{{"GET", moves}, {"POST", moves}, {"POST", moves + "/check"}, {"DELETE", "/api/server/database-copies/1"}} {
		owner.want(403, c[0], c[1], move)
	}

	admin.want(400, "POST", moves, map[string]any{"name": "zzone_db", "serverId": server, "confirm": "zzone"})
	admin.want(400, "POST", moves, map[string]any{"name": "zzone_db", "confirm": "zzone_db"})
	admin.want(404, "POST", moves, map[string]any{"name": "zzone_db", "serverId": server + 1, "confirm": "zzone_db"})
	admin.want(404, "POST", moves, map[string]any{"name": "zzone_no", "serverId": server, "confirm": "zzone_no"})
	admin.want(502, "POST", moves+"/check", move) // there is no agent
	if l.count("SELECT COUNT(*) FROM jobs WHERE type='database.move'") != 0 {
		t.Fatal("a refused move was queued")
	}
	admin.want(202, "POST", moves, move)
	admin.want(409, "POST", moves, move)
	if l.count("SELECT COUNT(*) FROM jobs WHERE type='database.move' AND status='queued' AND JSON_VALUE(payload,'$.accountId')=? AND JSON_VALUE(payload,'$.serverId')=?", accountID, server) != 1 ||
		l.count("SELECT COUNT(*) FROM audit_logs WHERE action='database.move'") == 0 {
		t.Error("the job or the audit entry is missing")
	}
	admin.want(409, "DELETE", "/api/server/database-servers/"+strconv.FormatInt(server, 10), nil)

	l.exec("DELETE FROM jobs")
	copyID := l.exec("INSERT INTO database_old_copies(name,account_id,server_id,note) VALUES ('zzone_db',?,?,'new host')", accountID, server)
	list := admin.want(200, "GET", moves, nil)
	if len(list["databases"].([]any)) != 1 || len(list["copies"].([]any)) != 1 || list["copies"].([]any)[0].(map[string]any)["note"] != "new host" {
		t.Errorf("list: %v", list)
	}
	admin.want(409, "DELETE", "/api/server/database-servers/"+strconv.FormatInt(server, 10), nil)
	if problems, _, err := l.s.transferAccountProblems(accountID); err != nil || len(problems) != 1 {
		t.Errorf("what keeps the account here: %v %v", problems, err)
	}
	path := "/api/server/database-copies/" + strconv.FormatInt(copyID, 10)
	admin.want(400, "DELETE", path, map[string]any{"confirm": "x"})
	admin.want(202, "DELETE", path, map[string]any{"confirm": "zzone_db"})
	if l.count("SELECT COUNT(*) FROM audit_logs WHERE action='database.move.clean'") == 0 || l.count("SELECT COUNT(*) FROM jobs WHERE type='database.move.clean'") != 1 {
		t.Error("the job or the audit entry of the deletion is missing")
	}
}
