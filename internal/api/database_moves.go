// Moving a database to another database server and back (administrators; docs/DATABASES.md).

package api

import (
	"database/sql"
	"errors"
	"net/http"
	"time"

	"otonopanel/v3/internal/worker"
)

// databaseMoves: GET /api/server/database-moves lists the databases that can be moved, the moves of
// the last days and the old copies that moves left behind.
func (s *Server) databaseMoves(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	list := func(query string, scan func(*sql.Rows) (map[string]any, error)) ([]map[string]any, error) {
		rows, err := s.Store.DB.Query(query)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		items := []map[string]any{}
		for rows.Next() {
			item, err := scan(rows)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}
		return items, rows.Err()
	}
	databases, err := list(`SELECT x.name,a.username,n.name,COALESCE(l.server_id,0) FROM (SELECT name,account_id FROM account_databases WHERE engine<>'postgres' AND status='active'
		UNION SELECT db_name,account_id FROM app_services WHERE db_name<>'') x JOIN accounts a ON a.id=x.account_id AND a.status='active' JOIN nodes n ON n.id=a.node_id
		LEFT JOIN database_locations l ON l.name=x.name ORDER BY x.name`, func(rows *sql.Rows) (map[string]any, error) {
		var name, account, node string
		var server int64
		err := rows.Scan(&name, &account, &node, &server)
		return map[string]any{"name": name, "account": account, "node": node, "serverId": server}, err
	})
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	jobs, err := list(`SELECT id,COALESCE(JSON_VALUE(payload,'$.name'),''),COALESCE(CAST(JSON_VALUE(payload,'$.serverId') AS SIGNED),0),type='database.move.clean',status,COALESCE(error,''),created_at FROM jobs
		WHERE type IN ('database.move','database.move.clean') AND (status IN ('queued','running') OR created_at > UTC_TIMESTAMP(3) - INTERVAL 7 DAY) ORDER BY id DESC LIMIT 20`, func(rows *sql.Rows) (map[string]any, error) {
		var id, server int64
		var name, status, message string
		var clean bool
		var created time.Time
		err := rows.Scan(&id, &name, &server, &clean, &status, &message, &created)
		return map[string]any{"id": id, "name": name, "serverId": server, "clean": clean, "status": status, "message": message, "createdAt": created}, err
	})
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	copies, err := list(`SELECT o.id,o.name,a.username,o.server_id,n.name,o.note,o.moved_at FROM database_old_copies o JOIN accounts a ON a.id=o.account_id JOIN nodes n ON n.id=a.node_id ORDER BY o.moved_at DESC,o.id DESC`, func(rows *sql.Rows) (map[string]any, error) {
		var id, server int64
		var name, account, node, note string
		var moved time.Time
		err := rows.Scan(&id, &name, &account, &server, &node, &note, &moved)
		return map[string]any{"id": id, "name": name, "account": account, "serverId": server, "node": node, "note": note, "movedAt": moved}, err
	})
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"databases": databases, "jobs": jobs, "copies": copies})
}

// databaseMoveRequest reads which database goes where: {name, serverId (0: the account's own server)}.
func (s *Server) databaseMoveRequest(w http.ResponseWriter, r *http.Request) (name, confirm string, serverID, accountID int64, ok bool) {
	var body struct {
		Name     string `json:"name"`
		ServerID *int64 `json:"serverId"`
		Confirm  string `json:"confirm"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.ServerID == nil || *body.ServerID < 0 {
		writeError(w, 400, "validation_failed", "Choose the database server")
		return
	}
	if *body.ServerID != 0 {
		var n int
		if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM database_servers WHERE id=?", *body.ServerID).Scan(&n); err != nil || n == 0 {
			writeError(w, 404, "not_found", "Database server not found")
			return
		}
	}
	err := s.Store.DB.QueryRow(`SELECT account_id FROM (SELECT name,account_id FROM account_databases WHERE engine<>'postgres' UNION SELECT db_name,account_id FROM app_services WHERE db_name<>'') x WHERE name=? LIMIT 1`, body.Name).Scan(&accountID)
	if errors.Is(err, sql.ErrNoRows) || body.Name == "" {
		writeError(w, 404, "not_found", "Database not found")
		return
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	return body.Name, body.Confirm, *body.ServerID, accountID, true
}

// checkDatabaseMove: POST /api/server/database-moves/check says what a move would do, and what stops
// it. Nothing changes.
func (s *Server) checkDatabaseMove(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	name, _, serverID, accountID, ok := s.databaseMoveRequest(w, r)
	if !ok {
		return
	}
	endpoint, call, err := worker.DatabaseMoveCall(s.Store, accountID, name, serverID)
	if err != nil {
		writeError(w, 409, "conflict", err.Error())
		return
	}
	extendWriteDeadline(w, 10*time.Minute) // the search in the home and the length of the rows
	result, err := s.Agent.Call(endpoint, "database.move.check", call)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// moveDatabase: POST /api/server/database-moves {name, serverId, confirm: the name again}.
func (s *Server) moveDatabase(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	name, confirm, serverID, accountID, ok := s.databaseMoveRequest(w, r)
	if !ok {
		return
	}
	if confirm != name {
		writeError(w, 400, "validation_failed", "Type the name of the database to confirm")
		return
	}
	if _, _, err := worker.DatabaseMoveCall(s.Store, accountID, name, serverID); err != nil {
		writeError(w, 409, "conflict", err.Error())
		return
	}
	if s.databaseMoveBusy(w, name) {
		return
	}
	job := s.queueJob("database.move", map[string]any{"accountId": accountID, "name": name, "serverId": serverID})
	if job == 0 {
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	s.auditDatabase(r, "database.move", accountID, map[string]any{"database": name, "serverId": serverID})
	writeJSON(w, 202, map[string]any{"status": "queued", "jobId": job})
}

// databaseMoveBusy: two requests that pass it together do no harm, the agent refuses the second move.
func (s *Server) databaseMoveBusy(w http.ResponseWriter, name string) bool {
	var n int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type IN ('database.move','database.move.clean') AND status IN ('queued','running') AND JSON_VALUE(payload,'$.name')=?", name).Scan(&n); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return true
	}
	if n > 0 {
		writeError(w, 409, "busy", "A move of this database is queued or running")
	}
	return n > 0
}

// deleteDatabaseCopy: DELETE /api/server/database-copies/{id} {confirm: the database's name} deletes
// the copy that a move left on the server the database was on before.
func (s *Server) deleteDatabaseCopy(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid copy")
		return
	}
	var body struct {
		Confirm string `json:"confirm"`
	}
	if !decode(w, r, &body) {
		return
	}
	var name string
	var accountID, serverID int64
	if err := s.Store.DB.QueryRow("SELECT name,account_id,server_id FROM database_old_copies WHERE id=?", id).Scan(&name, &accountID, &serverID); err != nil {
		writeError(w, 404, "not_found", "Copy not found")
		return
	}
	if body.Confirm != name {
		writeError(w, 400, "validation_failed", "Type the name of the database to confirm")
		return
	}
	if s.databaseMoveBusy(w, name) {
		return
	}
	if s.queueJob("database.move.clean", map[string]any{"accountId": accountID, "name": name, "serverId": serverID}) == 0 {
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	s.auditDatabase(r, "database.move.clean", accountID, map[string]any{"database": name, "serverId": serverID})
	writeJSON(w, 202, map[string]any{"status": "queued"})
}
