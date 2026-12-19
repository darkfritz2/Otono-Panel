package api

import (
	"net/http"
	"strings"
)

// postgresQuery: GET /api/databases/{id}/postgres lists the tables of a PostgreSQL database; POST
// {sql} runs a query. Both run as the account's own role (agent postgres_query.go), also for an
// administrator: nobody's SQL runs as the superuser.
func (s *Server) postgresQuery(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "databases")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid database")
		return
	}
	var accountID int64
	var name, username, home, endpoint string
	if err := s.Store.DB.QueryRow(`SELECT d.account_id,d.name,a.username,a.home_dir,n.endpoint FROM account_databases d JOIN accounts a ON a.id=d.account_id JOIN nodes n ON n.id=a.node_id
		WHERE d.id=? AND (?=0 OR d.account_id=?) AND d.engine='postgres' AND d.status='active' AND a.status='active'`, id, scope, scope).Scan(&accountID, &name, &username, &home, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Active PostgreSQL database not found")
		return
	}
	payload := map[string]any{"username": username, "homeDir": home, "name": name}
	if r.Method == http.MethodPost {
		var body struct{ SQL string }
		if !decode(w, r, &body) {
			return
		}
		if body.SQL = strings.TrimSpace(body.SQL); body.SQL == "" || len(body.SQL) > 64<<10 {
			writeError(w, 400, "validation_failed", "Enter a query of at most 64 KB")
			return
		}
		payload["sql"] = body.SQL
	}
	databases, panel := []any{}, []string{}
	rows, err := s.Store.DB.Query("SELECT d.name,d.username,d.account_id=? AND d.status='active' FROM account_databases d JOIN accounts a ON a.id=d.account_id WHERE d.engine='postgres' AND a.node_id=(SELECT node_id FROM accounts WHERE id=?)", accountID, accountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	for rows.Next() {
		var db, owner string
		var own bool
		if err := rows.Scan(&db, &owner, &own); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if own {
			databases = append(databases, map[string]any{"name": db, "username": owner})
		}
		panel = append(panel, db)
	}
	if err := rows.Err(); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	payload["databases"], payload["panelDatabases"] = databases, panel // panel: closed to other accounts' roles
	result, err := s.Agent.Call(endpoint, "postgres.query", payload)
	if err != nil {
		writeError(w, 400, "query_failed", err.Error())
		return
	}
	if r.Method == http.MethodPost {
		// Without the text: a query can hold a password.
		s.auditDatabase(r, "postgres.query", accountID, map[string]any{"database": name})
	}
	writeJSON(w, 200, result)
}
