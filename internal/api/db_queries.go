package api

// Running database queries (docs/DATABASES.md): an administrator's are all of this server and the
// other database servers, a customer's those of the account's own database users. The agent
// (db_queries.go) decides whose a connection is, from the names collected here.

import (
	"net/http"
	"strings"
)

// dbThreadAccount is what one account signs in with.
type dbThreadAccount struct {
	ID        int64    `json:"id"`
	Users     []string `json:"users"`
	Roles     []string `json:"roles"`
	Databases []string `json:"databases"`
	Owners    []string `json:"owners"`
}

// databaseQueryScope is the part of the agent's payload that says whose connections count, with the
// accounts' domains. A wrong answer here shows or stops another customer's query: an error is
// never an empty list.
func (s *Server) databaseQueryScope(w http.ResponseWriter, r *http.Request) (payload map[string]any, domains map[int64]string, endpoint string, ok bool) {
	scope, ok := s.accountScope(w, r, "databases")
	if !ok {
		return nil, nil, "", false
	}
	fail := func(err error) (map[string]any, map[int64]string, string, bool) {
		writeError(w, 500, "internal_error", err.Error())
		return nil, nil, "", false
	}
	// shortcut: an administrator sees this server only, not the databases of other nodes; add a
	// choice of the node when accounts are placed on several.
	where, arg := "a.node_id IN (SELECT id FROM nodes WHERE is_local=1)", []any{}
	var err error
	if scope == 0 {
		endpoint, err = s.localEndpoint()
	} else {
		where, arg = "a.status='active' AND a.id=?", []any{scope}
		if err := s.Store.DB.QueryRow("SELECT n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.status='active' AND a.id=?", scope).Scan(&endpoint); err != nil {
			writeError(w, 404, "not_found", "Active account not found")
			return nil, nil, "", false
		}
	}
	if err != nil {
		return fail(err)
	}
	accounts, domains := map[int64]*dbThreadAccount{}, map[int64]string{}
	read := func(query string, add func(a *dbThreadAccount, value string)) error {
		rows, err := s.Store.DB.Query(query+where, arg...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			var value string
			if err := rows.Scan(&id, &value); err != nil {
				return err
			}
			if accounts[id] == nil {
				accounts[id] = &dbThreadAccount{ID: id}
			}
			add(accounts[id], value)
		}
		return rows.Err()
	}
	user := func(a *dbThreadAccount, v string) { a.Users = append(a.Users, v) }
	role := func(a *dbThreadAccount, v string) { a.Roles = append(a.Roles, v) }
	database := func(a *dbThreadAccount, v string) { a.Databases = append(a.Databases, v) }
	owner := func(a *dbThreadAccount, v string) { a.Owners = append(a.Owners, v) }
	// Active databases only: one that failed can have the name of somebody else's user.
	for _, q := range []struct {
		sql string
		add func(*dbThreadAccount, string)
	}{
		{"SELECT a.id,a.domain FROM accounts a WHERE ", func(a *dbThreadAccount, v string) { domains[a.ID] = v }},
		{"SELECT a.id,d.name FROM account_databases d JOIN accounts a ON a.id=d.account_id WHERE d.status='active' AND ", database},
		{"SELECT a.id,d.username FROM account_databases d JOIN accounts a ON a.id=d.account_id WHERE d.status='active' AND d.engine<>'postgres' AND ", user},
		{"SELECT a.id,p.db_name FROM app_services p JOIN accounts a ON a.id=p.account_id WHERE p.db_name<>'' AND ", database},
		{"SELECT a.id,p.db_user FROM app_services p JOIN accounts a ON a.id=p.account_id WHERE p.db_name<>'' AND p.db_user<>'' AND ", user},
		{"SELECT a.id,u.username FROM account_database_users u JOIN accounts a ON a.id=u.account_id WHERE ", user},
		// PostgreSQL: the databases' own users, and the account's role of the query page.
		{"SELECT a.id,d.username FROM account_databases d JOIN accounts a ON a.id=d.account_id WHERE d.status='active' AND d.engine='postgres' AND ", role},
		{"SELECT DISTINCT a.id,a.username FROM account_databases d JOIN accounts a ON a.id=d.account_id WHERE d.status='active' AND d.engine='postgres' AND ", role},
		// Whose phpMyAdmin it is. An administrator who owns an account opens every database there.
		{"SELECT a.id,CONCAT('u',u.id) FROM accounts a JOIN users u ON u.id=a.user_id WHERE u.role='account' AND ", owner},
		{"SELECT a.id,CONCAT('u',u.id) FROM subuser_accounts x JOIN accounts a ON a.id=x.account_id JOIN users u ON u.id=x.user_id WHERE u.role='account' AND ", owner},
	} {
		if err := read(q.sql, q.add); err != nil {
			return fail(err)
		}
	}
	list := []*dbThreadAccount{}
	for _, a := range accounts {
		list = append(list, a)
	}
	return map[string]any{"own": scope != 0, "panelUser": s.panelDBUser(), "accounts": list}, domains, endpoint, true
}

// databaseQueries: GET /api/databases/queries. With ?engine=&server=&id=&queryId=&user= it is that
// query alone, in full.
func (s *Server) databaseQueries(w http.ResponseWriter, r *http.Request) {
	payload, domains, endpoint, ok := s.databaseQueryScope(w, r)
	if !ok {
		return
	}
	if q := r.URL.Query(); q.Get("id") != "" {
		for _, key := range []string{"engine", "server", "id", "queryId", "user"} {
			payload[key] = q.Get(key)
		}
	}
	result, err := s.Agent.Call(endpoint, "database.queries", payload)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	items, _ := result["items"].([]any)
	for _, raw := range items {
		if item, ok := raw.(map[string]any); ok {
			id, _ := item["account"].(float64)
			item["domain"] = domains[int64(id)]
		}
	}
	// The message names the server and its administrator.
	if problems, _ := result["problems"].([]any); payload["own"] == true && len(problems) > 0 {
		result["problems"] = []string{"A database server does not answer now: its queries are missing here"}
	}
	writeJSON(w, 200, result)
}

// stopDatabaseQuery: POST /api/databases/queries/stop {engine, server, id, queryId, user, action}:
// action query stops the query, connection closes the connection.
func (s *Server) stopDatabaseQuery(w http.ResponseWriter, r *http.Request) {
	payload, _, endpoint, ok := s.databaseQueryScope(w, r)
	if !ok {
		return
	}
	if sessionFrom(r) == nil {
		writeError(w, 403, "forbidden", "Sign in to the panel to stop a query")
		return
	}
	var body struct {
		Engine, QueryID, User, Action string
		Server, ID                    int64
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Action != "query" && body.Action != "connection" || body.ID <= 0 || body.Server < 0 || strings.TrimSpace(body.QueryID) == "" {
		writeError(w, 400, "validation_failed", "Choose a query of the list")
		return
	}
	payload["engine"], payload["server"], payload["id"], payload["queryId"], payload["user"], payload["action"] = body.Engine, body.Server, body.ID, body.QueryID, body.User, body.Action
	result, err := s.Agent.Call(endpoint, "database.query.stop", payload)
	if err != nil {
		writeError(w, 409, "not_stopped", err.Error())
		return
	}
	account, _ := result["account"].(float64)
	// Without the text: it is customer data and can hold a password.
	s.auditDatabase(r, "database."+body.Action+".stop", int64(account), map[string]any{"engine": body.Engine, "server": body.Server, "thread": body.ID, "user": body.User, "database": result["database"]})
	writeJSON(w, 200, map[string]any{"stopped": true})
}
