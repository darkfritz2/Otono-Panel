// Moving a database between the account's server and another database server (docs/DATABASES.md,
// "Moving a database"). The agent does the work (agent db_move.go) and says where the database is.

package worker

import (
	"encoding/json"
	"errors"

	"otonopanel/v3/internal/store"
)

// DatabaseMoveCall is what the agent needs for a move of the account's database, or for its check:
// the account, and its site folders, which say what PHP a WordPress runs on.
func DatabaseMoveCall(st *store.Store, accountID int64, name string, serverID int64) (endpoint string, call map[string]any, err error) {
	var username, home, status string
	if err := st.DB.QueryRow("SELECT n.endpoint,a.username,a.home_dir,a.status FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?", accountID).Scan(&endpoint, &username, &home, &status); err != nil {
		return "", nil, err
	}
	if status != "active" { // the users of a suspended one are locked, and its sites cannot be checked
		return "", nil, errors.New("the account is " + status + ": it must be active")
	}
	var n int
	if err := st.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM account_databases WHERE account_id=? AND name=? AND engine<>'postgres' AND status='active')+(SELECT COUNT(*) FROM app_services WHERE account_id=? AND db_name=?)`, accountID, name, accountID, name).Scan(&n); err != nil {
		return "", nil, err
	}
	if n == 0 {
		return "", nil, errors.New("the database is not an active one of this account")
	}
	folders, err := st.WebFolders(accountID)
	if err != nil {
		return "", nil, err
	}
	sites := []map[string]any{}
	for _, f := range folders {
		sites = append(sites, map[string]any{"path": f.Root, "phpVersion": f.PHPVersion, "engine": f.Engine})
	}
	return endpoint, map[string]any{"name": name, "serverId": serverID, "username": username, "homeDir": home, "sites": sites}, nil
}

type databaseMoveJob struct {
	AccountID int64  `json:"accountId"`
	Name      string `json:"name"`
	ServerID  *int64 `json:"serverId"`
}

func (j *job) databaseMove() (p databaseMoveJob, err error) {
	if err = json.Unmarshal(j.raw, &p); err == nil && p.ServerID == nil {
		err = errors.New("no database server given") // never taken for this server
	}
	return p, err
}

// jobDatabaseMove moves a database to another server. The agent repeats a move that was cut off, and
// answers one that was over with its result.
func (w *Worker) jobDatabaseMove(j *job) {
	p, err := j.databaseMove()
	if err != nil {
		j.fail(err.Error())
		return
	}
	endpoint, call, err := DatabaseMoveCall(w.Store, p.AccountID, p.Name, *p.ServerID)
	if err != nil {
		j.fail(err.Error())
		return
	}
	result, err := w.Agent.Call(endpoint, "database.move", call)
	if err != nil {
		j.fail(err.Error())
		return
	}
	note, _ := result["note"].(string)
	// finish reads where every database is from the agents. This is for the case that one of them does
	// not answer just now: phpMyAdmin and the pages would send people to the old place.
	if *p.ServerID == 0 {
		_, err = w.Store.DB.Exec("DELETE FROM database_locations WHERE name=?", p.Name)
	} else {
		_, err = w.Store.DB.Exec("INSERT INTO database_locations(name,server_id) VALUES (?,?) ON DUPLICATE KEY UPDATE server_id=VALUES(server_id)", p.Name, *p.ServerID)
	}
	if err != nil {
		note += "\nThe panel shows the old place until it has read the list of databases again: " + err.Error()
	}
	j.finish("completed", note)
}

// jobDatabaseMoveClean deletes the copy that a move left behind.
func (w *Worker) jobDatabaseMoveClean(j *job) {
	p, err := j.databaseMove()
	if err != nil {
		j.fail(err.Error())
		return
	}
	var endpoint string
	if err := w.Store.AccountEndpoint(p.AccountID, &endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	if _, err := w.Agent.Call(endpoint, "database.move.clean", map[string]any{"name": p.Name, "serverId": *p.ServerID}); err != nil {
		j.fail(err.Error())
		return
	}
	if _, err := w.Store.DB.Exec("DELETE FROM database_old_copies WHERE name=? AND server_id=?", p.Name, *p.ServerID); err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}
